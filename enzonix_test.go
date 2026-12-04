package enzonix

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/libdns/libdns"
)

// fakeAPI is an in-memory stand-in for the Enzonix DNS API v1.
type fakeAPI struct {
	t      *testing.T
	mu     sync.Mutex
	token  string
	zone   string
	nextID int
	recs   map[string]apiRecord

	// rateLimitNext makes the next request fail with 429 once.
	rateLimitNext bool

	requests []string
	batches  []batchRequest
	acme     []string
}

func newFakeAPI(t *testing.T) (*fakeAPI, *Provider) {
	t.Helper()
	f := &fakeAPI{t: t, token: "dns_test", zone: "example.com", nextID: 1000, recs: map[string]apiRecord{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)

	p := &Provider{APIToken: f.token, APIEndpoint: srv.URL + "/v1"}
	p.init()
	p.client.sleep = func(context.Context, time.Duration) error { return nil }
	return f, p
}

func (f *fakeAPI) add(r apiRecord) apiRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.insert(r)
}

func (f *fakeAPI) insert(r apiRecord) apiRecord {
	f.nextID++
	r.ID = strconv.Itoa(f.nextID)
	if r.Name == "" {
		r.Name = "@"
	}
	r.Name = strings.TrimSuffix(strings.TrimSuffix(r.Name, "."), "."+f.zone)
	if r.Name == f.zone {
		r.Name = "@"
	}
	if r.Name == "@" {
		r.FQDN = f.zone
	} else {
		r.FQDN = r.Name + "." + f.zone
	}
	if r.TTL == 0 {
		r.TTL = 3600
	}
	if r.Editable == nil {
		r.Editable = boolPtr(true)
	}
	f.recs[r.ID] = r
	return r
}

func (f *fakeAPI) sorted() []apiRecord {
	out := make([]apiRecord, 0, len(f.recs))
	for _, r := range f.recs {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].Content < out[j].Content
	})
	return out
}

func (f *fakeAPI) reply(w http.ResponseWriter, status int, result any, info *resultInfo) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	body := map[string]any{"success": true, "errors": []any{}, "result": result}
	if info != nil {
		body["result_info"] = info
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeAPI) fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"errors":  []any{map[string]any{"code": code, "message": msg}},
		"result":  nil,
	})
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, r.Method+" "+r.URL.Path)

	if r.Header.Get("Authorization") != "Bearer "+f.token {
		f.fail(w, 401, "invalid_token", "bad token")
		return
	}
	if f.rateLimitNext {
		f.rateLimitNext = false
		w.Header().Set("Retry-After", "1")
		f.fail(w, 429, "rate_limited", "slow down")
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/v1")
	zonePrefix := "/zones/" + f.zone

	switch {
	case r.Method == http.MethodGet && path == "/zones":
		f.reply(w, 200, []apiZone{{Name: f.zone, Status: "active"}}, &resultInfo{Count: 1, TotalCount: 1})

	case r.Method == http.MethodGet && path == zonePrefix+"/records":
		all := f.sorted()
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		if page < 1 {
			page = 1
		}
		if per < 1 {
			per = 100
		}
		if per > 500 {
			f.fail(w, 422, "validation_failed", "per_page too large")
			return
		}
		start := min((page-1)*per, len(all))
		end := min(start+per, len(all))
		pages := (len(all) + per - 1) / per
		f.reply(w, 200, all[start:end], &resultInfo{Page: page, PerPage: per, Count: end - start, TotalCount: len(all), TotalPages: pages})

	case r.Method == http.MethodPost && path == zonePrefix+"/records/batch":
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req batchRequest
		if err := dec.Decode(&req); err != nil {
			f.fail(w, 422, "unknown_field", err.Error())
			return
		}
		if req.size() == 0 {
			f.fail(w, 422, "validation_failed", "no operations")
			return
		}
		if req.size() > maxBatchOperations {
			f.fail(w, 422, "too_many_operations", "too many")
			return
		}
		for _, d := range req.Deletes {
			rec, ok := f.recs[d.ID]
			if !ok {
				f.fail(w, 404, "record_not_found", "no record "+d.ID)
				return
			}
			if rec.Editable != nil && !*rec.Editable {
				f.fail(w, 403, "record_read_only", "read only")
				return
			}
		}
		for _, p := range req.Patches {
			if _, ok := f.recs[p.ID]; !ok {
				f.fail(w, 404, "record_not_found", "no record "+p.ID)
				return
			}
		}
		for _, p := range req.Posts {
			if p.ID != "" || p.FQDN != "" || p.Editable != nil {
				f.fail(w, 422, "unknown_field", "read-only field in post")
				return
			}
			if p.Type == "" || p.Content == "" {
				f.fail(w, 422, "validation_failed", "type and content are required")
				return
			}
		}
		f.batches = append(f.batches, req)

		res := batchResult{Deletes: []recordID{}, Patches: []apiRecord{}, Puts: []apiRecord{}, Posts: []apiRecord{}}
		for _, d := range req.Deletes {
			delete(f.recs, d.ID)
			res.Deletes = append(res.Deletes, d)
		}
		for _, p := range req.Patches {
			rec := f.recs[p.ID]
			if p.Content != nil {
				rec.Content = *p.Content
			}
			if p.TTL != nil {
				rec.TTL = *p.TTL
			}
			if p.Priority != nil {
				rec.Priority = p.Priority
			}
			if p.Weight != nil {
				rec.Weight = p.Weight
			}
			if p.Port != nil {
				rec.Port = p.Port
			}
			if p.Flags != nil {
				rec.Flags = p.Flags
			}
			if p.Tag != nil {
				rec.Tag = p.Tag
			}
			f.recs[p.ID] = rec
			res.Patches = append(res.Patches, rec)
		}
		for _, p := range req.Posts {
			res.Posts = append(res.Posts, f.insert(p))
		}
		f.reply(w, 200, res, nil)

	case r.Method == http.MethodPost && (path == "/acme/present" || path == "/acme/cleanup"):
		var ch acmeChallenge
		if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
			f.fail(w, 400, "invalid_json", err.Error())
			return
		}
		if !strings.HasPrefix(ch.FQDN, "_acme-challenge.") || !strings.HasSuffix(strings.TrimSuffix(ch.FQDN, "."), f.zone) {
			f.fail(w, 422, "validation_failed", "bad fqdn "+ch.FQDN)
			return
		}
		f.acme = append(f.acme, strings.TrimPrefix(path, "/acme/")+" "+ch.FQDN+" "+ch.Value)
		name := strings.TrimSuffix(strings.TrimSuffix(ch.FQDN, "."), "."+f.zone)
		if path == "/acme/present" {
			for _, rec := range f.recs {
				if rec.Type == "TXT" && rec.Name == name && rec.Content == ch.Value {
					f.reply(w, 200, map[string]any{"fqdn": ch.FQDN}, nil)
					return
				}
			}
			f.insert(apiRecord{Type: "TXT", Name: name, Content: ch.Value, TTL: 60})
		} else {
			found := false
			for id, rec := range f.recs {
				if rec.Type == "TXT" && rec.Name == name && rec.Content == ch.Value {
					delete(f.recs, id)
					found = true
				}
			}
			if !found {
				f.fail(w, 404, "record_not_found", "no such challenge")
				return
			}
		}
		f.reply(w, 200, map[string]any{"fqdn": ch.FQDN}, nil)

	default:
		if strings.HasPrefix(path, "/zones/") {
			f.fail(w, 404, "zone_not_found", "no zone")
			return
		}
		f.fail(w, 404, "not_found", "no endpoint")
	}
}

func boolPtr(b bool) *bool { return &b }

func TestUnmarshalCaddyfile(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		token    string
		endpoint string
		timeout  time.Duration
		wantErr  bool
	}{
		{name: "inline token", input: `enzonix dns_abc`, token: "dns_abc"},
		{
			name: "block",
			input: `enzonix {
				api_token dns_abc
				endpoint https://dns.enzonix.test/v1
				timeout 5s
			}`,
			token: "dns_abc", endpoint: "https://dns.enzonix.test/v1", timeout: 5 * time.Second,
		},
		{name: "legacy api_key", input: "enzonix {\n api_key dns_old\n}", token: "dns_old"},
		{name: "token twice", input: "enzonix dns_a {\n api_token dns_b\n}", wantErr: true},
		{name: "too many args", input: `enzonix a b`, wantErr: true},
		{name: "unknown option", input: "enzonix {\n zone example.com\n}", wantErr: true},
		{name: "bad timeout", input: "enzonix {\n timeout soon\n}", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p Provider
			err := p.UnmarshalCaddyfile(caddyfile.NewTestDispenser(tt.input))
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p.APIToken != tt.token || p.APIEndpoint != tt.endpoint || time.Duration(p.Timeout) != tt.timeout {
				t.Fatalf("got token=%q endpoint=%q timeout=%v", p.APIToken, p.APIEndpoint, time.Duration(p.Timeout))
			}
		})
	}
}

func TestDefaultEndpoint(t *testing.T) {
	p := &Provider{APIToken: "dns_x"}
	p.init()
	if p.client.baseURL != "https://dns.enzonix.com/v1" {
		t.Fatalf("unexpected base URL %q", p.client.baseURL)
	}
	if p.client.httpClient.Timeout != defaultTimeout {
		t.Fatalf("unexpected timeout %v", p.client.httpClient.Timeout)
	}
}

func TestACMEChallengeUsesACMEEndpoints(t *testing.T) {
	f, p := newFakeAPI(t)
	ctx := context.Background()

	recs := []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token-apex", TTL: 120 * time.Second},
		libdns.TXT{Name: "_acme-challenge.shop", Text: "token-shop"},
	}
	added, err := p.AppendRecords(ctx, "example.com.", recs)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(added) != 2 {
		t.Fatalf("expected 2 records, got %d", len(added))
	}
	if len(f.batches) != 0 {
		t.Fatalf("ACME records must not use the records API, got batches %#v", f.batches)
	}
	want := []string{
		"present _acme-challenge.example.com. token-apex",
		"present _acme-challenge.shop.example.com. token-shop",
	}
	if fmt.Sprint(f.acme) != fmt.Sprint(want) {
		t.Fatalf("unexpected ACME calls:\n got %v\nwant %v", f.acme, want)
	}
	if len(f.recs) != 2 {
		t.Fatalf("expected 2 TXT records stored, got %d", len(f.recs))
	}

	deleted, err := p.DeleteRecords(ctx, "example.com.", recs)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(deleted) != 2 || len(f.recs) != 0 {
		t.Fatalf("expected both challenges cleaned up, deleted=%d left=%d", len(deleted), len(f.recs))
	}

	// Cleaning up a challenge that is already gone is not an error.
	deleted, err = p.DeleteRecords(ctx, "example.com.", recs[:1])
	if err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if len(deleted) != 0 {
		t.Fatalf("expected nothing deleted, got %v", deleted)
	}
}

func TestGetRecordsConvertsTypesAndPages(t *testing.T) {
	f, p := newFakeAPI(t)
	f.add(apiRecord{Type: "A", Name: "www", Content: "203.0.113.10", TTL: 300, Weight: intPtr(50)})
	f.add(apiRecord{Type: "AAAA", Name: "www", Content: "2001:db8::1"})
	f.add(apiRecord{Type: "MX", Name: "@", Content: "mail.example.net", Priority: intPtr(10)})
	f.add(apiRecord{Type: "TXT", Name: "@", Content: "v=spf1 include:example.net -all"})
	f.add(apiRecord{Type: "SRV", Name: "_sip._tcp", Content: "sip.example.net", Priority: intPtr(1), Weight: intPtr(5), Port: intPtr(5060)})
	f.add(apiRecord{Type: "CAA", Name: "@", Content: "letsencrypt.org", Flags: intPtr(0), Tag: strPtr("issue")})
	f.add(apiRecord{Type: "CNAME", Name: "blog", Content: "example.net"})
	f.add(apiRecord{Type: "Redirect", Name: "go", Content: "https://example.org/", Editable: boolPtr(false)})
	for i := 0; i < 600; i++ {
		f.add(apiRecord{Type: "A", Name: fmt.Sprintf("host%03d", i), Content: "192.0.2.1"})
	}

	recs, err := p.GetRecords(context.Background(), "example.com.")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(recs) != 608 {
		t.Fatalf("expected 608 records across pages, got %d", len(recs))
	}

	byKey := map[string]libdns.Record{}
	for _, r := range recs {
		rr := r.RR()
		byKey[rr.Type+" "+rr.Name] = r
	}

	a, ok := byKey["A www"].(libdns.Address)
	if !ok || a.IP != netip.MustParseAddr("203.0.113.10") || a.TTL != 300*time.Second {
		t.Fatalf("bad A record: %#v", byKey["A www"])
	}
	info, ok := recordInfo(a)
	if !ok || info.ID == "" || !info.Editable || info.Weight == nil || *info.Weight != 50 {
		t.Fatalf("bad provider data: %#v", info)
	}
	if mx, ok := byKey["MX @"].(libdns.MX); !ok || mx.Preference != 10 || mx.Target != "mail.example.net." {
		t.Fatalf("bad MX: %#v", byKey["MX @"])
	}
	if txt, ok := byKey["TXT @"].(libdns.TXT); !ok || txt.Text != "v=spf1 include:example.net -all" {
		t.Fatalf("bad TXT: %#v", byKey["TXT @"])
	}
	srv, ok := byKey["SRV _sip._tcp"].(libdns.SRV)
	if !ok || srv.Service != "sip" || srv.Transport != "tcp" || srv.Name != "@" || srv.Port != 5060 || srv.Weight != 5 {
		t.Fatalf("bad SRV: %#v", byKey["SRV _sip._tcp"])
	}
	if caa, ok := byKey["CAA @"].(libdns.CAA); !ok || caa.Tag != "issue" || caa.Value != "letsencrypt.org" {
		t.Fatalf("bad CAA: %#v", byKey["CAA @"])
	}
	if rr, ok := byKey["REDIRECT go"].(libdns.RR); !ok || rr.Data != "https://example.org/" {
		t.Fatalf("bad Redirect: %#v", byKey["REDIRECT go"])
	}

	pages := 0
	for _, req := range f.requests {
		if req == "GET /v1/zones/example.com/records" {
			pages++
		}
	}
	if pages != 2 {
		t.Fatalf("expected 2 page requests, got %d", pages)
	}
}

func TestAppendRecordsUsesOneBatch(t *testing.T) {
	f, p := newFakeAPI(t)
	recs := []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("203.0.113.20"), TTL: 5 * time.Minute},
		libdns.MX{Name: "@", Preference: 20, Target: "mx2.example.net."},
		libdns.SRV{Service: "xmpp", Transport: "tcp", Name: "chat", Priority: 5, Weight: 10, Port: 5222, Target: "xmpp.example.net."},
		libdns.CAA{Name: "@", Flags: 0, Tag: "issuewild", Value: "letsencrypt.org"},
		libdns.TXT{Name: "note", Text: `has "quotes" inside`},
		libdns.RR{Name: "@", Type: "MX", Data: "30 mx3.example.net."},
	}
	added, err := p.AppendRecords(context.Background(), "example.com", recs)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	if len(added) != len(recs) {
		t.Fatalf("expected %d records, got %d", len(recs), len(added))
	}
	if len(f.batches) != 1 || len(f.batches[0].Posts) != len(recs) {
		t.Fatalf("expected one batch with %d posts, got %#v", len(recs), f.batches)
	}

	posts := f.batches[0].Posts
	if posts[0].Content != "203.0.113.20" || posts[0].TTL != 300 || posts[0].Name != "www" {
		t.Fatalf("bad A post: %#v", posts[0])
	}
	if deref(posts[1].Priority) != 20 || posts[1].Content != "mx2.example.net." {
		t.Fatalf("bad MX post: %#v", posts[1])
	}
	if posts[2].Name != "_xmpp._tcp.chat" || deref(posts[2].Port) != 5222 || deref(posts[2].Weight) != 10 || deref(posts[2].Priority) != 5 {
		t.Fatalf("bad SRV post: %#v", posts[2])
	}
	if derefStr(posts[3].Tag) != "issuewild" || posts[3].Content != "letsencrypt.org" || posts[3].Flags == nil {
		t.Fatalf("bad CAA post: %#v", posts[3])
	}
	if posts[4].Content != `has "quotes" inside` || posts[4].TTL != 0 {
		t.Fatalf("bad TXT post: %#v", posts[4])
	}
	if deref(posts[5].Priority) != 30 || posts[5].Content != "mx3.example.net." {
		t.Fatalf("bad parsed RR post: %#v", posts[5])
	}

	if info, ok := recordInfo(added[0]); !ok || info.ID == "" {
		t.Fatalf("returned record lacks an ID: %#v", added[0])
	}
}

func TestSetRecords(t *testing.T) {
	f, p := newFakeAPI(t)
	keep := f.add(apiRecord{Type: "A", Name: "www", Content: "203.0.113.1", TTL: 3600})
	retune := f.add(apiRecord{Type: "A", Name: "www", Content: "203.0.113.2", TTL: 3600})
	drop := f.add(apiRecord{Type: "A", Name: "www", Content: "203.0.113.3", TTL: 3600})
	other := f.add(apiRecord{Type: "AAAA", Name: "www", Content: "2001:db8::1"})

	recs := []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("203.0.113.1"), TTL: time.Hour},
		libdns.Address{Name: "www", IP: netip.MustParseAddr("203.0.113.2"), TTL: 5 * time.Minute},
		libdns.Address{Name: "www", IP: netip.MustParseAddr("203.0.113.4"), TTL: time.Hour},
	}
	set, err := p.SetRecords(context.Background(), "example.com.", recs)
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if len(set) != 3 {
		t.Fatalf("expected 3 records back, got %d: %#v", len(set), set)
	}
	if len(f.batches) != 1 {
		t.Fatalf("expected a single atomic batch, got %d", len(f.batches))
	}
	b := f.batches[0]
	if len(b.Deletes) != 1 || b.Deletes[0].ID != drop.ID {
		t.Fatalf("unexpected deletes: %#v", b.Deletes)
	}
	if len(b.Patches) != 1 || b.Patches[0].ID != retune.ID || deref(b.Patches[0].TTL) != 300 {
		t.Fatalf("unexpected patches: %#v", b.Patches)
	}
	if len(b.Posts) != 1 || b.Posts[0].Content != "203.0.113.4" {
		t.Fatalf("unexpected posts: %#v", b.Posts)
	}
	if _, ok := f.recs[keep.ID]; !ok {
		t.Fatal("unchanged record was removed")
	}
	if _, ok := f.recs[other.ID]; !ok {
		t.Fatal("record of another type was removed")
	}

	// Setting the same state again changes nothing.
	if _, err := p.SetRecords(context.Background(), "example.com.", recs); err != nil {
		t.Fatalf("second set: %v", err)
	}
	if len(f.batches) != 1 {
		t.Fatalf("expected no further batches, got %d", len(f.batches))
	}
}

func TestDeleteRecordsMatching(t *testing.T) {
	f, p := newFakeAPI(t)
	byID := f.add(apiRecord{Type: "TXT", Name: "a", Content: "one"})
	f.add(apiRecord{Type: "TXT", Name: "b", Content: "two"})
	f.add(apiRecord{Type: "CNAME", Name: "c", Content: "target.example.net"})
	f.add(apiRecord{Type: "A", Name: "wild", Content: "192.0.2.1"})
	f.add(apiRecord{Type: "TXT", Name: "wild", Content: "x"})
	locked := f.add(apiRecord{Type: "A", Name: "cdn", Content: "192.0.2.9", Editable: boolPtr(false)})
	survivor := f.add(apiRecord{Type: "TXT", Name: "b", Content: "keep"})

	recs := []libdns.Record{
		libdns.TXT{Name: "a", Text: "one", ProviderData: RecordInfo{ID: byID.ID}},
		libdns.TXT{Name: "b", Text: "two"},
		libdns.CNAME{Name: "c", Target: "TARGET.example.net."}, // case and trailing dot ignored
		libdns.RR{Name: "wild"},                                // every record named "wild"
		libdns.RR{Name: "cdn"},                                 // not editable: skipped
		libdns.TXT{Name: "missing", Text: "nothing"},           // ignored
	}
	deleted, err := p.DeleteRecords(context.Background(), "example.com.", recs)
	if err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(deleted) != 5 {
		t.Fatalf("expected 5 deleted, got %d: %#v", len(deleted), deleted)
	}
	if len(f.batches) != 1 || len(f.batches[0].Deletes) != 5 {
		t.Fatalf("expected one batch of 5 deletes, got %#v", f.batches)
	}
	if len(f.recs) != 2 {
		t.Fatalf("expected 2 records left, got %#v", f.recs)
	}
	if _, ok := f.recs[locked.ID]; !ok {
		t.Fatal("read-only record was deleted")
	}
	if _, ok := f.recs[survivor.ID]; !ok {
		t.Fatal("unrelated record was deleted")
	}
}

func TestListZones(t *testing.T) {
	_, p := newFakeAPI(t)
	zones, err := p.ListZones(context.Background())
	if err != nil {
		t.Fatalf("list zones: %v", err)
	}
	if len(zones) != 1 || zones[0].Name != "example.com." {
		t.Fatalf("unexpected zones: %#v", zones)
	}
}

func TestRetriesAfterRateLimit(t *testing.T) {
	f, p := newFakeAPI(t)
	f.rateLimitNext = true
	if _, err := p.GetRecords(context.Background(), "example.com."); err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	if len(f.requests) != 2 {
		t.Fatalf("expected 2 requests, got %v", f.requests)
	}
}

func TestAPIErrors(t *testing.T) {
	f, p := newFakeAPI(t)

	_, err := p.GetRecords(context.Background(), "other.org")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 404 || apiErr.Code() != "zone_not_found" {
		t.Fatalf("expected zone_not_found, got %v", err)
	}

	f.token = "dns_rotated"
	_, err = p.GetRecords(context.Background(), "example.com")
	if !errors.As(err, &apiErr) || apiErr.Code() != "invalid_token" {
		t.Fatalf("expected invalid_token, got %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 401 invalid_token") {
		t.Fatalf("unhelpful error message: %v", err)
	}
}

func TestSplitBatch(t *testing.T) {
	var req batchRequest
	for i := 0; i < 300; i++ {
		req.Deletes = append(req.Deletes, recordID{ID: strconv.Itoa(i)})
		req.Posts = append(req.Posts, apiRecord{Type: "A", Content: "192.0.2.1"})
	}
	chunks := splitBatch(req)
	if len(chunks) != 2 || chunks[0].size() != 500 || chunks[1].size() != 100 {
		t.Fatalf("unexpected chunks: %d", len(chunks))
	}
	if len(chunks[0].Deletes) != 300 || len(chunks[0].Posts) != 200 {
		t.Fatalf("deletes must come first: %d deletes, %d posts", len(chunks[0].Deletes), len(chunks[0].Posts))
	}
}

func strPtr(s string) *string { return &s }
