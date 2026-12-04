// Package enzonix is a Caddy DNS provider module and libdns implementation
// for Enzonix Premium DNS, using the Enzonix DNS API v1
// (https://dns.enzonix.com/v1).
package enzonix

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"go.uber.org/zap"
)

// Version is the version of this module, sent in the User-Agent header.
const Version = "2.0.0"

const defaultTimeout = 30 * time.Second

// Provider implements the libdns interfaces for Enzonix Premium DNS.
//
// ACME DNS-01 challenge records (TXT records named _acme-challenge or
// _acme-challenge.<sub>) are added and removed through the API's
// /acme/present and /acme/cleanup endpoints, so a token with the
// "Certificates only" permission is enough to obtain certificates. All other
// changes need a "Read & write" token.
type Provider struct {
	// APIToken is an Enzonix DNS API token (dns_…). Required.
	APIToken string `json:"api_token,omitempty"`

	// Deprecated: use APIToken. Accepted for configs written for v1.
	APIKey string `json:"api_key,omitempty"`

	// APIEndpoint overrides the API base URL. Defaults to
	// https://dns.enzonix.com/v1.
	APIEndpoint string `json:"api_endpoint,omitempty"`

	// Timeout is the HTTP timeout of a single API request. Defaults to 30s.
	Timeout caddy.Duration `json:"timeout,omitempty"`

	client *client
	logger *zap.Logger
}

// Ensure Provider conforms to the required interfaces.
var (
	_ caddy.Provisioner     = (*Provider)(nil)
	_ caddy.Validator       = (*Provider)(nil)
	_ certmagic.DNSProvider = (*Provider)(nil)
	_ caddyfile.Unmarshaler = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
	_ libdns.ZoneLister     = (*Provider)(nil)
)

func init() {
	caddy.RegisterModule(&Provider{})
}

// CaddyModule returns the Caddy module information.
func (*Provider) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "dns.providers.enzonix",
		New: func() caddy.Module { return new(Provider) },
	}
}

// Provision sets up the provider.
func (p *Provider) Provision(ctx caddy.Context) error {
	p.logger = ctx.Logger(p)
	repl := caddy.NewReplacer()

	if p.APIToken == "" && p.APIKey != "" {
		p.logger.Warn("the api_key option is deprecated; use api_token")
		p.APIToken = p.APIKey
	}
	p.APIToken = strings.TrimSpace(repl.ReplaceAll(p.APIToken, ""))
	p.APIKey = ""
	p.APIEndpoint = strings.TrimSpace(repl.ReplaceAll(p.APIEndpoint, ""))

	if p.APIToken == "" {
		return errors.New("enzonix: api_token is required")
	}
	if !strings.HasPrefix(p.APIToken, "dns_") {
		p.logger.Warn("Enzonix DNS API tokens start with dns_; create one on the Domains page under DNS API")
	}

	p.init()
	return nil
}

// init creates the API client if it doesn't exist yet. It lets the provider
// be used as a plain libdns provider outside of Caddy.
func (p *Provider) init() {
	if p.client != nil {
		return
	}
	token := p.APIToken
	if token == "" {
		token = p.APIKey
	}
	timeout := time.Duration(p.Timeout)
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	p.client = newClient(p.APIEndpoint, strings.TrimSpace(token), &http.Client{Timeout: timeout})
}

// Validate ensures the configuration is valid.
func (p *Provider) Validate() error {
	if p.APIToken == "" {
		return errors.New("enzonix: api_token is required")
	}
	return nil
}

// UnmarshalCaddyfile sets up the provider from Caddyfile tokens. Syntax:
//
//	enzonix [<api_token>] {
//	    api_token <api_token>
//	    endpoint  <url>
//	    timeout   <duration>
//	}
func (p *Provider) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		if d.NextArg() {
			p.APIToken = d.Val()
		}
		if d.NextArg() {
			return d.ArgErr()
		}

		for d.NextBlock(0) {
			switch d.Val() {
			case "api_token", "api_key":
				if !d.NextArg() {
					return d.ArgErr()
				}
				if p.APIToken != "" {
					return d.Err("API token already set")
				}
				p.APIToken = d.Val()
			case "endpoint":
				if !d.NextArg() {
					return d.ArgErr()
				}
				p.APIEndpoint = d.Val()
			case "timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				dur, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return d.Errf("invalid duration for timeout: %v", err)
				}
				p.Timeout = caddy.Duration(dur)
			default:
				return d.Errf("unrecognized subdirective: %s", d.Val())
			}
			if d.NextArg() {
				return d.ArgErr()
			}
		}
	}
	return nil
}

// ListZones returns the Premium DNS zones the token can use.
func (p *Provider) ListZones(ctx context.Context) ([]libdns.Zone, error) {
	p.init()
	zones, err := p.client.listZones(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Zone, 0, len(zones))
	for _, z := range zones {
		out = append(out, libdns.Zone{Name: ensureTrailingDot(z.Name)})
	}
	return out, nil
}

// GetRecords returns all records of the zone. SOA and apex NS records are
// managed by Enzonix and are not included.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	p.init()
	recs, err := p.client.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		out = append(out, fromAPIRecord(zone, r))
	}
	return out, nil
}

// AppendRecords adds records to the zone and returns the records added.
//
// ACME challenge TXT records go through /acme/present. All other records are
// created in a single atomic batch.
func (p *Provider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.init()
	out := make([]libdns.Record, 0, len(recs))

	var posts []apiRecord
	for _, rec := range recs {
		rr := rec.RR()
		if isACMEChallenge(rr) {
			fqdn := libdns.AbsoluteName(rr.Name, ensureTrailingDot(canonicalZone(zone)))
			if err := p.client.acmePresent(ctx, fqdn, rr.Data); err != nil {
				return out, fmt.Errorf("enzonix: present ACME challenge %s: %w", fqdn, err)
			}
			p.debug("presented ACME challenge", zap.String("fqdn", fqdn))
			// The API always creates challenge records with a 60s TTL.
			out = append(out, libdns.TXT{Name: rr.Name, TTL: 60 * time.Second, Text: rr.Data})
			continue
		}

		body, err := toAPIRecord(rec)
		if err != nil {
			return out, err
		}
		posts = append(posts, body)
	}

	if len(posts) == 0 {
		return out, nil
	}
	res, err := p.client.batch(ctx, zone, batchRequest{Posts: posts})
	if err != nil {
		return out, fmt.Errorf("enzonix: create records in %s: %w", canonicalZone(zone), err)
	}
	for _, r := range res.Posts {
		out = append(out, fromAPIRecord(zone, r))
	}
	return out, nil
}

// SetRecords makes each RRset (name and type) named in recs contain exactly
// the given records: missing ones are created, changed TTLs and fields are
// updated, and other records of that name and type are deleted. RRsets not
// named in recs are left alone. All changes are sent as one atomic batch.
func (p *Provider) SetRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.init()
	if len(recs) == 0 {
		return nil, nil
	}

	existing, err := p.client.listRecords(ctx, zone)
	if err != nil {
		return nil, err
	}

	byKey := map[string][]apiRecord{}
	for _, e := range existing {
		k := keyOf(fromAPIRecord(zone, e).RR())
		byKey[k] = append(byKey[k], e)
	}

	var (
		req       batchRequest
		unchanged []libdns.Record
		used      = map[string]bool{}
		wanted    = map[string]bool{}
	)

	for _, rec := range recs {
		rr := rec.RR()
		k := keyOf(rr)
		wanted[k] = true

		body, err := toAPIRecord(rec)
		if err != nil {
			return nil, err
		}

		var match *apiRecord
		for i := range byKey[k] {
			e := &byKey[k][i]
			if !used[e.ID] && sameValue(fromAPIRecord(zone, *e), rec) {
				match = e
				break
			}
		}
		if match == nil {
			req.Posts = append(req.Posts, body)
			continue
		}

		used[match.ID] = true
		if patch, changed := diffRecord(*match, body); changed {
			req.Patches = append(req.Patches, patch)
		} else {
			unchanged = append(unchanged, fromAPIRecord(zone, *match))
		}
	}

	for k := range wanted {
		for _, e := range byKey[k] {
			if !used[e.ID] {
				req.Deletes = append(req.Deletes, recordID{ID: e.ID})
			}
		}
	}

	out := unchanged
	if req.size() == 0 {
		return out, nil
	}
	res, err := p.client.batch(ctx, zone, req)
	if err != nil {
		return nil, fmt.Errorf("enzonix: set records in %s: %w", canonicalZone(zone), err)
	}
	for _, r := range res.Patches {
		out = append(out, fromAPIRecord(zone, r))
	}
	for _, r := range res.Posts {
		out = append(out, fromAPIRecord(zone, r))
	}
	return out, nil
}

// DeleteRecords deletes the given records from the zone and returns the
// records that were deleted. Following libdns, a record's type, value and TTL
// are only compared when set, so a record with only a name deletes every
// record of that name. Records that don't exist are ignored.
//
// ACME challenge TXT records with a value go through /acme/cleanup.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.init()
	out := make([]libdns.Record, 0, len(recs))

	var (
		existing []apiRecord
		loaded   bool
		req      batchRequest
		deleted  []libdns.Record
		seen     = map[string]bool{}
	)

	for _, rec := range recs {
		rr := rec.RR()

		if isACMEChallenge(rr) && rr.Data != "" {
			fqdn := libdns.AbsoluteName(rr.Name, ensureTrailingDot(canonicalZone(zone)))
			if err := p.client.acmeCleanup(ctx, fqdn, rr.Data); err != nil {
				var apiErr *APIError
				if errors.As(err, &apiErr) && apiErr.Code() == "record_not_found" {
					continue
				}
				return out, fmt.Errorf("enzonix: clean up ACME challenge %s: %w", fqdn, err)
			}
			p.debug("cleaned up ACME challenge", zap.String("fqdn", fqdn))
			out = append(out, rec)
			continue
		}

		if info, ok := recordInfo(rec); ok && info.ID != "" {
			if !seen[info.ID] {
				seen[info.ID] = true
				req.Deletes = append(req.Deletes, recordID{ID: info.ID})
				deleted = append(deleted, rec)
			}
			continue
		}

		if !loaded {
			var err error
			if existing, err = p.client.listRecords(ctx, zone); err != nil {
				return out, err
			}
			loaded = true
		}

		for _, e := range existing {
			if seen[e.ID] {
				continue
			}
			candidate := fromAPIRecord(zone, e)
			if !matchesForDelete(candidate, rec) {
				continue
			}
			if e.Editable != nil && !*e.Editable {
				p.warn("not deleting record that can't be changed through the API",
					zap.String("name", candidate.RR().Name),
					zap.String("type", e.Type),
					zap.String("reason", derefStr(e.ReadonlyReason)))
				continue
			}
			seen[e.ID] = true
			req.Deletes = append(req.Deletes, recordID{ID: e.ID})
			deleted = append(deleted, candidate)
		}
	}

	if req.size() == 0 {
		return out, nil
	}
	if _, err := p.client.batch(ctx, zone, req); err != nil {
		return out, fmt.Errorf("enzonix: delete records in %s: %w", canonicalZone(zone), err)
	}
	return append(out, deleted...), nil
}

// matchesForDelete applies the libdns matching rules for DeleteRecords.
func matchesForDelete(candidate, target libdns.Record) bool {
	c, t := candidate.RR(), target.RR()
	if !strings.EqualFold(apiName(c.Name), apiName(t.Name)) {
		return false
	}
	if t.Type != "" && !strings.EqualFold(c.Type, t.Type) {
		return false
	}
	if t.TTL != 0 && c.TTL != t.TTL {
		return false
	}
	if t.Data != "" && !sameValue(candidate, target) {
		return false
	}
	return true
}

// diffRecord returns a patch with the fields of want that differ from have.
func diffRecord(have, want apiRecord) (recordPatch, bool) {
	patch := recordPatch{ID: have.ID}
	changed := false

	if want.TTL > 0 && want.TTL != have.TTL {
		patch.TTL = intPtr(want.TTL)
		changed = true
	}
	setInt := func(dst **int, w, h *int) {
		if w != nil && (h == nil || *w != *h) {
			*dst = intPtr(*w)
			changed = true
		}
	}
	setInt(&patch.Priority, want.Priority, have.Priority)
	setInt(&patch.Weight, want.Weight, have.Weight)
	setInt(&patch.Port, want.Port, have.Port)
	setInt(&patch.Flags, want.Flags, have.Flags)
	if want.Tag != nil && (have.Tag == nil || !strings.EqualFold(*want.Tag, *have.Tag)) {
		patch.Tag = want.Tag
		changed = true
	}
	return patch, changed
}

func (p *Provider) debug(msg string, fields ...zap.Field) {
	if p.logger != nil {
		p.logger.Debug(msg, fields...)
	}
}

func (p *Provider) warn(msg string, fields ...zap.Field) {
	if p.logger != nil {
		p.logger.Warn(msg, fields...)
	}
}
