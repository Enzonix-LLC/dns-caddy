package enzonix

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/libdns/libdns"
)

// RecordInfo is stored in the ProviderData field of records returned by this
// provider. It carries the Enzonix record ID and a few API-only fields.
type RecordInfo struct {
	ID       string
	Editable bool
	Disabled bool
	Comment  string
	// Weight is the optional routing weight (0 to 100) of A, AAAA and CNAME
	// records, or nil if unset.
	Weight *int
}

// acmeChallengeLabel is the label used for ACME DNS-01 challenge records.
const acmeChallengeLabel = "_acme-challenge"

// isACMEChallenge reports whether a record is an ACME DNS-01 challenge, which
// is managed through /acme/present and /acme/cleanup.
func isACMEChallenge(rr libdns.RR) bool {
	if !strings.EqualFold(rr.Type, "TXT") {
		return false
	}
	name := strings.ToLower(rr.Name)
	return name == acmeChallengeLabel || strings.HasPrefix(name, acmeChallengeLabel+".")
}

// toAPIRecord converts a libdns record into the body of a create request.
func toAPIRecord(record libdns.Record) (apiRecord, error) {
	rr := record.RR()
	typ := strings.ToUpper(strings.TrimSpace(rr.Type))
	if typ == "" {
		return apiRecord{}, fmt.Errorf("enzonix: record %q has no type", rr.Name)
	}

	out := apiRecord{
		Type: typ,
		Name: apiName(rr.Name),
	}
	if ttl := int(rr.TTL / time.Second); ttl > 0 {
		out.TTL = ttl
	}

	// Work from the typed form so each field lands in its own API field.
	parsed := record
	if plain, ok := record.(libdns.RR); ok {
		if p, err := plain.Parse(); err == nil {
			parsed = p
		}
	}

	switch r := parsed.(type) {
	case libdns.Address:
		out.Content = r.IP.String()
		out.Weight = infoWeight(r.ProviderData)
	case libdns.CNAME:
		out.Content = r.Target
		out.Weight = infoWeight(r.ProviderData)
	case libdns.TXT:
		out.Content = r.Text
	case libdns.MX:
		out.Content = r.Target
		out.Priority = intPtr(int(r.Preference))
	case libdns.SRV:
		out.Content = r.Target
		out.Priority = intPtr(int(r.Priority))
		out.Weight = intPtr(int(r.Weight))
		out.Port = intPtr(int(r.Port))
	case libdns.CAA:
		out.Content = r.Value
		out.Flags = intPtr(int(r.Flags))
		tag := r.Tag
		out.Tag = &tag
	case libdns.NS:
		out.Content = r.Target
	case libdns.ServiceBinding:
		// The API stores only the target hostname of SVCB/HTTPS records.
		out.Content = r.Target
	default:
		out.Content = rr.Data
	}

	if out.Content == "" {
		return apiRecord{}, fmt.Errorf("enzonix: %s record %q has no value", typ, rr.Name)
	}
	return out, nil
}

// fromAPIRecord converts an API record into the matching libdns type, with a
// RecordInfo in ProviderData where the type supports it.
func fromAPIRecord(zone string, rec apiRecord) libdns.Record {
	info := RecordInfo{
		ID:       rec.ID,
		Editable: rec.Editable == nil || *rec.Editable,
		Disabled: rec.Disabled,
		Weight:   rec.Weight,
	}
	if rec.Comment != nil {
		info.Comment = *rec.Comment
	}

	name := relativeName(zone, rec)
	ttl := time.Duration(rec.TTL) * time.Second
	typ := strings.ToUpper(rec.Type)

	switch typ {
	case "A", "AAAA":
		if ip, err := netip.ParseAddr(rec.Content); err == nil {
			return libdns.Address{Name: name, TTL: ttl, IP: ip, ProviderData: info}
		}
	case "CNAME":
		return libdns.CNAME{Name: name, TTL: ttl, Target: fqdnDot(rec.Content), ProviderData: info}
	case "TXT":
		return libdns.TXT{Name: name, TTL: ttl, Text: rec.Content, ProviderData: info}
	case "MX":
		return libdns.MX{Name: name, TTL: ttl, Preference: uint16(deref(rec.Priority)), Target: fqdnDot(rec.Content), ProviderData: info}
	case "NS":
		return libdns.NS{Name: name, TTL: ttl, Target: fqdnDot(rec.Content), ProviderData: info}
	case "CAA":
		return libdns.CAA{Name: name, TTL: ttl, Flags: uint8(deref(rec.Flags)), Tag: derefStr(rec.Tag), Value: rec.Content, ProviderData: info}
	case "SRV":
		service, transport, rest := splitSRVName(name)
		return libdns.SRV{
			Service:      service,
			Transport:    transport,
			Name:         rest,
			TTL:          ttl,
			Priority:     uint16(deref(rec.Priority)),
			Weight:       uint16(deref(rec.Weight)),
			Port:         uint16(deref(rec.Port)),
			Target:       fqdnDot(rec.Content),
			ProviderData: info,
		}
	}

	// PTR, TLSA, SVCB, HTTPS, Redirect and anything else.
	data := rec.Content
	if typ == "PTR" {
		data = fqdnDot(data)
	}
	return libdns.RR{Name: name, TTL: ttl, Type: typ, Data: data}
}

// recordInfo extracts the RecordInfo a record carries, if any.
func recordInfo(record libdns.Record) (RecordInfo, bool) {
	var pd any
	switch r := record.(type) {
	case libdns.Address:
		pd = r.ProviderData
	case libdns.CNAME:
		pd = r.ProviderData
	case libdns.TXT:
		pd = r.ProviderData
	case libdns.MX:
		pd = r.ProviderData
	case libdns.NS:
		pd = r.ProviderData
	case libdns.CAA:
		pd = r.ProviderData
	case libdns.SRV:
		pd = r.ProviderData
	case libdns.ServiceBinding:
		pd = r.ProviderData
	}
	switch v := pd.(type) {
	case RecordInfo:
		return v, true
	case *RecordInfo:
		if v != nil {
			return *v, true
		}
	}
	return RecordInfo{}, false
}

func infoWeight(pd any) *int {
	switch v := pd.(type) {
	case RecordInfo:
		return v.Weight
	case *RecordInfo:
		if v != nil {
			return v.Weight
		}
	}
	return nil
}

// relativeName returns the libdns-style name ("@" for the apex) of a record.
func relativeName(zone string, rec apiRecord) string {
	if rec.FQDN != "" {
		return libdns.RelativeName(strings.ToLower(rec.FQDN), ensureTrailingDot(canonicalZone(zone)))
	}
	if rec.Name == "" {
		return "@"
	}
	return strings.ToLower(rec.Name)
}

// apiName converts a libdns relative name into the API's form.
func apiName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "@"
	}
	return name
}

// splitSRVName splits "_sip._tcp.office" into "sip", "tcp", "office".
func splitSRVName(name string) (service, transport, rest string) {
	parts := strings.SplitN(name, ".", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "_") || !strings.HasPrefix(parts[1], "_") {
		return "", "", name
	}
	rest = "@"
	if len(parts) == 3 && parts[2] != "" {
		rest = parts[2]
	}
	return strings.TrimPrefix(parts[0], "_"), strings.TrimPrefix(parts[1], "_"), rest
}

// keyOf identifies the RRset a record belongs to.
func keyOf(rr libdns.RR) string {
	return strings.ToLower(apiName(rr.Name)) + "\x00" + strings.ToUpper(rr.Type)
}

// sameData reports whether two record values are the same, ignoring case and
// trailing dots in hostnames (the API treats "host" and "host." alike).
func sameData(typ, a, b string) bool {
	switch strings.ToUpper(typ) {
	case "TXT", "CAA", "Redirect", "REDIRECT":
		return a == b
	}
	return normalizeData(a) == normalizeData(b)
}

func normalizeData(s string) string {
	fields := strings.Fields(strings.ToLower(s))
	for i, f := range fields {
		fields[i] = strings.TrimSuffix(f, ".")
	}
	return strings.Join(fields, " ")
}

// sameValue compares the values of two records, field by field for the types
// whose RDATA has several parts.
func sameValue(a, b libdns.Record) bool {
	ra, rb := a.RR(), b.RR()
	if !strings.EqualFold(ra.Type, rb.Type) {
		return false
	}
	if strings.EqualFold(ra.Type, "CAA") {
		ca, okA := asCAA(a)
		cb, okB := asCAA(b)
		if okA && okB {
			return ca.Flags == cb.Flags && strings.EqualFold(ca.Tag, cb.Tag) && ca.Value == cb.Value
		}
	}
	return sameData(ra.Type, ra.Data, rb.Data)
}

func asCAA(r libdns.Record) (libdns.CAA, bool) {
	if c, ok := r.(libdns.CAA); ok {
		return c, true
	}
	p, err := r.RR().Parse()
	if err != nil {
		return libdns.CAA{}, false
	}
	c, ok := p.(libdns.CAA)
	return c, ok
}

func fqdnDot(host string) string {
	host = strings.TrimSpace(host)
	if host == "" || strings.HasSuffix(host, ".") {
		return host
	}
	return host + "."
}

func intPtr(v int) *int { return &v }

func deref(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func canonicalZone(zone string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(zone), "."))
}

func ensureTrailingDot(zone string) string {
	zone = strings.TrimSpace(zone)
	if zone == "" || strings.HasSuffix(zone, ".") {
		return zone
	}
	return zone + "."
}
