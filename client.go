package enzonix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultEndpoint is the base URL of the Enzonix DNS API.
	DefaultEndpoint = "https://dns.enzonix.com/v1"

	// maxBatchOperations is the most operations the API accepts in one batch.
	maxBatchOperations = 500

	// maxPerPage is the largest page size the records list accepts.
	maxPerPage = 500

	// maxAttempts bounds how often a request is tried when the API asks us to
	// slow down (429) or reports a temporary upstream problem (502).
	maxAttempts = 4

	// maxRetryWait caps how long a single Retry-After is honoured.
	maxRetryWait = 60 * time.Second
)

// APIErrorDetail is one entry of the "errors" list in an API response.
type APIErrorDetail struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Field     string `json:"field,omitempty"`
	Operation string `json:"operation,omitempty"`
}

// APIError is returned when the Enzonix DNS API answers with success=false.
// Check Code (stable) rather than the message text (written for people).
type APIError struct {
	StatusCode int
	Errors     []APIErrorDetail
}

// Code returns the machine-readable code of the first error, such as
// "insufficient_scope" or "zone_not_found".
func (e *APIError) Code() string {
	if len(e.Errors) == 0 {
		return ""
	}
	return e.Errors[0].Code
}

func (e *APIError) Error() string {
	if len(e.Errors) == 0 {
		return fmt.Sprintf("enzonix: HTTP %d", e.StatusCode)
	}
	parts := make([]string, 0, len(e.Errors))
	for _, d := range e.Errors {
		s := d.Code
		if d.Message != "" {
			s += ": " + d.Message
		}
		var where []string
		if d.Operation != "" {
			where = append(where, d.Operation)
		}
		if d.Field != "" {
			where = append(where, "field "+d.Field)
		}
		if len(where) > 0 {
			s += " (" + strings.Join(where, ", ") + ")"
		}
		parts = append(parts, s)
	}
	return fmt.Sprintf("enzonix: HTTP %d %s", e.StatusCode, strings.Join(parts, "; "))
}

// envelope is the common shape of every JSON response.
type envelope struct {
	Success    bool             `json:"success"`
	Errors     []APIErrorDetail `json:"errors"`
	Result     json.RawMessage  `json:"result"`
	ResultInfo *resultInfo      `json:"result_info,omitempty"`
}

type resultInfo struct {
	Page       int `json:"page"`
	PerPage    int `json:"per_page"`
	Count      int `json:"count"`
	TotalCount int `json:"total_count"`
	TotalPages int `json:"total_pages"`
}

// apiZone is a zone as returned by GET /zones.
type apiZone struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	ReadOnly bool   `json:"read_only"`
}

// apiRecord is the record object of the API.
type apiRecord struct {
	ID             string  `json:"id,omitempty"`
	Type           string  `json:"type,omitempty"`
	Name           string  `json:"name,omitempty"`
	FQDN           string  `json:"fqdn,omitempty"`
	Content        string  `json:"content,omitempty"`
	TTL            int     `json:"ttl,omitempty"`
	Priority       *int    `json:"priority,omitempty"`
	Weight         *int    `json:"weight,omitempty"`
	Port           *int    `json:"port,omitempty"`
	Flags          *int    `json:"flags,omitempty"`
	Tag            *string `json:"tag,omitempty"`
	Disabled       bool    `json:"disabled,omitempty"`
	Comment        *string `json:"comment,omitempty"`
	Editable       *bool   `json:"editable,omitempty"`
	ReadonlyReason *string `json:"readonly_reason,omitempty"`
}

// recordPatch is the body of a patch operation: only the set fields change.
type recordPatch struct {
	ID       string  `json:"id"`
	Content  *string `json:"content,omitempty"`
	TTL      *int    `json:"ttl,omitempty"`
	Priority *int    `json:"priority,omitempty"`
	Weight   *int    `json:"weight,omitempty"`
	Port     *int    `json:"port,omitempty"`
	Flags    *int    `json:"flags,omitempty"`
	Tag      *string `json:"tag,omitempty"`
}

type recordID struct {
	ID string `json:"id"`
}

type batchRequest struct {
	Deletes []recordID    `json:"deletes,omitempty"`
	Patches []recordPatch `json:"patches,omitempty"`
	Posts   []apiRecord   `json:"posts,omitempty"`
}

func (b batchRequest) size() int { return len(b.Deletes) + len(b.Patches) + len(b.Posts) }

type batchResult struct {
	Deletes []recordID  `json:"deletes"`
	Patches []apiRecord `json:"patches"`
	Puts    []apiRecord `json:"puts"`
	Posts   []apiRecord `json:"posts"`
}

type acmeChallenge struct {
	FQDN  string `json:"fqdn"`
	Value string `json:"value"`
}

// client is a minimal client for the Enzonix DNS API v1.
type client struct {
	baseURL    string
	token      string
	httpClient *http.Client
	userAgent  string
	// sleep waits between retries; replaced in tests.
	sleep func(ctx context.Context, d time.Duration) error
}

func newClient(baseURL, token string, httpClient *http.Client) *client {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		baseURL = DefaultEndpoint
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &client{
		baseURL:    baseURL,
		token:      token,
		httpClient: httpClient,
		userAgent:  "dns-caddy/" + Version + " (+https://github.com/Enzonix-LLC/dns-caddy)",
		sleep:      sleepCtx,
	}
}

func zonePath(zone string, rest ...string) string {
	p := "/zones/" + url.PathEscape(canonicalZone(zone))
	for _, r := range rest {
		p += "/" + r
	}
	return p
}

// listZones returns every zone the token can see.
func (c *client) listZones(ctx context.Context) ([]apiZone, error) {
	var zones []apiZone
	_, err := c.do(ctx, http.MethodGet, "/zones", nil, nil, &zones)
	return zones, err
}

// listRecords returns every record of a zone, following pagination.
func (c *client) listRecords(ctx context.Context, zone string) ([]apiRecord, error) {
	var all []apiRecord
	for page := 1; ; page++ {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("per_page", strconv.Itoa(maxPerPage))

		var recs []apiRecord
		info, err := c.do(ctx, http.MethodGet, zonePath(zone, "records"), q, nil, &recs)
		if err != nil {
			return nil, err
		}
		all = append(all, recs...)

		if info == nil || info.TotalPages <= page || len(recs) == 0 {
			return all, nil
		}
	}
}

// batch applies a set of changes. Each request of at most 500 operations is
// all or nothing on the server; larger change sets are split.
func (c *client) batch(ctx context.Context, zone string, req batchRequest) (batchResult, error) {
	var out batchResult
	for _, chunk := range splitBatch(req) {
		var res batchResult
		if _, err := c.do(ctx, http.MethodPost, zonePath(zone, "records", "batch"), nil, chunk, &res); err != nil {
			return out, err
		}
		out.Deletes = append(out.Deletes, res.Deletes...)
		out.Patches = append(out.Patches, res.Patches...)
		out.Puts = append(out.Puts, res.Puts...)
		out.Posts = append(out.Posts, res.Posts...)
	}
	return out, nil
}

// splitBatch cuts a batch into requests the API accepts, keeping the order
// deletes, patches, posts so a record can be replaced under the same name.
func splitBatch(req batchRequest) []batchRequest {
	if req.size() <= maxBatchOperations {
		return []batchRequest{req}
	}
	var chunks []batchRequest
	var cur batchRequest
	flush := func() {
		if cur.size() > 0 {
			chunks = append(chunks, cur)
			cur = batchRequest{}
		}
	}
	for _, d := range req.Deletes {
		cur.Deletes = append(cur.Deletes, d)
		if cur.size() == maxBatchOperations {
			flush()
		}
	}
	for _, p := range req.Patches {
		cur.Patches = append(cur.Patches, p)
		if cur.size() == maxBatchOperations {
			flush()
		}
	}
	for _, p := range req.Posts {
		cur.Posts = append(cur.Posts, p)
		if cur.size() == maxBatchOperations {
			flush()
		}
	}
	flush()
	return chunks
}

// acmePresent adds an _acme-challenge TXT record. Works with "Certificates
// only" tokens. Presenting the same value twice does not duplicate it.
func (c *client) acmePresent(ctx context.Context, fqdn, value string) error {
	_, err := c.do(ctx, http.MethodPost, "/acme/present", nil, acmeChallenge{FQDN: fqdn, Value: value}, nil)
	return err
}

// acmeCleanup removes the _acme-challenge TXT record with exactly this value.
func (c *client) acmeCleanup(ctx context.Context, fqdn, value string) error {
	_, err := c.do(ctx, http.MethodPost, "/acme/cleanup", nil, acmeChallenge{FQDN: fqdn, Value: value}, nil)
	return err
}

// do sends one request, retrying on 429 and temporary 502 errors, and decodes
// the result field of the response envelope into out (if not nil).
func (c *client) do(ctx context.Context, method, path string, query url.Values, body, out any) (*resultInfo, error) {
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			return nil, fmt.Errorf("enzonix: encode request: %w", err)
		}
	}

	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	for attempt := 1; ; attempt++ {
		info, retryAfter, err := c.doOnce(ctx, method, u, payload, out)
		if err == nil {
			return info, nil
		}
		if retryAfter < 0 || attempt >= maxAttempts {
			return nil, err
		}
		if serr := c.sleep(ctx, retryAfter); serr != nil {
			return nil, errors.Join(err, serr)
		}
	}
}

// doOnce performs a single HTTP exchange. A non-negative retryAfter means the
// error is temporary and the request may be sent again after that long.
func (c *client) doOnce(ctx context.Context, method, u string, payload []byte, out any) (*resultInfo, time.Duration, error) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bodyReader)
	if err != nil {
		return nil, -1, fmt.Errorf("enzonix: build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, -1, fmt.Errorf("enzonix: %s %s: %w", method, redactURL(u), err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, -1, fmt.Errorf("enzonix: read response: %w", err)
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		apiErr := &APIError{StatusCode: resp.StatusCode, Errors: []APIErrorDetail{{
			Code:    "invalid_response",
			Message: fmt.Sprintf("unexpected %s response: %s", resp.Header.Get("Content-Type"), truncate(string(raw), 200)),
		}}}
		return nil, retryDelay(resp, apiErr), apiErr
	}

	if !env.Success || resp.StatusCode >= 400 {
		apiErr := &APIError{StatusCode: resp.StatusCode, Errors: env.Errors}
		return nil, retryDelay(resp, apiErr), apiErr
	}

	if out != nil && len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return nil, -1, fmt.Errorf("enzonix: decode result: %w", err)
		}
	}
	return env.ResultInfo, 0, nil
}

// retryDelay says whether, and after how long, a failed request may be retried.
func retryDelay(resp *http.Response, apiErr *APIError) time.Duration {
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		wait := 5 * time.Second
		if s := resp.Header.Get("Retry-After"); s != "" {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n >= 0 {
				wait = time.Duration(n) * time.Second
			}
		}
		return min(wait, maxRetryWait)
	case resp.StatusCode == http.StatusBadGateway && apiErr.Code() == "upstream_error":
		// "partially_applied" is also a 502 but must not be retried.
		return 2 * time.Second
	default:
		return -1
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func redactURL(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
