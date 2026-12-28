package sources

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	errorutil "github.com/projectdiscovery/utils/errors"
	"golang.org/x/net/http2"
)

// DefaultRateLimits of all/most of sources are hardcoded by default to improve performance
// engine is not present in default ratelimits then user given ratelimit from cli options is used
var DefaultRateLimits = map[string]*ratelimit.Options{
	"shodan":     {Key: "shodan", MaxCount: 1, Duration: time.Second},
	"shodan-idb": {Key: "shodan-idb", MaxCount: 1, Duration: time.Second},
	"fofa":       {Key: "fofa", MaxCount: 1, Duration: time.Second},
	"censys":     {Key: "censys", MaxCount: 1, Duration: 3 * time.Second},
	"quake":      {Key: "quake", MaxCount: 1, Duration: time.Second},
	"hunter":     {Key: "hunter", MaxCount: 15, Duration: time.Second},
	"zoomeye":    {Key: "zoomeye", MaxCount: 1, Duration: time.Second},
	"netlas":     {Key: "netlas", MaxCount: 1, Duration: time.Second},
	"criminalip": {Key: "criminalip", MaxCount: 1, Duration: time.Second},
	"publicwww":  {Key: "publicwww", MaxCount: 1, Duration: time.Minute},
	"hunterhow":  {Key: "hunterhow", MaxCount: 1, Duration: 3 * time.Second},
	"google":     {Key: "google", MaxCount: 1, Duration: 3 * time.Second},
	"odin":       {Key: "odin", MaxCount: 1, Duration: time.Second},
	"onyphe":     {Key: "onyphe", MaxCount: 1, Duration: time.Second},
	"driftnet":   {Key: "driftnet", MaxCount: 5, Duration: time.Second},
	"greynoise":  {Key: "greynoise", MaxCount: 1, Duration: time.Second},
}

const (
	maxRetryAfter        = 5 * time.Minute
	maxErrorBodySnippet  = 4096
	maxErrorBodyDrain    = 64 << 10
	MaxResponseBodyBytes = 16 << 20
	maxBodyCloseDrain    = 4096
)

type HTTPStatusError struct {
	StatusCode  int
	RetryAfter  time.Duration
	URL         string
	BodySnippet string
}

func (e *HTTPStatusError) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("unexpected status code %d received from %s", e.StatusCode, e.URL)
}

func (e *HTTPStatusError) HTTPStatusCode() int {
	if e == nil {
		return 0
	}
	return e.StatusCode
}

func (e *HTTPStatusError) RetryAfterDuration() time.Duration {
	if e == nil {
		return 0
	}
	return e.RetryAfter
}

func (e *HTTPStatusError) ErrorBodySnippet() string {
	if e == nil {
		return ""
	}
	return e.BodySnippet
}

func DrainAndClose(body io.ReadCloser) error {
	if body == nil {
		return nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxBodyCloseDrain))
	return body.Close()
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		maxSecs := int64(maxRetryAfter / time.Second)
		if secs >= maxSecs {
			return maxRetryAfter
		}
		return time.Duration(secs) * time.Second
	} else if errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(raw, "-") {
		return maxRetryAfter
	}
	if parsed, err := http.ParseTime(raw); err == nil {
		d := parsed.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	return 0
}

// Session handles session agent sessions
type Session struct {
	Keys       *Keys
	Client     *retryablehttp.Client
	RetryMax   int
	RateLimits *ratelimit.MultiLimiter
	ctx        context.Context
}

func (s *Session) WithContext(ctx context.Context) *Session {
	if s == nil {
		return nil
	}
	clone := *s
	clone.ctx = ctx
	return &clone
}

func (s *Session) Context() context.Context {
	if s != nil && s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *Session) Close() {
	if s == nil {
		return
	}
	if s.RateLimits != nil {
		s.RateLimits.Stop()
	}
}

func (s *Session) SendResult(results chan<- Result, res Result) bool {
	if results == nil {
		return false
	}
	ctx := s.Context()
	select {
	case <-ctx.Done():
		return false
	default:
	}
	select {
	case results <- res:
		return true
	case <-ctx.Done():
		return false
	}
}

// UseHTTPClient replaces the default transport with a caller-provided
// policy-enforcing *http.Client (e.g. security/outbound factory).
func (s *Session) UseHTTPClient(client *http.Client, retryMax int, timeoutSec int) {
	if s == nil || client == nil {
		return
	}
	primary := *client
	if timeoutSec > 0 {
		primary.Timeout = time.Duration(timeoutSec) * time.Second
	}
	options := retryablehttp.Options{RetryMax: retryMax}
	if timeoutSec > 0 {
		options.RetryWaitMax = time.Duration(timeoutSec) * time.Second
	}
	s.Client = retryablehttp.NewWithHTTPClient(&primary, options)
	if s.Client != nil {
		s.Client.HTTPClient2 = buildHTTP2FallbackClient(&primary)
	}
	s.RetryMax = retryMax
}

func buildHTTP2FallbackClient(client *http.Client) *http.Client {
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr == nil {
		return client
	}
	tr2 := tr.Clone()
	_ = http2.ConfigureTransport(tr2)
	return &http.Client{
		Transport:     tr2,
		CheckRedirect: client.CheckRedirect,
		Jar:           client.Jar,
		Timeout:       client.Timeout,
	}
}

func NewSession(keys *Keys, retryMax, timeout, rateLimit int, engines []string, duration time.Duration, proxy string) (*Session, error) {
	Transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		ResponseHeaderTimeout: time.Duration(timeout) * time.Second,
		Proxy: func(req *http.Request) (*url.URL, error) {
			if proxy != "" {
				if proxyURL, err := url.Parse(proxy); err == nil {
					return http.ProxyURL(proxyURL)(req)
				}
			}
			return http.ProxyFromEnvironment(req)
		},
	}

	httpclient := &http.Client{
		Transport:     Transport,
		Timeout:       time.Duration(timeout) * time.Second,
		CheckRedirect: checkRedirect,
	}

	options := retryablehttp.Options{RetryMax: retryMax}
	options.RetryWaitMax = time.Duration(timeout) * time.Second
	client := retryablehttp.NewWithHTTPClient(httpclient, options)
	if client != nil {
		client.HTTPClient2 = buildHTTP2FallbackClient(httpclient)
	}

	session := &Session{
		Client:   client,
		Keys:     keys,
		RetryMax: retryMax,
	}

	var defaultRatelimit *ratelimit.Options
	switch {
	case rateLimit > 0:
		defaultRatelimit = &ratelimit.Options{Key: "default", MaxCount: uint(rateLimit), Duration: duration}
	default:
		defaultRatelimit = &ratelimit.Options{IsUnlimited: true, Key: "default"}
	}

	var err error
	session.RateLimits, err = ratelimit.NewMultiLimiter(context.Background(), defaultRatelimit)
	if err != nil {
		return nil, err
	}

	seenEngines := map[string]struct{}{"default": {}}
	for _, engine := range engines {
		if _, exists := seenEngines[engine]; exists {
			continue
		}
		seenEngines[engine] = struct{}{}
		rateLimitOpts := defaultRatelimit
		if rateLimit <= 0 {
			rateLimitOpts = DefaultRateLimits[engine]
			if rateLimitOpts == nil {
				rateLimitOpts = defaultRatelimit
			}
		}
		copied := *rateLimitOpts
		copied.Key = engine
		if err = session.RateLimits.Add(&copied); err != nil {
			session.Close()
			return nil, errorutil.NewWithErr(err).Msgf("failed to setup ratelimit of %v got %v", engine, err)
		}
	}

	return session, nil
}

func (s *Session) Do(request *retryablehttp.Request, source string) (*http.Response, error) {
	if err := s.Context().Err(); err != nil {
		return nil, err
	}
	err := s.RateLimits.Take(source)
	if err != nil {
		return nil, err
	}
	if err := s.Context().Err(); err != nil {
		return nil, err
	}
	if s.ctx != nil && request != nil && request.Context() == context.Background() {
		request = request.WithContext(s.ctx)
	}
	resp, err := s.Client.Do(request)
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = DrainAndClose(resp.Body)
		}
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var snippet []byte
		if resp.Body != nil {
			snippet, _ = io.ReadAll(io.LimitReader(resp.Body, maxErrorBodySnippet))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBodyDrain))
			_ = resp.Body.Close()
			resp.Body = http.NoBody
		}
		return resp, &HTTPStatusError{
			StatusCode:  resp.StatusCode,
			RetryAfter:  parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
			URL:         redactedRequestURL(request),
			BodySnippet: string(snippet),
		}
	}
	return resp, nil
}

var credentialQueryParams = map[string]struct{}{
	"key":     {},
	"api-key": {},
	"apikey":  {},
	"api_key": {},
	"token":   {},
	"secret":  {},
}

func redactedRequestURL(request *retryablehttp.Request) string {
	if request == nil {
		return ""
	}
	parsed, err := url.Parse(request.String())
	if err != nil {
		return ""
	}
	query := parsed.Query()
	for name, values := range query {
		if _, ok := credentialQueryParams[strings.ToLower(name)]; !ok {
			continue
		}
		for i := range values {
			values[i] = "xxxxx"
		}
	}
	parsed.RawQuery = query.Encode()
	return parsed.String()
}

var redirectSafeHeaders = map[string]struct{}{
	"Accept":          {},
	"Accept-Encoding": {},
	"Accept-Language": {},
	"Content-Type":    {},
	"User-Agent":      {},
}

func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 || req == nil || req.URL == nil || via[0] == nil || via[0].URL == nil {
		return nil
	}
	if !redirectChainSameOrigin(req, via) {
		if requestHasBody(req) || requestHasBody(via[0]) {
			return errors.New("cross-origin redirect with request body denied")
		}
		for name := range req.Header {
			if _, ok := redirectSafeHeaders[http.CanonicalHeaderKey(name)]; !ok {
				delete(req.Header, name)
			}
		}
	}
	return nil
}

func redirectChainSameOrigin(req *http.Request, via []*http.Request) bool {
	origin := via[0].URL
	for _, hop := range via[1:] {
		if hop == nil || !sameRedirectOrigin(hop.URL, origin) {
			return false
		}
	}
	return sameRedirectOrigin(req.URL, origin)
}

func sameRedirectOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	schemeA := asciiLower(a.Scheme)
	schemeB := asciiLower(b.Scheme)
	if schemeA == "" || schemeA != schemeB {
		return false
	}
	hostA := asciiLower(a.Hostname())
	hostB := asciiLower(b.Hostname())
	if hostA == "" || hostA != hostB {
		return false
	}
	return effectiveRedirectPort(a, schemeA) == effectiveRedirectPort(b, schemeB)
}

func effectiveRedirectPort(u *url.URL, scheme string) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch scheme {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func asciiLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

func requestHasBody(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.ContentLength > 0 {
		return true
	}
	if r.Body != nil && r.Body != http.NoBody {
		return true
	}
	if r.GetBody != nil && r.Body != http.NoBody {
		return true
	}
	return false
}
