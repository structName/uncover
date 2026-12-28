package sources

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/julienschmidt/httprouter"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func TestSessionRetry(t *testing.T) {
	router := httprouter.New()
	router.GET("/", httprouter.Handle(func(w http.ResponseWriter, r *http.Request, _ httprouter.Params) {
		time.Sleep(10 * time.Second)
		t.Log("Slept for 10 seconds")
	}))
	ts := httptest.NewServer(router)
	engines := []string{"shodan", "publicwww"}
	session, err := NewSession(&Keys{}, 5, 3, 60, engines, time.Second, "")
	require.Nil(t, err)
	defer session.Close()
	req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL, nil)
	require.Nil(t, err)
	resp, err := session.Do(req, engines[0])
	t.Log(resp, err)
	require.ErrorContains(t, err, "giving up after 6 attempts")
	require.Nil(t, resp)
}

type stubRoundTripper struct{}

func (stubRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
}

func TestUseHTTPClientBindsPolicyHTTPClient2(t *testing.T) {
	dialCalled := false
	dialFn := func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialCalled = true
		return nil, context.Canceled
	}
	proxyFn := func(*http.Request) (*url.URL, error) { return nil, nil }
	redirectFn := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	tr := &http.Transport{
		DialContext:     dialFn,
		Proxy:           proxyFn,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "policy.example"},
	}
	policyClient := &http.Client{
		Transport:     tr,
		CheckRedirect: redirectFn,
		Timeout:       12 * time.Second,
	}

	s := &Session{}
	s.UseHTTPClient(policyClient, 1, 5)
	require.NotNil(t, s.Client)
	require.NotSame(t, policyClient, s.Client.HTTPClient)
	require.Equal(t, 12*time.Second, policyClient.Timeout)
	require.Equal(t, 5*time.Second, s.Client.HTTPClient.Timeout)
	require.NotNil(t, s.Client.HTTPClient2)
	require.NotSame(t, policyClient, s.Client.HTTPClient2)
	require.Equal(t, 5*time.Second, s.Client.HTTPClient2.Timeout)
	require.Equal(t, reflect.ValueOf(redirectFn).Pointer(), reflect.ValueOf(s.Client.HTTPClient2.CheckRedirect).Pointer())

	tr2, ok := s.Client.HTTPClient2.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotSame(t, tr, tr2)
	require.Equal(t, reflect.ValueOf(dialFn).Pointer(), reflect.ValueOf(tr2.DialContext).Pointer())
	require.Equal(t, reflect.ValueOf(proxyFn).Pointer(), reflect.ValueOf(tr2.Proxy).Pointer())
	require.NotNil(t, tr2.TLSClientConfig)
	require.NotSame(t, tr.TLSClientConfig, tr2.TLSClientConfig)
	require.Equal(t, uint16(tls.VersionTLS13), tr2.TLSClientConfig.MinVersion)
	require.Equal(t, "policy.example", tr2.TLSClientConfig.ServerName)

	_, err := tr2.DialContext(context.Background(), "tcp", "example.com:443")
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, dialCalled)

	customClient := &http.Client{Transport: stubRoundTripper{}, Timeout: 7 * time.Second}
	s.UseHTTPClient(customClient, 1, 5)
	require.NotSame(t, customClient, s.Client.HTTPClient)
	require.NotSame(t, customClient, s.Client.HTTPClient2)
	require.Same(t, s.Client.HTTPClient, s.Client.HTTPClient2)
	require.Equal(t, 7*time.Second, customClient.Timeout)
	require.Equal(t, 5*time.Second, s.Client.HTTPClient.Timeout)
	require.Equal(t, 5*time.Second, s.Client.HTTPClient2.Timeout)

	alreadyH2 := &http.Transport{DialContext: dialFn}
	require.NoError(t, http2.ConfigureTransport(alreadyH2))
	h2Client := &http.Client{Transport: alreadyH2, CheckRedirect: redirectFn, Timeout: 9 * time.Second}
	s.UseHTTPClient(h2Client, 1, 5)
	require.NotNil(t, s.Client.HTTPClient2)
	trH2, ok := s.Client.HTTPClient2.Transport.(*http.Transport)
	require.True(t, ok)
	require.Equal(t, reflect.ValueOf(dialFn).Pointer(), reflect.ValueOf(trH2.DialContext).Pointer())
	require.Equal(t, 9*time.Second, h2Client.Timeout)
	require.Equal(t, 5*time.Second, s.Client.HTTPClient.Timeout)
	require.Equal(t, 5*time.Second, s.Client.HTTPClient2.Timeout)

	s.UseHTTPClient(h2Client, 1, 0)
	require.Equal(t, 9*time.Second, s.Client.HTTPClient.Timeout)
	require.Equal(t, 9*time.Second, s.Client.HTTPClient2.Timeout)
}

func TestUseHTTPClientTimeoutAbortsWithoutMutatingCaller(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			return
		case <-time.After(4 * time.Second):
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	sharedClient := &http.Client{
		Transport: &http.Transport{},
		Timeout:   30 * time.Second,
	}
	sess, err := NewSession(&Keys{}, 0, 30, 10, []string{"fofa"}, time.Second, "")
	require.NoError(t, err)
	defer sess.Close()
	sess.UseHTTPClient(sharedClient, 0, 1)

	req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)

	start := time.Now()
	resp, err := sess.Do(req, "fofa")
	elapsed := time.Since(start)
	require.Error(t, err)
	require.Nil(t, resp)
	require.Less(t, elapsed, 2500*time.Millisecond)
	require.Equal(t, 30*time.Second, sharedClient.Timeout)
	require.Equal(t, 1*time.Second, sess.Client.HTTPClient.Timeout)
	require.Equal(t, 1*time.Second, sess.Client.HTTPClient2.Timeout)

	req2, err := http.NewRequest(http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	start2 := time.Now()
	resp2, err2 := sess.Client.HTTPClient2.Do(req2)
	elapsed2 := time.Since(start2)
	require.Error(t, err2)
	require.Nil(t, resp2)
	require.Less(t, elapsed2, 2500*time.Millisecond)
}

func TestSendResultHonorsContextDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := (&Session{}).WithContext(ctx)

	ch := make(chan Result, 1)
	require.True(t, s.SendResult(ch, Result{Source: "fofa", IP: "1.1.1.1"}))
	got := <-ch
	require.Equal(t, "1.1.1.1", got.IP)

	cancel()
	require.False(t, s.SendResult(ch, Result{Source: "fofa", IP: "2.2.2.2"}))
	require.Empty(t, ch)

	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	s2 := (&Session{}).WithContext(ctx2)
	unbuffered := make(chan Result)
	require.False(t, s2.SendResult(unbuffered, Result{Source: "fofa", IP: "3.3.3.3"}))
}

type trackingReadCloser struct {
	reader io.Reader
	closed atomic.Bool
}

func (t *trackingReadCloser) Read(p []byte) (int, error) {
	return t.reader.Read(p)
}

func (t *trackingReadCloser) Close() error {
	t.closed.Store(true)
	return nil
}

type statusRoundTripper struct {
	status int
	last   *trackingReadCloser
}

func (rt *statusRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	body := &trackingReadCloser{reader: strings.NewReader("error payload")}
	rt.last = body
	return &http.Response{StatusCode: rt.status, Body: body}, nil
}

func TestSessionDoClosesBodyOnNon200AndPreservesStatusCode(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusNoContent, http.StatusInternalServerError} {
		rt := &statusRoundTripper{status: status}
		sess, err := NewSession(&Keys{}, 0, 5, 100, []string{"fofa"}, time.Second, "")
		require.NoError(t, err)
		defer sess.Close()
		sess.UseHTTPClient(&http.Client{Transport: rt}, 0, 5)

		req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.invalid/test", nil)
		require.NoError(t, err)

		resp, err := sess.Do(req, "fofa")
		require.Error(t, err)
		require.NotNil(t, resp)
		require.Equal(t, status, resp.StatusCode)
		require.NotNil(t, rt.last)
		require.True(t, rt.last.closed.Load())
		require.NoError(t, resp.Body.Close())
	}
}

func TestSessionCloseStopsRateLimiterGoroutines(t *testing.T) {
	baseline := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		sess, err := NewSession(&Keys{}, 0, 5, 10, []string{"fofa"}, time.Second, "")
		require.NoError(t, err)
		sess.Close()
		sess.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), baseline)
}

type cancelAfterHeadersRoundTripper struct {
	cancel context.CancelFunc
	last   *trackingReadCloser
}

func (rt *cancelAfterHeadersRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	body := &trackingReadCloser{reader: strings.NewReader("partial")}
	rt.last = body
	if rt.cancel != nil {
		rt.cancel()
	}
	return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
}

func TestSessionDoClosesBodyWhenClientReturnsRespAndErr(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rt := &cancelAfterHeadersRoundTripper{cancel: cancel}
	sess, err := NewSession(&Keys{}, 0, 5, 100, []string{"fofa"}, time.Second, "")
	require.NoError(t, err)
	defer sess.Close()
	sess.UseHTTPClient(&http.Client{Transport: rt}, 0, 5)
	sess = sess.WithContext(ctx)

	req, err := retryablehttp.NewRequest(http.MethodGet, "https://example.invalid/cancel", nil)
	require.NoError(t, err)
	resp, err := sess.Do(req, "fofa")
	require.Error(t, err)
	require.Nil(t, resp)
	require.NotNil(t, rt.last)
	require.True(t, rt.last.closed.Load())
}

func TestNewSessionDuplicateEnginesDoNotLeakGoroutines(t *testing.T) {
	baseline := runtime.NumGoroutine()
	for i := 0; i < 15; i++ {
		sess, err := NewSession(&Keys{}, 0, 5, 10, []string{"fofa", "fofa", "default"}, time.Second, "")
		require.NoError(t, err)
		sess.Close()
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseline {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), baseline)
}

func TestSessionErrorRedactsCredentialParams(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)
	defer session.Close()

	request, err := retryablehttp.NewRequest(http.MethodGet,
		server.URL+"/search?key=SECRET-TOKEN&query=visible-term&api-key=ANOTHER-SECRET", nil)
	require.NoError(t, err)

	_, err = session.Do(request, "shodan")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "SECRET-TOKEN")
	require.NotContains(t, err.Error(), "ANOTHER-SECRET")
	require.Contains(t, err.Error(), "visible-term")
	require.Contains(t, err.Error(), "401")
}

func TestSessionVerifiesTLS(t *testing.T) {
	var requests atomic.Int64
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
	}))
	defer ts.Close()

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"shodan"}, time.Second, "")
	require.NoError(t, err)
	defer session.Close()

	req, err := retryablehttp.NewRequest(http.MethodGet, ts.URL+"/?key=test-key", nil)
	require.NoError(t, err)
	_, err = session.Do(req, "shodan")
	require.ErrorContains(t, err, "certificate")
	require.Zero(t, requests.Load())
}

func TestSessionDefaultClientStripsCrossOriginRedirectHeadersAndRejectsBody(t *testing.T) {
	var gotOther http.Header
	otherServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOther = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer otherServer.Close()
	_, otherPort, err := net.SplitHostPort(otherServer.Listener.Addr().String())
	require.NoError(t, err)

	var gotSame http.Header
	originServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/done", http.StatusFound)
		case "/done":
			gotSame = r.Header.Clone()
			w.WriteHeader(http.StatusOK)
		case "/cross":
			http.Redirect(w, r, "http://other.test:"+otherPort+"/stolen", http.StatusFound)
		case "/cross-post":
			http.Redirect(w, r, "http://other.test:"+otherPort+"/stolen", http.StatusTemporaryRedirect)
		}
	}))
	defer originServer.Close()

	session, err := NewSession(&Keys{}, 0, 5, 0, []string{"quake"}, time.Second, "")
	require.NoError(t, err)
	defer session.Close()

	transport, ok := session.Client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	transport.Proxy = nil
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "other.test:") {
			addr = otherServer.Listener.Addr().String()
		}
		return dialer.DialContext(ctx, network, addr)
	}

	reqSame, err := retryablehttp.NewRequest(http.MethodGet, originServer.URL+"/same?key=secret-q", nil)
	require.NoError(t, err)
	reqSame.Header.Set("X-QuakeToken", "s3cr3t")
	reqSame.Header.Set("User-Agent", "uncover-test")
	resp, err := session.Do(reqSame, "quake")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, "s3cr3t", gotSame.Get("X-QuakeToken"))

	reqCross, err := retryablehttp.NewRequest(http.MethodGet, originServer.URL+"/cross?key=secret-q", nil)
	require.NoError(t, err)
	reqCross.Header.Set("X-QuakeToken", "s3cr3t")
	reqCross.Header.Set("API-KEY", "api-s3cr3t")
	reqCross.Header.Set("User-Agent", "uncover-test")
	resp, err = session.Do(reqCross, "quake")
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Empty(t, gotOther.Get("X-QuakeToken"))
	require.Empty(t, gotOther.Get("API-KEY"))
	require.Empty(t, gotOther.Get("Referer"))
	require.Equal(t, "uncover-test", gotOther.Get("User-Agent"))

	reqPost, err := retryablehttp.NewRequest(http.MethodPost, originServer.URL+"/cross-post", strings.NewReader(`{"q":"x"}`))
	require.NoError(t, err)
	reqPost.Header.Set("X-QuakeToken", "s3cr3t")
	_, err = session.Do(reqPost, "quake")
	require.Error(t, err)
}

func TestNewSessionBindsHardenedHTTPClient2(t *testing.T) {
	session, err := NewSession(&Keys{}, 0, 7, 10, []string{"fofa"}, time.Second, "")
	require.NoError(t, err)
	defer session.Close()

	require.NotNil(t, session.Client.HTTPClient2)
	require.Equal(t, 7*time.Second, session.Client.HTTPClient2.Timeout)
	require.NotNil(t, session.Client.HTTPClient2.CheckRedirect)
	tr, ok := session.Client.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	require.GreaterOrEqual(t, tr.MaxIdleConnsPerHost, 32)
	tr2, ok := session.Client.HTTPClient2.Transport.(*http.Transport)
	require.True(t, ok)
	require.GreaterOrEqual(t, tr2.MaxIdleConnsPerHost, 32)
	require.NotNil(t, tr2.TLSClientConfig)
	require.Equal(t, uint16(tls.VersionTLS12), tr2.TLSClientConfig.MinVersion)
	require.False(t, tr2.TLSClientConfig.InsecureSkipVerify)
}

func TestSessionDoReusesKeepAliveConnection(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 2 {
			w.Header().Set("Retry-After", "10")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(strings.Repeat("x", 8192)))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	session, err := NewSession(&Keys{}, 0, 5, 100, []string{"fofa"}, time.Second, "")
	require.NoError(t, err)
	defer session.Close()

	var mu sync.Mutex
	var reused []bool
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			mu.Lock()
			reused = append(reused, info.Reused)
			mu.Unlock()
		},
	}
	ctx := httptrace.WithClientTrace(context.Background(), trace)

	req1, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/page1", nil)
	require.NoError(t, err)
	resp1, err := session.Do(req1, "fofa")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp1.Body)
	require.NoError(t, err)
	require.NoError(t, resp1.Body.Close())

	req2, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/page2", nil)
	require.NoError(t, err)
	resp2, err := session.Do(req2, "fofa")
	require.Error(t, err)
	require.NotNil(t, resp2)
	require.Equal(t, http.StatusTooManyRequests, resp2.StatusCode)

	req3, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/page3", nil)
	require.NoError(t, err)
	resp3, err := session.Do(req3, "fofa")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, resp3.Body)
	require.NoError(t, err)
	require.NoError(t, resp3.Body.Close())

	mu.Lock()
	gotReused := append([]bool(nil), reused...)
	mu.Unlock()
	require.Len(t, gotReused, 3)
	require.False(t, gotReused[0])
	require.True(t, gotReused[1])
	require.True(t, gotReused[2])
}

func TestSessionDoReturnsStructuredHTTPStatusError(t *testing.T) {
	type httpStatusCarrier interface {
		HTTPStatusCode() int
		RetryAfterDuration() time.Duration
		ErrorBodySnippet() string
	}

	t.Run("seconds retry-after, redacted url, and 4096B body snippet cap", func(t *testing.T) {
		payload := strings.Repeat("a", 4096) + strings.Repeat("b", 2048)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "42")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(payload))
		}))
		defer srv.Close()

		session, err := NewSession(&Keys{}, 0, 5, 100, []string{"fofa"}, time.Second, "")
		require.NoError(t, err)
		defer session.Close()

		req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/search?key=SECRET-TOKEN&q=ok", nil)
		require.NoError(t, err)

		resp, err := session.Do(req, "fofa")
		require.Error(t, err)
		require.NotNil(t, resp)
		require.Equal(t, http.NoBody, resp.Body)

		var statusErr *HTTPStatusError
		require.ErrorAs(t, err, &statusErr)
		require.Equal(t, http.StatusTooManyRequests, statusErr.StatusCode)
		require.Equal(t, 42*time.Second, statusErr.RetryAfter)
		require.NotContains(t, statusErr.URL, "SECRET-TOKEN")
		require.Contains(t, statusErr.URL, "key=xxxxx")
		require.Contains(t, statusErr.Error(), "unexpected status code 429 received from ")
		require.NotContains(t, statusErr.Error(), "SECRET-TOKEN")
		require.Len(t, statusErr.BodySnippet, 4096)
		require.Equal(t, strings.Repeat("a", 4096), statusErr.BodySnippet)

		var carrier httpStatusCarrier
		require.ErrorAs(t, err, &carrier)
		require.Equal(t, http.StatusTooManyRequests, carrier.HTTPStatusCode())
		require.Equal(t, 42*time.Second, carrier.RetryAfterDuration())
		require.Equal(t, statusErr.BodySnippet, carrier.ErrorBodySnippet())
	})

	t.Run("http-date retry-after and 5m cap", func(t *testing.T) {
		futureDate := time.Now().UTC().Add(30 * time.Second).Format(http.TimeFormat)
		farFutureDate := time.Now().UTC().Add(20 * time.Minute).Format(http.TimeFormat)
		pastDate := time.Now().UTC().Add(-2 * time.Minute).Format(http.TimeFormat)

		cases := []struct {
			name   string
			header string
			min    time.Duration
			max    time.Duration
		}{
			{name: "seconds capped at 5m", header: "900", min: 5 * time.Minute, max: 5 * time.Minute},
			{name: "huge int capped at 5m", header: "99999999999999999999", min: 5 * time.Minute, max: 5 * time.Minute},
			{name: "negative seconds to zero", header: "-15", min: 0, max: 0},
			{name: "http-date future", header: futureDate, min: 20 * time.Second, max: 35 * time.Second},
			{name: "http-date capped at 5m", header: farFutureDate, min: 5 * time.Minute, max: 5 * time.Minute},
			{name: "http-date past to zero", header: pastDate, min: 0, max: 0},
			{name: "invalid header to zero", header: "not-a-date", min: 0, max: 0},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Retry-After", tc.header)
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"error":"busy"}`))
				}))
				defer srv.Close()

				session, err := NewSession(&Keys{}, 0, 5, 100, []string{"shodan"}, time.Second, "")
				require.NoError(t, err)
				defer session.Close()

				req, err := retryablehttp.NewRequest(http.MethodGet, srv.URL+"/test", nil)
				require.NoError(t, err)
				_, err = session.Do(req, "shodan")
				var statusErr *HTTPStatusError
				require.ErrorAs(t, err, &statusErr)
				require.Equal(t, http.StatusServiceUnavailable, statusErr.StatusCode)
				require.GreaterOrEqual(t, statusErr.RetryAfter, tc.min)
				require.LessOrEqual(t, statusErr.RetryAfter, tc.max)
				require.Equal(t, `{"error":"busy"}`, statusErr.BodySnippet)
			})
		}
	})
}
