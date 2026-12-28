package censys

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

// makeHits builds N "webproperty hits" with empty endpoints — enough for
// the agent's loop to count `len(hits)` and apply the limit check, while
// avoiding the need to construct realistic asset payloads.
func makeHits(n int) string {
	items := make([]string, n)
	for i := 0; i < n; i++ {
		items[i] = `{"webproperty_v1":{"resource":{"endpoints":[]}}}`
	}
	return strings.Join(items, ",")
}

// TestQueryRespectsLimitWithSinglePage verifies Censys's pagination loop
// derives PageSize from query.Limit when Limit < MaxPerPage, so a single
// API call covers the requested rows.
func TestQueryRespectsLimitWithSinglePage(t *testing.T) {
	t.Parallel()

	var requestCount int32
	var capturedPageSize int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/v3/global/search/query") {
			http.NotFound(w, r)
			return
		}
		atomic.AddInt32(&requestCount, 1)
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if v, ok := req["page_size"].(float64); ok {
			atomic.StoreInt32(&capturedPageSize, int32(v))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w,
			`{"result":{"hits":[%s],"next_page_token":"","total_hits":1000}}`,
			makeHits(30))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			CensysToken: "test-token",
			CensysOrgId: "test-org",
			BaseURLs:    map[string]string{"censys": server.URL},
		},
		0, 10, 0,
		[]string{"censys"},
		time.Second, "",
	)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	agent := &Agent{}
	ch, err := agent.Query(session, &sources.Query{Query: "service:http", Limit: 30})
	if err != nil {
		t.Fatalf("agent.Query failed: %v", err)
	}
	for range ch {
	}

	if got := atomic.LoadInt32(&requestCount); got != 1 {
		t.Errorf("expected 1 API call when Limit=30, got %d", got)
	}
	if got := atomic.LoadInt32(&capturedPageSize); got != 30 {
		t.Errorf("expected page_size=30 sent to Censys, got %d", got)
	}
}

// TestQueryStopsAtLimitNoExtraPage verifies the loop does NOT issue an
// extra page request after the limit boundary is hit. The previous code
// used `numberOfResults > query.Limit` BEFORE the increment, causing a
// guaranteed +1 API call on every multi-page search.
func TestQueryStopsAtLimitNoExtraPage(t *testing.T) {
	t.Parallel()

	var requestCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/v3/global/search/query") {
			http.NotFound(w, r)
			return
		}
		atomic.AddInt32(&requestCount, 1)
		w.Header().Set("Content-Type", "application/json")
		// Each page returns 100 hits with a non-empty next_page_token,
		// so the loop will only stop on the limit check (not on cursor
		// exhaustion).
		_, _ = fmt.Fprintf(w,
			`{"result":{"hits":[%s],"next_page_token":"page-%d","total_hits":1000}}`,
			makeHits(100), atomic.LoadInt32(&requestCount))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			CensysToken: "test-token",
			CensysOrgId: "test-org",
			BaseURLs:    map[string]string{"censys": server.URL},
		},
		0, 10, 0,
		[]string{"censys"},
		time.Second, "",
	)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	agent := &Agent{}
	ch, err := agent.Query(session, &sources.Query{Query: "service:http", Limit: 200})
	if err != nil {
		t.Fatalf("agent.Query failed: %v", err)
	}
	for range ch {
	}

	if got := atomic.LoadInt32(&requestCount); got != 2 {
		t.Errorf("expected 2 API calls for Limit=200 with 100/page, got %d (extra page = off-by-one regression)", got)
	}
}

func TestQuerySkipsNonWebpropertyHitsAndCountsSkipped(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"hits":[{"host_v1":{"resource":{"ip":"9.9.9.9"}}},{"certificate_v1":{"resource":{"fingerprint_sha256":"abc"}}},{"webproperty_v1":{"resource":{"endpoints":[{"ip":"1.1.1.1","hostname":"a.example.com","port":443}]}}}],"next_page_token":"","total_hits":3}}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			CensysToken: "test-token",
			CensysOrgId: "test-org",
			BaseURLs:    map[string]string{"censys": server.URL},
		},
		0, 10, 0, []string{"censys"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "web", Limit: 10})
	if err != nil {
		t.Fatalf("query: %v", err)
	}

	var items []sources.Result
	var summary *sources.QuerySummary
	for res := range ch {
		if res.Error != nil {
			t.Fatalf("unexpected error: %v", res.Error)
		}
		if res.Summary != nil {
			summary = res.Summary
			continue
		}
		items = append(items, res)
	}
	if len(items) != 2 || items[0].IP != "9.9.9.9" || items[1].IP != "1.1.1.1" {
		t.Fatalf("unexpected items: %+v", items)
	}
	if summary == nil || summary.SkippedHits != 1 || summary.RawFetched != 2 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestQueryLimitCountsEmittedEndpointsAndEmitsSummary(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"hits":[{"webproperty_v1":{"resource":{"endpoints":[{"ip":"1.1.1.1","port":443},{"ip":"1.1.1.2","port":443},{"ip":"1.1.1.3","port":80}]}}},{"webproperty_v1":{"resource":{"endpoints":[{"ip":"1.1.1.4","port":443},{"ip":"1.1.1.5","port":443},{"ip":"1.1.1.6","port":80}]}}}],"next_page_token":"","total_hits":2}}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			CensysToken: "test-token",
			CensysOrgId: "test-org",
			BaseURLs:    map[string]string{"censys": server.URL},
		},
		0, 10, 0, []string{"censys"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "web", Limit: 4})
	if err != nil {
		t.Fatalf("query: %v", err)
	}

	var count int
	var summary *sources.QuerySummary
	for res := range ch {
		if res.Error != nil {
			t.Fatalf("unexpected error: %v", res.Error)
		}
		if res.Summary != nil {
			summary = res.Summary
			continue
		}
		count++
	}
	if count != 4 {
		t.Fatalf("count=%d, want 4", count)
	}
	if summary == nil || summary.RawFetched != 4 || summary.StopReason != sources.StopReasonLimit {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestQueryCountsEmptyEndpointHitAsSkipped(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"result":{"hits":[{"webproperty_v1":{"resource":{"endpoints":[{"ip":"1.1.1.1","port":443},{"ip":"1.1.1.2","port":443}]}}},{"webproperty_v1":{"resource":{"endpoints":[]}}}],"next_page_token":"","total_hits":2}}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			CensysToken: "test-token",
			CensysOrgId: "test-org",
			BaseURLs:    map[string]string{"censys": server.URL},
		},
		0, 10, 0, []string{"censys"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "web", Limit: 10})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	var count int
	var summary *sources.QuerySummary
	for res := range ch {
		if res.Error != nil {
			t.Fatalf("unexpected error: %v", res.Error)
		}
		if res.Summary != nil {
			summary = res.Summary
			continue
		}
		count++
	}
	if count != 2 {
		t.Fatalf("count=%d, want 2", count)
	}
	if summary == nil || summary.SkippedHits != 1 || summary.StopReason == sources.StopReasonExhausted {
		t.Fatalf("expected SkippedHits=1 and non-exhausted summary, got %+v", summary)
	}
}

func TestQueryExpandsHostV1MultiServiceAndSkipsCertificateV1(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"result": {
				"hits": [
					{
						"host_v1": {
							"resource": {
								"ip": "203.0.113.10",
								"dns": {"names": ["edge.example.com"]},
								"location": {"country": "United States", "province": "California", "city": "San Francisco"},
								"autonomous_system": {"asn": 13335, "organization": "Cloudflare, Inc."},
								"services": [
									{
										"port": 443,
										"protocol": "HTTP",
										"transport_protocol": "tcp",
										"banner": "HTTP/1.1 200 OK",
										"scan_time": "2026-01-15T12:30:45Z",
										"software": [{"product": "nginx"}, {"product": "OpenSSL"}, {"product": "NGINX"}],
										"cert": {
											"parsed": {
												"serial_number_hex": "0a1b2c",
												"subject": {
													"common_name": ["*.example.com"],
													"organization": ["Example Corp"]
												}
											}
										},
										"endpoints": [
											{
												"http": {
													"uri": "https://edge.example.com:443/",
													"html_title": "Edge Portal",
													"status_code": 200
												}
											}
										]
									},
									{
										"port": 22,
										"protocol": "SSH",
										"transport_protocol": "tcp",
										"banner": "SSH-2.0-OpenSSH_9.6",
										"scan_time": "2026-01-15T12:31:00Z",
										"software": [{"product": "OpenSSH"}]
									}
								]
							}
						}
					},
					{
						"certificate_v1": {
							"resource": {"fingerprint_sha256": "deadbeef"}
						}
					},
					{
						"host_v1": {
							"resource": {
								"ip": "203.0.113.11",
								"autonomous_system": {"asn": 64512, "name": "TESTNET"}
							}
						}
					}
				],
				"next_page_token": "",
				"total_hits": 3
			}
		}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			CensysToken: "test-token",
			CensysOrgId: "test-org",
			BaseURLs:    map[string]string{"censys": server.URL},
		},
		0, 10, 0, []string{"censys"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "host.services.port: 443", Limit: 10})
	if err != nil {
		t.Fatalf("query: %v", err)
	}

	var items []sources.Result
	var summary *sources.QuerySummary
	for res := range ch {
		if res.Error != nil {
			t.Fatalf("unexpected error: %v", res.Error)
		}
		if res.Summary != nil {
			summary = res.Summary
			continue
		}
		items = append(items, res)
	}
	if len(items) != 3 {
		t.Fatalf("len(items)=%d, want 3", len(items))
	}

	svc0 := items[0]
	if svc0.IP != "203.0.113.10" || svc0.Host != "edge.example.com" || svc0.Port != 443 || svc0.Url != "https://edge.example.com:443/" {
		t.Fatalf("unexpected svc0: %+v", svc0)
	}
	wantExtras := map[string]string{
		"http.title":       "Edge Portal",
		"http.status_code": "200",
		"banner":           "HTTP/1.1 200 OK",
		"protocol":         "HTTP",
		"transport":        "tcp",
		"component":        "nginx, OpenSSL",
		"asn":              "AS13335",
		"org":              "Cloudflare, Inc.",
		"country":          "United States",
		"province":         "California",
		"city":             "San Francisco",
		"cert.sn":          "0a1b2c",
		"cert.subject.cn":  "*.example.com",
		"cert.subject.o":   "Example Corp",
		"timestamp":        "2026-01-15T12:30:45Z",
	}
	for k, want := range wantExtras {
		if svc0.Extras[k] != want {
			t.Fatalf("svc0.Extras[%q]=%q, want %q", k, svc0.Extras[k], want)
		}
	}

	svc1 := items[1]
	if svc1.IP != "203.0.113.10" || svc1.Port != 22 || svc1.Extras["protocol"] != "SSH" || svc1.Extras["component"] != "OpenSSH" {
		t.Fatalf("unexpected svc1: %+v", svc1)
	}
	if _, hasTitle := svc1.Extras["http.title"]; hasTitle {
		t.Fatalf("svc1 should not inherit svc0 http.title: %+v", svc1.Extras)
	}

	hostOnly := items[2]
	if hostOnly.IP != "203.0.113.11" || hostOnly.Port != 0 || hostOnly.Extras["asn"] != "AS64512" || hostOnly.Extras["org"] != "TESTNET" {
		t.Fatalf("unexpected hostOnly: %+v", hostOnly)
	}

	if summary == nil || summary.SkippedHits != 1 || summary.RawFetched != 3 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestQueryHostV1LimitTruncation(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"result": {
				"hits": [
					{"host_v1": {"resource": {"ip": "198.51.100.1", "services": [{"port": 80}, {"port": 443}, {"port": 8080}]}}},
					{"host_v1": {"resource": {"ip": "198.51.100.2", "services": [{"port": 22}, {"port": 443}, {"port": 3306}]}}}
				],
				"next_page_token": "",
				"total_hits": 2
			}
		}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			CensysToken: "test-token",
			CensysOrgId: "test-org",
			BaseURLs:    map[string]string{"censys": server.URL},
		},
		0, 10, 0, []string{"censys"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "host.services.port: 443", Limit: 4})
	if err != nil {
		t.Fatalf("query: %v", err)
	}

	var items []sources.Result
	var summary *sources.QuerySummary
	for res := range ch {
		if res.Error != nil {
			t.Fatalf("unexpected error: %v", res.Error)
		}
		if res.Summary != nil {
			summary = res.Summary
			continue
		}
		items = append(items, res)
	}
	if len(items) != 4 {
		t.Fatalf("len(items)=%d, want 4", len(items))
	}
	if items[3].IP != "198.51.100.2" || items[3].Port != 22 {
		t.Fatalf("unexpected 4th item: %+v", items[3])
	}
	if summary == nil || summary.RawFetched != 4 || summary.StopReason != sources.StopReasonLimit {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}
