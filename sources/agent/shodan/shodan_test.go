package shodan

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

// TestQueryStopsAtExactLimitBoundary verifies the loop's >= check (not >)
// stops paging when numberOfResults exactly equals query.Limit.
//
// Shodan's /shodan/host/search has no page_size parameter (always returns
// up to 100 per page); the only knob the agent controls is when to stop.
// The previous code used `>` which always triggered an extra page request
// at exact-divisible limits (e.g., Limit=100 → fetched 200 then broke).
func TestQueryStopsAtExactLimitBoundary(t *testing.T) {
	t.Parallel()

	var requestCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		var items []string
		for i := 0; i < 100; i++ {
			items = append(items, fmt.Sprintf(
				`{"ip_str":"10.0.0.%d","port":80}`, i))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total":1000,"matches":[` +
			strings.Join(items, ",") + `]}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			Shodan:   "test-key",
			BaseURLs: map[string]string{"shodan": server.URL},
		},
		0, 10, 0,
		[]string{"shodan"},
		time.Second, "",
	)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	agent := &Agent{}
	ch, err := agent.Query(session, &sources.Query{Query: "port:80", Limit: 100})
	if err != nil {
		t.Fatalf("agent.Query failed: %v", err)
	}
	for range ch {
		// drain
	}

	if got := atomic.LoadInt32(&requestCount); got != 1 {
		t.Errorf("expected 1 API call when Limit=100 (exact page boundary), got %d (off-by-one regression)", got)
	}
}

func TestQueryExtractsFeaturesAndPreservesBigIntCertSerial(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"total": 2,
			"matches": [
				{
					"ip_str": "1.2.3.4",
					"port": 443,
					"hostnames": ["app.example.com"],
					"asn": "AS13335",
					"org": "Cloudflare, Inc.",
					"timestamp": "2026-01-15T12:30:45.123456",
					"http": {
						"title": "Portal",
						"status": 200,
						"favicon": {"hash": -1588080585}
					},
					"ssl": {
						"cert": {
							"serial": 1461501637330902918203684832716283019655932542975,
							"subject": {"CN": "*.example.com", "O": "Example Corp"}
						}
					}
				},
				{
					"ip_str": "5.6.7.8",
					"port": 80
				}
			]
		}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{Shodan: "test-key", BaseURLs: map[string]string{"shodan": server.URL}},
		0, 10, 0, []string{"shodan"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "port:443", Limit: 1})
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
	if len(items) != 1 {
		t.Fatalf("len(items)=%d, want 1", len(items))
	}
	got := items[0]
	if got.Port != 443 || got.IP != "1.2.3.4" {
		t.Fatalf("unexpected item: %+v", got)
	}
	wantExtras := map[string]string{
		"http.favicon.hash":   "-1588080585",
		"http.status":         "200",
		"asn":                 "AS13335",
		"org":                 "Cloudflare, Inc.",
		"timestamp":           "2026-01-15T12:30:45.123456",
		"ssl.cert.serial":     "ffffffffffffffffffffffffffffffffffffffff",
		"ssl.cert.subject.cn": "*.example.com",
		"ssl.cert.subject.o":  "Example Corp",
	}
	for k, want := range wantExtras {
		if got.Extras[k] != want {
			t.Fatalf("extras[%q]=%q, want %q", k, got.Extras[k], want)
		}
	}
	if summary == nil || summary.ReportedTotal == nil || *summary.ReportedTotal != 2 || summary.RawFetched != 1 || summary.StopReason != sources.StopReasonLimit {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}
