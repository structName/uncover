package quake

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

// TestQueryRespectsLimitWithSinglePage verifies Quake's pagination loop
// derives request.size from query.Limit when Limit < engine max, so a
// single API call covers the requested rows.
func TestQueryRespectsLimitWithSinglePage(t *testing.T) {
	t.Parallel()

	var requestCount int32
	var capturedSize int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		body, _ := io.ReadAll(r.Body)
		var req Request
		_ = json.Unmarshal(body, &req)
		atomic.StoreInt32(&capturedSize, int32(req.Size))

		var items []string
		for i := 0; i < 30; i++ {
			items = append(items, fmt.Sprintf(`{"ip":"1.1.1.%d","port":80}`, i))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[` + strings.Join(items, ",") +
			`],"meta":{"pagination":{"count":30,"total":1000}}}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			QuakeToken: "test-key",
			BaseURLs:   map[string]string{"quake": server.URL},
		},
		0, 10, 0,
		[]string{"quake"},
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
		// drain
	}

	if got := atomic.LoadInt32(&requestCount); got != 1 {
		t.Errorf("expected 1 API call when Limit=30, got %d", got)
	}
	if got := atomic.LoadInt32(&capturedSize); got != 30 {
		t.Errorf("expected request.size=30 sent to Quake, got %d", got)
	}
}

// TestQueryStopsAtLimitNoExtraPage verifies the loop does NOT issue an
// extra page request after the limit boundary is hit. The previous code
// had `if numberOfResults > query.Limit` placed BEFORE the increment,
// causing a guaranteed +1 API call on every multi-page search.
func TestQueryStopsAtLimitNoExtraPage(t *testing.T) {
	t.Parallel()

	var requestCount int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := atomic.AddInt32(&requestCount, 1)
		var items []string
		for i := 0; i < 100; i++ {
			items = append(items, fmt.Sprintf(`{"ip":"10.0.%d.%d","port":80}`, page, i))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[` + strings.Join(items, ",") +
			`],"meta":{"pagination":{"count":100,"total":1000}}}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			QuakeToken: "test-key",
			BaseURLs:   map[string]string{"quake": server.URL},
		},
		0, 10, 0,
		[]string{"quake"},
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

func TestQuakeQueryAPIErrorCodesAndSummary(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"string_code":             `{"code":"q3007","message":"insufficient credits","data":[]}`,
		"string_code_object_data": `{"code":"q3007","message":"insufficient credits","data":{},"meta":{}}`,
		"numeric_code":            `{"code":3005,"message":"rate limited","data":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()

			session, err := sources.NewSession(
				&sources.Keys{QuakeToken: "k", BaseURLs: map[string]string{"quake": server.URL}},
				0, 5, 0, []string{"quake"}, time.Second, "",
			)
			if err != nil {
				t.Fatalf("new session: %v", err)
			}
			defer session.Close()

			ch, err := (&Agent{}).Query(session, &sources.Query{Query: "port:80", Limit: 10})
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			var errs []error
			for r := range ch {
				if r.Error != nil {
					errs = append(errs, r.Error)
				}
			}
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), "quake error") {
				t.Fatalf("expected 1 quake api error for %s, got %v", name, errs)
			}
		})
	}

	t.Run("numeric zero success with true zero total", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"message":"Successful.","data":[],"meta":{"pagination":{"count":0,"total":0}}}`))
		}))
		defer server.Close()

		session, err := sources.NewSession(
			&sources.Keys{QuakeToken: "k", BaseURLs: map[string]string{"quake": server.URL}},
			0, 5, 0, []string{"quake"}, time.Second, "",
		)
		if err != nil {
			t.Fatalf("new session: %v", err)
		}
		defer session.Close()

		ch, err := (&Agent{}).Query(session, &sources.Query{Query: "port:80", Limit: 10})
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		var summary *sources.QuerySummary
		for r := range ch {
			if r.Error != nil {
				t.Fatalf("unexpected error: %v", r.Error)
			}
			if r.Summary != nil {
				summary = r.Summary
			}
		}
		if summary == nil || summary.ReportedTotal == nil || *summary.ReportedTotal != 0 || summary.StopReason != sources.StopReasonExhausted {
			t.Fatalf("unexpected summary: %+v", summary)
		}
	})
}

func TestQuakeDefaultIncludeAndExtendedFields(t *testing.T) {
	t.Parallel()

	var capturedInclude []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req Request
		_ = json.Unmarshal(body, &req)
		capturedInclude = append([]string(nil), req.Include...)

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"code": 0,
			"message": "Successful.",
			"data": [
				{
					"ip": "198.51.100.30",
					"port": 443,
					"hostname": "edge.quake.test",
					"asn": 13335,
					"org": "Cloudflare, Inc.",
					"transport": "tcp",
					"service": {
						"name": "http/ssl",
						"banner": "HTTP/1.1 200 OK",
						"http": {"title": "Quake Edge", "status_code": 200},
						"tls": {
							"handshake_log": {
								"server_certificates": {
									"certificate": {
										"parsed": {
											"serial_number": "0a1b2c",
											"subject": {
												"common_name": ["*.quake.test"],
												"organization": ["Quake Corp"]
											}
										}
									}
								}
							}
						}
					},
					"location": {
						"country_cn": "中国",
						"province_cn": "浙江",
						"city_cn": "杭州"
					},
					"components": [
						{"product_name": "Nginx"},
						{"product_name": "OpenSSL"},
						{"product_name": "nginx"},
						{"product_name": " "}
					]
				}
			],
			"meta": {"pagination": {"count": 1, "total": 1}}
		}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{QuakeToken: "k", BaseURLs: map[string]string{"quake": server.URL}},
		0, 5, 0, []string{"quake"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "port:443", Limit: 10})
	if err != nil {
		t.Fatalf("query: %v", err)
	}

	var items []sources.Result
	for r := range ch {
		if r.Error != nil {
			t.Fatalf("unexpected error: %v", r.Error)
		}
		if r.Summary != nil {
			continue
		}
		items = append(items, r)
	}

	includeSet := map[string]bool{}
	for _, f := range capturedInclude {
		includeSet[f] = true
	}
	for _, reqField := range []string{"asn", "org", "transport"} {
		if !includeSet[reqField] {
			t.Fatalf("default Include missing %q: %v", reqField, capturedInclude)
		}
	}

	if len(items) != 1 {
		t.Fatalf("len(items)=%d, want 1", len(items))
	}
	got := items[0]
	wantExtras := map[string]string{
		"asn":                      "AS13335",
		"org":                      "Cloudflare, Inc.",
		"transport":                "tcp",
		"service.name":             "http/ssl",
		"service.banner":           "HTTP/1.1 200 OK",
		"service.http.title":       "Quake Edge",
		"service.http.status_code": "200",
		"location.country_cn":      "中国",
		"location.province_cn":     "浙江",
		"location.city_cn":         "杭州",
		"components.product_name":  "Nginx, OpenSSL",
		"cert.sn":                  "0a1b2c",
		"cert.subject.cn":          "*.quake.test",
		"cert.subject.o":           "Quake Corp",
	}
	for k, want := range wantExtras {
		if got.Extras[k] != want {
			t.Fatalf("Extras[%q]=%q, want %q", k, got.Extras[k], want)
		}
	}
}
