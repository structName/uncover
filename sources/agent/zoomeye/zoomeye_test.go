package zoomeye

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

// TestQueryRespectsLimitWithSinglePage verifies ZoomEye's pagination loop
// derives pagesize from query.Limit when Limit < engine max, so a single
// API call covers the requested rows instead of always asking for 100.
func TestQueryRespectsLimitWithSinglePage(t *testing.T) {
	t.Parallel()

	var requestCount int32
	var capturedPageSize int32

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if v, ok := req["pagesize"].(float64); ok {
			atomic.StoreInt32(&capturedPageSize, int32(v))
		}

		var items []string
		for i := 0; i < 30; i++ {
			items = append(items, fmt.Sprintf(`{"ip":"1.1.1.%d","port":80}`, i))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"total":1000,"data":[` + strings.Join(items, ",") + `]}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			ZoomEyeToken: "test-key",
			BaseURLs:     map[string]string{"zoomeye": server.URL},
		},
		0, 10, 0,
		[]string{"zoomeye"},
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
	if got := atomic.LoadInt32(&capturedPageSize); got != 30 {
		t.Errorf("expected pagesize=30 sent to ZoomEye, got %d", got)
	}
}

func TestZoomEyeQueryAPIErrorAndLimitTrim(t *testing.T) {
	t.Parallel()

	for name, body := range map[string]string{
		"non_60000_code":        `{"code":60001,"message":"quota exceeded","data":[]}`,
		"non_60000_object_data": `{"code":60001,"message":"quota exceeded","data":{}}`,
		"error_field":           `{"error":"invalid api key"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			}))
			defer server.Close()

			session, err := sources.NewSession(
				&sources.Keys{ZoomEyeToken: "k", BaseURLs: map[string]string{"zoomeye": server.URL}},
				0, 5, 0, []string{"zoomeye"}, time.Second, "",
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
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), "zoomeye error") {
				t.Fatalf("expected 1 zoomeye api error for %s, got %v", name, errs)
			}
		})
	}

	t.Run("code 60000 trims within page and emits summary", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var rows []string
			for i := 0; i < 20; i++ {
				rows = append(rows, fmt.Sprintf(`{"ip":"1.1.1.%d","port":80,"hostname":"h%d"}`, i, i))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"code":60000,"message":"success","total":100,"data":[%s]}`, strings.Join(rows, ","))
		}))
		defer server.Close()

		session, err := sources.NewSession(
			&sources.Keys{ZoomEyeToken: "k", BaseURLs: map[string]string{"zoomeye": server.URL}},
			0, 5, 0, []string{"zoomeye"}, time.Second, "",
		)
		if err != nil {
			t.Fatalf("new session: %v", err)
		}
		defer session.Close()

		ch, err := (&Agent{}).Query(session, &sources.Query{Query: "port:80", Limit: 7})
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		var n int
		var summary *sources.QuerySummary
		for r := range ch {
			if r.Error != nil {
				t.Fatalf("unexpected error: %v", r.Error)
			}
			if r.Summary != nil {
				summary = r.Summary
				continue
			}
			n++
		}
		if n != 7 || summary == nil || summary.ReportedTotal == nil || *summary.ReportedTotal != 100 || summary.StopReason != sources.StopReasonLimit {
			t.Fatalf("n=%d summary=%+v", n, summary)
		}
	})
}

func TestZoomEyeSendsExplicitFieldsAndParsesExtendedFields(t *testing.T) {
	t.Parallel()

	for _, f := range strings.Split(DefaultFields, ",") {
		trimmed := strings.TrimSpace(f)
		if trimmed == "url" || trimmed == "protocol" {
			t.Fatalf("DefaultFields must exclude %q: %s", trimmed, DefaultFields)
		}
	}

	var capturedFields string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if f, ok := req["fields"].(string); ok {
			capturedFields = f
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"code": 60000,
			"message": "success",
			"total": 2,
			"data": [
				{
					"ip": "203.0.113.5",
					"port": 443,
					"domain": "example.com",
					"hostname": "portal.example.com",
					"os": "Linux",
					"title": ["Portal Home", "Fallback Title"],
					"product": "nginx",
					"version": "1.24.0",
					"service": "http",
					"banner": "HTTP/1.1 200 OK",
					"country.name": "China",
					"province.name": "Guangdong",
					"city.name": "Shenzhen",
					"asn": 4837,
					"isp.name": "China Unicom",
					"organization.name": "China Unicom Guangdong",
					"header.server.name": "nginx/1.24",
					"update_time": "2024-07-03T14:34:10"
				},
				{
					"ip": "203.0.113.6",
					"port": 8443,
					"domain": "legacy.example.com",
					"title": "Legacy Console",
					"app": "Tomcat",
					"service": "https",
					"country": "China",
					"province": "Beijing",
					"city": "Beijing",
					"asn": "AS4134",
					"isp": "ChinaNet ISP",
					"org": "ChinaNet",
					"http.header.server": "Apache-Coyote/1.1",
					"status_code": 302,
					"ssl": {
						"cert": {
							"serial": "ff00ee",
							"subject": {"cn": "legacy.example.com"}
						}
					},
					"timestamp": "2026-01-16T08:00:00Z"
				}
			]
		}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{ZoomEyeToken: "k", BaseURLs: map[string]string{"zoomeye": server.URL}},
		0, 5, 0, []string{"zoomeye"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: `port="443"`, Limit: 10})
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
	if capturedFields != DefaultFields {
		t.Fatalf("captured fields=%q, want %q", capturedFields, DefaultFields)
	}
	if len(items) != 2 {
		t.Fatalf("len(items)=%d, want 2", len(items))
	}

	first := items[0]
	if first.IP != "203.0.113.5" || first.Port != 443 || first.Host != "portal.example.com" || first.Url != "" {
		t.Fatalf("unexpected first item: %+v", first)
	}
	if _, hasProto := first.Extras["protocol"]; hasProto {
		t.Fatalf("zoomeye must never map service into protocol extra: %+v", first.Extras)
	}
	wantFirst := map[string]string{
		"title":              "Portal Home",
		"product":            "nginx",
		"service":            "http",
		"banner":             "HTTP/1.1 200 OK",
		"os":                 "Linux",
		"header.server.name": "nginx/1.24",
		"country":            "China",
		"province":           "Guangdong",
		"city":               "Shenzhen",
		"asn":                "AS4837",
		"isp":                "China Unicom",
		"org":                "China Unicom Guangdong",
		"timestamp":          "2024-07-03T14:34:10",
	}
	for k, want := range wantFirst {
		if first.Extras[k] != want {
			t.Fatalf("first.Extras[%q]=%q, want %q", k, first.Extras[k], want)
		}
	}

	second := items[1]
	if second.Url != "" {
		t.Fatalf("expected empty Url for second item, got %q", second.Url)
	}
	if _, hasProto := second.Extras["protocol"]; hasProto {
		t.Fatalf("zoomeye must never emit protocol extra: %+v", second.Extras)
	}
	wantSecond := map[string]string{
		"title":              "Legacy Console",
		"product":            "Tomcat",
		"app":                "Tomcat",
		"service":            "https",
		"country":            "China",
		"province":           "Beijing",
		"city":               "Beijing",
		"asn":                "AS4134",
		"isp":                "ChinaNet ISP",
		"org":                "ChinaNet",
		"header.server.name": "Apache-Coyote/1.1",
		"status_code":        "302",
		"cert.sn":            "ff00ee",
		"cert.subject.cn":    "legacy.example.com",
		"timestamp":          "2026-01-16T08:00:00Z",
	}
	for k, want := range wantSecond {
		if second.Extras[k] != want {
			t.Fatalf("second.Extras[%q]=%q, want %q", k, second.Extras[k], want)
		}
	}
}
