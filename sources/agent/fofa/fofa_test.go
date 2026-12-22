package fofa

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

func TestQueryDecodesResponseBodyAfterRead(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"error": false,
			"page": 1,
			"size": 1,
			"results": [["220.181.38.148", "443", "www.baidu.com"]]
		}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			FofaKey: "test-key",
			BaseURLs: map[string]string{
				"fofa": server.URL,
			},
		},
		0,
		10,
		0,
		[]string{"fofa"},
		time.Second,
		"",
	)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	agent := &Agent{}
	results := make(chan sources.Result, 2)
	response := agent.query(
		session.ResolveURL(agent.Name(), URL),
		session,
		&FofaRequest{Query: `domain="baidu.com"`, Page: 1, Size: 1},
		results,
	)
	if response == nil {
		t.Fatal("expected fofa response")
	}
	if len(response.Results) != 1 {
		t.Fatalf("expected 1 raw result, got %d", len(response.Results))
	}

	select {
	case result := <-results:
		if result.Error != nil {
			t.Fatalf("expected decoded result, got error %v", result.Error)
		}
		if result.IP != "220.181.38.148" {
			t.Fatalf("expected IP to be decoded, got %q", result.IP)
		}
		if result.Port != 443 {
			t.Fatalf("expected port to be decoded, got %d", result.Port)
		}
		if result.Host != "www.baidu.com" {
			t.Fatalf("expected host to be decoded, got %q", result.Host)
		}
	default:
		t.Fatal("expected one decoded result")
	}
}

func TestQueryReturnsErrorForInvalidJSON(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html>bad gateway</html>`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			FofaKey: "test-key",
			BaseURLs: map[string]string{
				"fofa": server.URL,
			},
		},
		0,
		10,
		0,
		[]string{"fofa"},
		time.Second,
		"",
	)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	agent := &Agent{}
	results := make(chan sources.Result, 1)
	response := agent.query(
		session.ResolveURL(agent.Name(), URL),
		session,
		&FofaRequest{Query: `domain="baidu.com"`, Page: 1, Size: 1},
		results,
	)
	if response != nil {
		t.Fatal("expected nil response for invalid JSON")
	}

	select {
	case result := <-results:
		if result.Error == nil {
			t.Fatal("expected decode error")
		}
		if string(result.Raw) != `<html>bad gateway</html>` {
			t.Fatalf("expected raw response to be preserved, got %q", string(result.Raw))
		}
	default:
		t.Fatal("expected one error result")
	}
}

func TestQueryDecodesConfiguredFieldOrder(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"error": false,
			"page": 1,
			"size": 1,
			"results": [["220.181.38.148", "www.baidu.com", "443", "https://www.baidu.com"]]
		}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{
			FofaKey: "test-key",
			BaseURLs: map[string]string{
				"fofa": server.URL,
			},
		},
		0,
		10,
		0,
		[]string{"fofa"},
		time.Second,
		"",
	)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}

	agent := &Agent{}
	results := make(chan sources.Result, 2)
	response := agent.query(
		session.ResolveURL(agent.Name(), URL),
		session,
		&FofaRequest{
			Query:  `domain="baidu.com"`,
			Fields: "ip,host,port,link",
			Page:   1,
			Size:   1,
		},
		results,
	)
	if response == nil {
		t.Fatal("expected fofa response")
	}

	select {
	case result := <-results:
		if result.Error != nil {
			t.Fatalf("expected decoded result, got error %v", result.Error)
		}
		if result.IP != "220.181.38.148" {
			t.Fatalf("expected IP to be decoded, got %q", result.IP)
		}
		if result.Host != "www.baidu.com" {
			t.Fatalf("expected host to be decoded, got %q", result.Host)
		}
		if result.Port != 443 {
			t.Fatalf("expected port to be decoded, got %d", result.Port)
		}
		if result.Url != "https://www.baidu.com" {
			t.Fatalf("expected url to be decoded, got %q", result.Url)
		}
	default:
		t.Fatal("expected one decoded result")
	}
}

func TestQueryURLEscapesBase64(t *testing.T) {
	t.Parallel()

	rawQuery := `body=">>>" && title=">>?"`
	expectedB64 := base64.StdEncoding.EncodeToString([]byte(rawQuery))
	if !strings.Contains(expectedB64, "+") {
		t.Fatalf("expected '+' in %q", expectedB64)
	}

	var gotQBase64 string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQBase64 = r.URL.Query().Get("qbase64")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":false,"size":0,"results":[]}`))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{FofaKey: "k", BaseURLs: map[string]string{"fofa": server.URL}},
		0, 5, 0, []string{"fofa"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: rawQuery, Limit: 10})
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
	if gotQBase64 != expectedB64 {
		t.Fatalf("qbase64=%q, want %q", gotQBase64, expectedB64)
	}
	decoded, err := base64.StdEncoding.DecodeString(gotQBase64)
	if err != nil || string(decoded) != rawQuery {
		t.Fatalf("decoded=%q err=%v", string(decoded), err)
	}
	if summary == nil || summary.ReportedTotal == nil || *summary.ReportedTotal != 0 || summary.StopReason != sources.StopReasonExhausted {
		t.Fatalf("unexpected summary: %+v", summary)
	}
}

func TestQueryHonorsLimitWithinPageAndStopsAtExactSize(t *testing.T) {
	t.Parallel()

	t.Run("trims last page to remaining limit", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			var rows []string
			for i := 0; i < 20; i++ {
				rows = append(rows, fmt.Sprintf(`["1.1.1.%d","80","h%d"]`, i, i))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"error":false,"size":1000,"results":[%s]}`, strings.Join(rows, ","))
		}))
		defer server.Close()

		session, err := sources.NewSession(
			&sources.Keys{FofaKey: "k", BaseURLs: map[string]string{"fofa": server.URL}},
			0, 5, 0, []string{"fofa"}, time.Second, "",
		)
		if err != nil {
			t.Fatalf("new session: %v", err)
		}
		defer session.Close()

		ch, err := (&Agent{}).Query(session, &sources.Query{Query: "x", Limit: 7})
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		n := 0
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
		if n != 7 || calls.Load() != 1 {
			t.Fatalf("n=%d calls=%d, want 7 and 1", n, calls.Load())
		}
		if summary == nil || summary.ReportedTotal == nil || *summary.ReportedTotal != 1000 || summary.RawFetched != 7 || summary.StopReason != sources.StopReasonLimit {
			t.Fatalf("unexpected summary: %+v", summary)
		}
	})

	t.Run("exact size avoids wasted page 2", func(t *testing.T) {
		var calls atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			var rows []string
			for i := 0; i < 5; i++ {
				rows = append(rows, fmt.Sprintf(`["2.2.2.%d","443","h%d"]`, i, i))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"error":false,"size":5,"results":[%s]}`, strings.Join(rows, ","))
		}))
		defer server.Close()

		session, err := sources.NewSession(
			&sources.Keys{FofaKey: "k", BaseURLs: map[string]string{"fofa": server.URL}},
			0, 5, 0, []string{"fofa"}, time.Second, "",
		)
		if err != nil {
			t.Fatalf("new session: %v", err)
		}
		defer session.Close()

		ch, err := (&Agent{}).Query(session, &sources.Query{Query: "x", Limit: 100})
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		var summary *sources.QuerySummary
		n := 0
		for r := range ch {
			if r.Summary != nil {
				summary = r.Summary
				continue
			}
			n++
		}
		if calls.Load() != 1 || n != 5 {
			t.Fatalf("calls=%d n=%d, want 1 and 5", calls.Load(), n)
		}
		if summary == nil || summary.ReportedTotal == nil || *summary.ReportedTotal != 5 || summary.StopReason != sources.StopReasonExhausted {
			t.Fatalf("unexpected summary: %+v", summary)
		}
	})
}

func TestQueryClampsPageSizeForCertAndBanner(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		fields string
		want   string
	}{
		{"ip,port,host,cert", "2000"},
		{"ip,port,host,banner", "2000"},
		{"ip,port,host,body", "500"},
		{"ip,port,host,cert.sn", "5000"},
	} {
		var gotSize string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotSize = r.URL.Query().Get("size")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"error":false,"size":0,"results":[]}`))
		}))
		session, err := sources.NewSession(
			&sources.Keys{FofaKey: "k", BaseURLs: map[string]string{"fofa": server.URL}},
			0, 5, 0, []string{"fofa"}, time.Second, "",
		)
		if err != nil {
			server.Close()
			t.Fatalf("new session: %v", err)
		}
		ch, err := (&Agent{}).Query(session, &sources.Query{Query: "x", Limit: 5000, Fields: tc.fields})
		if err != nil {
			session.Close()
			server.Close()
			t.Fatalf("query: %v", err)
		}
		for range ch {
		}
		session.Close()
		server.Close()
		if gotSize != tc.want {
			t.Fatalf("fields=%q got size=%q want %q", tc.fields, gotSize, tc.want)
		}
	}
}
