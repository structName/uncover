package hunterhow

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

func TestHunterHowQueryEscapesBase64AndHonorsLimit(t *testing.T) {
	t.Parallel()

	rawQuery := `body=">>>" && title=">>?"`
	expectedB64 := base64.StdEncoding.EncodeToString([]byte(rawQuery))
	if !strings.Contains(expectedB64, "+") {
		t.Fatalf("expected '+' in %q", expectedB64)
	}

	req := &Request{Query: rawQuery, Page: 1, PageSize: 10}
	parsed, err := url.Parse(req.buildURL("https://api.hunter.how/", "test-key"))
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	if got := parsed.Query().Get("query"); got != expectedB64 {
		t.Fatalf("query=%q, want %q", got, expectedB64)
	}

	var pages atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pages.Add(1)
		var rows []string
		for i := 0; i < 5; i++ {
			rows = append(rows, fmt.Sprintf(`{"domain":"h%d.example.com","ip":"1.1.1.%d","port":80}`, i, i))
		}
		_, _ = fmt.Fprintf(w, `{"code":200,"message":"ok","data":{"list":[%s]}}`, strings.Join(rows, ","))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{HunterHowToken: "k", BaseURLs: map[string]string{"hunterhow": server.URL}},
		0, 5, 100, []string{"hunterhow"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: rawQuery, Limit: 7})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	n := 0
	for r := range ch {
		if r.Error != nil {
			t.Fatalf("unexpected error: %v", r.Error)
		}
		n++
	}
	if n != 7 || pages.Load() != 2 {
		t.Fatalf("n=%d pages=%d, want 7 and 2", n, pages.Load())
	}
}
