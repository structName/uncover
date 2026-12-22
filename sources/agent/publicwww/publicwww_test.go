package publicwww

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

func TestPublicWWWRequestsOnceAndHonorsLimit(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("http://a.example.com;1\nhttp://b.example.com;2\nhttp://c.example.com;3\n"))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{PublicwwwToken: "k", BaseURLs: map[string]string{"publicwww": server.URL}},
		0, 5, 100, []string{"publicwww"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "x", Limit: 100})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	var all []string
	for r := range ch {
		if r.Error != nil {
			t.Fatalf("unexpected err: %v", r.Error)
		}
		all = append(all, r.Host)
	}
	if len(all) != 3 || hits.Load() != 1 {
		t.Fatalf("all=%v hits=%d", all, hits.Load())
	}

	ch2, err := (&Agent{}).Query(session, &sources.Query{Query: "x", Limit: 2})
	if err != nil {
		t.Fatalf("query 2: %v", err)
	}
	var capped []string
	for r := range ch2 {
		if r.Error != nil {
			t.Fatalf("unexpected err: %v", r.Error)
		}
		capped = append(capped, r.Host)
	}
	if len(capped) != 2 {
		t.Fatalf("capped=%v, want len 2", capped)
	}
}
