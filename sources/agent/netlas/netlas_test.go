package netlas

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

func TestNetlasHonorsLimitWithinPage(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		rows := make([]string, 20)
		for i := range rows {
			rows[i] = fmt.Sprintf(`{"data":{"ip":"10.0.0.%d","port":80,"host":"h%d.example"}}`, i, i)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"items":[%s]}`, strings.Join(rows, ","))
	}))
	defer server.Close()

	session, err := sources.NewSession(
		&sources.Keys{NetlasToken: "k", BaseURLs: map[string]string{"netlas": server.URL}},
		0, 5, 0, []string{"netlas"}, time.Second, "",
	)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	defer session.Close()

	ch, err := (&Agent{}).Query(session, &sources.Query{Query: "port:80", Limit: 7})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	count := 0
	for r := range ch {
		if r.Error != nil {
			t.Fatalf("unexpected err: %v", r.Error)
		}
		count++
	}
	if count != 7 || calls.Load() != 1 {
		t.Fatalf("count=%d calls=%d, want 7 and 1", count, calls.Load())
	}
}
