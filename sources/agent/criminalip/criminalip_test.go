package criminalip

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/uncover/sources"
)

func TestCriminalIPStatusErrorAndLimitTrim(t *testing.T) {
	t.Parallel()

	t.Run("non-200 status emits error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":401,"message":"invalid api key","data":{"count":0,"result":[]}}`))
		}))
		defer server.Close()

		session, err := sources.NewSession(
			&sources.Keys{CriminalIPToken: "k", BaseURLs: map[string]string{"criminalip": server.URL}},
			0, 5, 0, []string{"criminalip"}, time.Second, "",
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
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "invalid api key") {
			t.Fatalf("unexpected errs: %v", errs)
		}
	})

	t.Run("trims last page to remaining limit", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rows := make([]string, 10)
			for i := range rows {
				rows[i] = fmt.Sprintf(`{"ip_address":"10.0.0.%d","open_port_no":80}`, i)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"status":200,"data":{"count":100,"result":[%s]}}`, strings.Join(rows, ","))
		}))
		defer server.Close()

		session, err := sources.NewSession(
			&sources.Keys{CriminalIPToken: "k", BaseURLs: map[string]string{"criminalip": server.URL}},
			0, 5, 0, []string{"criminalip"}, time.Second, "",
		)
		if err != nil {
			t.Fatalf("new session: %v", err)
		}
		defer session.Close()

		ch, err := (&Agent{}).Query(session, &sources.Query{Query: "port:80", Limit: 13})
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
		if count != 13 {
			t.Fatalf("count=%d, want 13", count)
		}
	})
}
