package criminalip

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	URL        = "https://api.criminalip.io/v1/banner/search?query=%s&offset=%d"
	offsetStep = 10
	maxOffset  = 9900
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "criminalip"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.CriminalIPToken == "" {
		return nil, errors.New("empty criminalip keys")
	}
	if query == nil || strings.TrimSpace(query.Query) == "" {
		return nil, errors.New("empty criminalip query")
	}
	results := make(chan sources.Result)

	go func() {
		defer close(results)

		trimmedQuery := strings.TrimSpace(query.Query)
		numberOfResults := 0
		currentPage := 0

		for {
			if session.Context().Err() != nil {
				break
			}
			remaining := 0
			if query.Limit > 0 {
				remaining = query.Limit - numberOfResults
				if remaining <= 0 {
					break
				}
			}
			criminalipRequest := &CriminalIPRequest{
				Query:  trimmedQuery,
				Offset: currentPage,
			}

			emitted, criminalipResponse := agent.query(session.ResolveURL(agent.Name(), URL), session, criminalipRequest, results, remaining)

			if criminalipResponse == nil {
				break
			}

			numberOfResults += emitted

			if query.Limit <= 0 || numberOfResults >= query.Limit || numberOfResults >= criminalipResponse.Data.Count || len(criminalipResponse.Data.Result) == 0 {
				break
			}

			nextOffset := currentPage + offsetStep

			if nextOffset > maxOffset {
				break
			}

			currentPage = nextOffset
		}
	}()

	return results, nil
}

func (agent *Agent) queryURL(session *sources.Session, URL string, criminalipRequest *CriminalIPRequest) (*http.Response, error) {
	criminalipURL := fmt.Sprintf(URL, url.QueryEscape(criminalipRequest.Query), criminalipRequest.Offset)

	request, err := sources.NewHTTPRequest(http.MethodGet, criminalipURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("x-api-key", session.Keys.CriminalIPToken)
	return session.Do(request, agent.Name())
}

func (agent *Agent) query(URL string, session *sources.Session, criminalipRequest *CriminalIPRequest, results chan sources.Result, remaining int) (int, *CriminalIPResponse) {
	resp, err := agent.queryURL(session, URL, criminalipRequest)
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil
		}
		return 0, nil
	}

	var env struct {
		Status int             `json:"status"`
		Msg    string          `json:"message"`
		Data   json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil
		}
		return 0, nil
	}
	if env.Status != http.StatusOK {
		errMsg := strings.TrimSpace(env.Msg)
		if errMsg == "" {
			errMsg = fmt.Sprintf("criminalip error status code %d", env.Status)
		}
		session.SendResult(results, sources.Result{Source: agent.Name(), Error: errors.New(errMsg)})
		return 0, nil
	}
	criminalipResponse := &CriminalIPResponse{
		Status: env.Status,
		Msg:    env.Msg,
	}
	dataRaw := bytes.TrimSpace(env.Data)
	if len(dataRaw) > 0 && !bytes.Equal(dataRaw, []byte("null")) {
		if err := json.Unmarshal(dataRaw, &criminalipResponse.Data); err != nil {
			if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
				return 0, nil
			}
			return 0, nil
		}
	}

	emitted := 0
	if criminalipResponse.Data.Count > 0 {
		rows := criminalipResponse.Data.Result
		if remaining > 0 && len(rows) > remaining {
			rows = rows[:remaining]
		}
		for _, criminalipResult := range rows {
			result := sources.Result{Source: agent.Name()}
			result.IP = criminalipResult.IP
			result.Port = criminalipResult.Port
			result.Host = criminalipResult.Domain
			raw, _ := json.Marshal(criminalipResult)
			result.Raw = raw
			if !session.SendResult(results, result) {
				return emitted, nil
			}
			emitted++
		}
	}

	return emitted, criminalipResponse
}

type CriminalIPRequest struct {
	Query  string
	Offset int
}
