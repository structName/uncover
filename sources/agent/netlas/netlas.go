package netlas

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	baseURL      = "https://app.netlas.io/"
	baseEndpoint = "api/responses/"
	contentType  = "application/json"
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "netlas"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.NetlasToken == "" {
		return nil, errors.New("empty netlas keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0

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
			netlasRequest := &Request{
				Query: query.Query,
				Start: numberOfResults,
			}

			emitted, netlasResponse := agent.query(netlasRequest.buildURL(session.ResolveBaseURL(agent.Name(), baseURL)), session, results, remaining)

			if netlasResponse == nil {
				break
			}

			numberOfResults += emitted

			if query.Limit <= 0 || numberOfResults >= query.Limit || len(netlasResponse.Items) == 0 {
				break
			}
		}
	}()

	return results, nil
}

func (agent *Agent) query(URL string, session *sources.Session, results chan sources.Result, remaining int) (int, *Response) {
	resp, err := agent.queryURL(session, URL)
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil
		}
		return 0, nil
	}

	netlasResponse := &Response{}
	if err := json.NewDecoder(resp.Body).Decode(netlasResponse); err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil
		}
		return 0, nil
	}

	items := netlasResponse.Items
	if remaining > 0 && len(items) > remaining {
		items = items[:remaining]
	}

	emitted := 0
	for _, netlasResult := range items {
		result := sources.Result{Source: agent.Name()}
		result.IP = netlasResult.Data.IP
		result.Port = netlasResult.Data.Port
		result.Host = netlasResult.Data.Host
		raw, _ := json.Marshal(netlasResult)
		result.Raw = raw
		if !session.SendResult(results, result) {
			return emitted, nil
		}
		emitted++
	}

	return emitted, netlasResponse
}

func (agent *Agent) queryURL(session *sources.Session, URL string) (*http.Response, error) {
	request, err := sources.NewHTTPRequest(
		http.MethodGet,
		URL,
		nil,
	)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", contentType)
	request.Header.Set("X-API-Key", session.Keys.NetlasToken)
	return session.Do(request, agent.Name())
}
