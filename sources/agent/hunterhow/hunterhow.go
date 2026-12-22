package hunterhow

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	baseURL      = "https://api.hunter.how/"
	baseEndpoint = "search"
	Size         = 100
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "hunterhow"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.HunterHowToken == "" {
		return nil, errors.New("empty hunterhow keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0
		pageQuery := 1
		pageSize := sources.ClampPageSize(query.Limit, Size)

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
			hunterhowRequest := &Request{
				Query:    query.Query,
				PageSize: pageSize,
				Page:     pageQuery,
			}

			hunterhowResponse := agent.query(hunterhowRequest.buildURL(session.ResolveBaseURL(agent.Name(), baseURL), session.Keys.HunterHowToken), session, results, remaining)

			if hunterhowResponse == nil {
				break
			}

			if len(hunterhowResponse) == 0 {
				break
			}

			numberOfResults += len(hunterhowResponse)
			pageQuery++
			if query.Limit <= 0 || numberOfResults >= query.Limit {
				break
			}
		}
	}()

	return results, nil
}

func (agent *Agent) query(URL string, session *sources.Session, results chan sources.Result, remaining int) []string {
	resp, err := agent.queryURL(session, URL)
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return nil
		}
		return nil
	}

	var apiResponse Response
	err = json.NewDecoder(resp.Body).Decode(&apiResponse)
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return nil
		}
		return nil
	}
	if apiResponse.Code != http.StatusOK {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: errors.New(apiResponse.Message)}) {
			return nil
		}
		return nil
	}

	var lines []string
	for _, data := range apiResponse.Data.List {
		if remaining > 0 && len(lines) >= remaining {
			break
		}
		result := sources.Result{Source: agent.Name()}
		result.Host = data.Domain
		result.IP = data.IP
		result.Port = data.Port
		raw, _ := json.Marshal(data)
		result.Raw = raw
		if !session.SendResult(results, result) {
			return nil
		}
		lines = append(lines, data.Domain)
	}

	return lines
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
	return session.Do(request, agent.Name())
}
