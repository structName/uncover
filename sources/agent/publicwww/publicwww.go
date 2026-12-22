package publicwww

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	baseURL      = "https://publicwww.com/"
	baseEndpoint = "websites/"
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "publicwww"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.PublicwwwToken == "" {
		return nil, errors.New("empty publicwww keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		if session.Context().Err() != nil {
			return
		}
		publicwwwRequest := &Request{
			Query: query.Query,
		}
		agent.query(publicwwwRequest.buildURL(session.ResolveBaseURL(agent.Name(), baseURL), session.Keys.PublicwwwToken), session, results, query.Limit)
	}()

	return results, nil
}

func (agent *Agent) query(URL string, session *sources.Session, results chan sources.Result, limit int) []string {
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

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return nil
		}
		return nil
	}
	content := string(body)
	reader := csv.NewReader(strings.NewReader(content))
	reader.Comma = ';'

	var lines []string
	for {
		if limit > 0 && len(lines) >= limit {
			return lines
		}
		record, err := reader.Read()
		if err != nil {
			if err == io.EOF {
				break
			}
			if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
				return nil
			}
		}

		result := sources.Result{Source: agent.Name()}
		if len(record) > 0 {
			trimmedLine := strings.TrimRight(record[0], " \r\n\t")
			if trimmedLine != "" {
				hostname, err := sources.GetHostname(record[0])
				if err != nil {
					if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
						return nil
					}
					continue
				}
				result.Host = hostname
				result.Url = record[0]
				raw, _ := json.Marshal(record)
				result.Raw = raw
				if !session.SendResult(results, result) {
					return nil
				}
				lines = append(lines, trimmedLine)
			}
		}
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
