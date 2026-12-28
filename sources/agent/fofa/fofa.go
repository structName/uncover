package fofa

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/projectdiscovery/gologger"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	URL               = "https://fofa.info/api/v1/search/all?key=%s&qbase64=%s&fields=%s&page=%d&size=%d&full=%t"
	MaxTotalResults   = 10000
	CertBannerMaxSize = 2000
	BodyMaxSize       = 500
)

var (
	// DefaultPageSize is requested when the caller did not set query.Limit.
	// Picked to balance round-trips against response size; a wide
	// extra_fields list (10+ columns) on a 2000-row page is still ~1MB.
	DefaultPageSize = 2000
	// MaxPageSize is FOFA's documented per-page ceiling; requesting more
	// is silently truncated server-side.
	MaxPageSize = 10000
	// Size kept for backwards compatibility with code that sets it
	// directly. When non-zero, it is used as the floor for the per-page
	// request when query.Limit is unset.
	Size = DefaultPageSize
	// Fields is the fields to return in the results
	Fields = "ip,port,host"

	// if Full is true results from more than one year will be returned
	Full = false
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "fofa"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.FofaKey == "" {
		return nil, errors.New("empty fofa key")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		var numberOfResults int
		var reportedTotal *int
		stopReason := ""
		page := 1
		fields := resolveFields(query.Fields)
		pageSize := sources.ClampPageSize(query.Limit, maxPageSizeForFields(fields))
		for {
			if session.Context().Err() != nil {
				stopReason = sources.StopReasonCanceled
				break
			}
			remaining := 0
			if query.Limit > 0 {
				remaining = query.Limit - numberOfResults
				if remaining <= 0 {
					stopReason = sources.StopReasonLimit
					break
				}
			}
			fofaRequest := &FofaRequest{
				Query:  query.Query,
				Fields: fields,
				Size:   pageSize,
				Page:   page,
				Full:   Full,
			}
			emitted, fofaResponse, hasSize := agent.queryPage(session.ResolveURL(agent.Name(), URL), session, fofaRequest, results, remaining)
			if fofaResponse == nil {
				stopReason = sources.StopReasonError
				break
			}
			numberOfResults += emitted
			page++
			if hasSize && reportedTotal == nil {
				total := fofaResponse.Size
				reportedTotal = &total
			}
			if hasSize && fofaResponse.Size == 0 {
				stopReason = sources.StopReasonExhausted
				break
			}
			if numberOfResults >= MaxTotalResults {
				stopReason = sources.StopReasonEngineCap
				break
			}
			if hasSize && numberOfResults >= fofaResponse.Size {
				if fofaResponse.Size >= MaxTotalResults {
					stopReason = sources.StopReasonEngineCap
				} else {
					stopReason = sources.StopReasonExhausted
				}
				break
			}
			if query.Limit <= 0 || numberOfResults >= query.Limit {
				stopReason = sources.StopReasonLimit
				break
			}
			if len(fofaResponse.Results) == 0 {
				stopReason = sources.StopReasonEmptyPage
				break
			}
		}
		if session.Context().Err() == nil {
			session.SendResult(results, sources.Result{
				Source: agent.Name(),
				Summary: &sources.QuerySummary{
					ReportedTotal: reportedTotal,
					RawFetched:    numberOfResults,
					StopReason:    stopReason,
				},
			})
		}
	}()

	return results, nil
}

func maxPageSizeForFields(fields string) int {
	maxSize := MaxPageSize
	for _, field := range parseFieldOrder(fields) {
		switch field {
		case "body":
			if maxSize > BodyMaxSize {
				maxSize = BodyMaxSize
			}
		case "cert", "banner":
			if maxSize > CertBannerMaxSize {
				maxSize = CertBannerMaxSize
			}
		}
	}
	return maxSize
}

// resolveFields prefers the request-scoped fields parameter; empty falls back
// to the package default so legacy callers keep working.
func resolveFields(requestFields string) string {
	if f := strings.TrimSpace(requestFields); f != "" {
		return f
	}
	return Fields
}

func (agent *Agent) queryURL(session *sources.Session, URL string, fofaRequest *FofaRequest) (*http.Response, error) {
	fields := resolveFields(fofaRequest.Fields)
	base64Query := base64.StdEncoding.EncodeToString([]byte(fofaRequest.Query))
	fofaURL := fmt.Sprintf(
		URL,
		session.Keys.FofaKey,
		url.QueryEscape(base64Query),
		fields,
		fofaRequest.Page,
		fofaRequest.Size,
		fofaRequest.Full,
	)
	request, err := sources.NewHTTPRequest(http.MethodGet, fofaURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	return session.Do(request, agent.Name())
}

func (agent *Agent) query(URL string, session *sources.Session, fofaRequest *FofaRequest, results chan sources.Result) *FofaResponse {
	_, resp, _ := agent.queryPage(URL, session, fofaRequest, results, 0)
	return resp
}

func (agent *Agent) queryPage(URL string, session *sources.Session, fofaRequest *FofaRequest, results chan sources.Result, remaining int) (int, *FofaResponse, bool) {
	resp, err := agent.queryURL(session, URL, fofaRequest)
	if resp != nil && resp.Body != nil {
		defer func(body io.ReadCloser) {
			if bodyCloseErr := sources.DrainAndClose(body); bodyCloseErr != nil {
				gologger.Info().Msgf("response body close error : %v", bodyCloseErr)
			}
		}(resp.Body)
	}
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil, false
		}
		return 0, nil, false
	}

	fofaResponse := &FofaResponse{}
	respBodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, sources.MaxResponseBodyBytes))
	if readErr != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: readErr}) {
			return 0, nil, false
		}
		return 0, nil, false
	}
	if err := json.Unmarshal(respBodyBytes, fofaResponse); err != nil {
		result := sources.Result{
			Source: agent.Name(),
			Raw:    respBodyBytes,
			Error:  fmt.Errorf("failed to decode fofa response: %w", err),
		}
		if !session.SendResult(results, result) {
			return 0, nil, false
		}
		return 0, nil, false
	}
	if fofaResponse.Error {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: fmt.Errorf("%s", fofaResponse.ErrMsg)}) {
			return 0, nil, false
		}
		return 0, nil, false
	}

	var sizeProbe struct {
		Size *int `json:"size"`
	}
	_ = json.Unmarshal(respBodyBytes, &sizeProbe)
	hasSize := sizeProbe.Size != nil

	fields := strings.TrimSpace(fofaRequest.Fields)
	if fields == "" {
		fields = Fields
	}
	fieldOrder := parseFieldOrder(fields)
	emitted := 0
	for _, fofaResult := range fofaResponse.Results {
		if remaining > 0 && emitted >= remaining {
			break
		}
		result := sources.Result{Source: agent.Name()}
		extras := make(map[string]string, len(fieldOrder))
		for index, field := range fieldOrder {
			if index >= len(fofaResult) {
				continue
			}
			value := strings.TrimSpace(fofaResult[index])
			switch field {
			case "ip":
				result.IP = value
			case "port":
				result.Port, _ = strconv.Atoi(value)
			case "host":
				result.Host = value
			case "link":
				result.Url = value
			}
			if value != "" {
				extras[field] = value
			}
		}
		if len(extras) > 0 {
			result.Extras = extras
		}
		raw, _ := json.Marshal(fofaResult)
		result.Raw = raw
		if !session.SendResult(results, result) {
			return emitted, nil, hasSize
		}
		emitted++
	}
	return emitted, fofaResponse, hasSize
}

func parseFieldOrder(fields string) []string {
	parts := strings.Split(fields, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		field := strings.ToLower(strings.TrimSpace(part))
		if field == "" {
			continue
		}
		result = append(result, field)
	}
	return result
}

type FofaRequest struct {
	Query  string
	Fields string
	Page   int
	Size   int
	Full   bool
}
