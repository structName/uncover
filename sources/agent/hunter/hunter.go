package hunter

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/projectdiscovery/gologger"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	URL = "https://hunter.qianxin.com/openApi/search?api-key=%s&search=%s&page=%d&page_size=%d&is_web=%d&start_time=%s&end_time=%s"
)

var (
	// Size is Hunter's API maximum per-page ceiling. Kept exported for
	// backwards compatibility; the Query loop derives the actual per-page
	// size from query.Limit via sources.ClampPageSize.
	Size       = 100
	StatusCode = ""
	PortFilter = false
	IsWeb      = 0
	StartTime  = ""
	EndTime    = ""
)

type Agent struct{}

// joinHunterComponentNames flattens Hunter's [{name, version}] array to
// "nginx, apache" — names only, comma-separated, version dropped (still
// available via RawData for callers that need it).
func joinHunterComponentNames(comps []HunterComponent) string {
	if len(comps) == 0 {
		return ""
	}
	names := make([]string, 0, len(comps))
	for _, c := range comps {
		if name := strings.TrimSpace(c.Name); name != "" {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

func (agent *Agent) Name() string {
	return "hunter"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.HunterToken == "" {
		return nil, errors.New("empty hunter keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0
		var reportedTotal *int
		stopReason := ""
		page := 1
		pageSize := sources.ClampPageSize(query.Limit, Size)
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
			hunterRequest := &Request{
				ApiKey:     session.Keys.HunterToken,
				Search:     query.Query,
				Page:       page,
				PageSize:   pageSize,
				StatusCode: StatusCode,
				PortFilter: PortFilter,
				IsWeb:      IsWeb,
				StartTime:  StartTime,
				EndTime:    EndTime,
			}
			emitted, hunterResponse, hasTotal := agent.query(session.ResolveURL(agent.Name(), URL), session, hunterRequest, results, remaining)

			if hunterResponse == nil {
				stopReason = sources.StopReasonError
				break
			}

			numberOfResults += emitted
			page++
			if hasTotal && reportedTotal == nil {
				total := hunterResponse.Data.Total
				reportedTotal = &total
			}

			if hasTotal && hunterResponse.Data.Total == 0 {
				stopReason = sources.StopReasonExhausted
				break
			}
			if reportedTotal != nil && numberOfResults >= *reportedTotal {
				stopReason = sources.StopReasonExhausted
				break
			}
			if query.Limit <= 0 || numberOfResults >= query.Limit {
				stopReason = sources.StopReasonLimit
				break
			}
			if len(hunterResponse.Data.Arr) == 0 {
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

func (agent *Agent) query(URL string, session *sources.Session, hunterRequest *Request, results chan sources.Result, remaining int) (int, *Response, bool) {
	resp, err := agent.queryURL(session, URL, hunterRequest)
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

	respBodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, sources.MaxResponseBodyBytes))
	if readErr != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: readErr}) {
			return 0, nil, false
		}
		return 0, nil, false
	}
	var env struct {
		Code    json.RawMessage `json:"code"`
		Msg     string          `json:"msg"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(respBodyBytes, &env); err != nil {
		result := sources.Result{Source: agent.Name(), Error: err}
		result.Raw = respBodyBytes
		if !session.SendResult(results, result) {
			return 0, nil, false
		}
		return 0, nil, false
	}
	code, codeErr := hunterCodeError(env.Code, env.Msg, env.Message)
	if codeErr != nil {
		session.SendResult(results, sources.Result{
			Source: agent.Name(),
			Raw:    respBodyBytes,
			Error:  codeErr,
		})
		return 0, nil, false
	}

	hunterResponse := &Response{
		Code:    code,
		Msg:     env.Msg,
		Message: env.Message,
	}
	hasTotal := false
	dataRaw := bytes.TrimSpace(env.Data)
	if len(dataRaw) > 0 && !bytes.Equal(dataRaw, []byte("null")) {
		if err := json.Unmarshal(dataRaw, &hunterResponse.Data); err != nil {
			result := sources.Result{Source: agent.Name(), Error: err}
			result.Raw = respBodyBytes
			if !session.SendResult(results, result) {
				return 0, nil, false
			}
			return 0, nil, false
		}
		var totalProbe struct {
			Total *int `json:"total"`
		}
		_ = json.Unmarshal(dataRaw, &totalProbe)
		hasTotal = totalProbe.Total != nil
	}

	emitted := 0
	if hunterResponse.Data.Total > 0 {
		for _, hunterResult := range hunterResponse.Data.Arr {
			if remaining > 0 && emitted >= remaining {
				break
			}
			result := sources.Result{Source: agent.Name()}
			result.IP = hunterResult.IP
			result.Port = hunterResult.Port
			result.Host = hunterResult.Domain
			result.Url = hunterResult.URL

			extras := map[string]string{}
			if hunterResult.WebTitle != "" {
				extras["web_title"] = hunterResult.WebTitle
			}
			if hunterResult.Banner != "" {
				extras["banner"] = hunterResult.Banner
			}
			if hunterResult.Country != "" {
				extras["country"] = hunterResult.Country
			}
			if hunterResult.Province != "" {
				extras["province"] = hunterResult.Province
			}
			if hunterResult.City != "" {
				extras["city"] = hunterResult.City
			}
			if hunterResult.Protocol != "" {
				extras["protocol"] = hunterResult.Protocol
			}
			if hunterResult.StatusCode > 0 {
				extras["status_code"] = strconv.Itoa(hunterResult.StatusCode)
			}
			if name := joinHunterComponentNames(hunterResult.Component); name != "" {
				extras["component"] = name
			}
			if v := strings.TrimSpace(hunterResult.AsOrg); v != "" {
				extras["org"] = v
			}
			if v := strings.TrimSpace(hunterResult.ISP); v != "" {
				extras["isp"] = v
			}
			if v := strings.TrimSpace(hunterResult.Number); v != "" {
				extras["icp"] = v
			}
			if v := strings.TrimSpace(hunterResult.OS); v != "" {
				extras["os"] = v
			}
			if v := strings.TrimSpace(hunterResult.UpdatedAt); v != "" {
				extras["timestamp"] = v
			}
			if len(extras) > 0 {
				result.Extras = extras
			}

			raw, _ := json.Marshal(hunterResult)
			result.Raw = raw
			if !session.SendResult(results, result) {
				return emitted, nil, hasTotal
			}
			emitted++
		}
	}

	return emitted, hunterResponse, hasTotal
}

func (agent *Agent) queryURL(session *sources.Session, URL string, hunterRequest *Request) (*http.Response, error) {
	base64Query := base64.URLEncoding.EncodeToString([]byte(hunterRequest.Search))
	hunterURL := fmt.Sprintf(URL, hunterRequest.ApiKey, base64Query, hunterRequest.Page, hunterRequest.PageSize, hunterRequest.IsWeb, hunterRequest.StartTime, hunterRequest.EndTime)
	request, err := sources.NewHTTPRequest(http.MethodGet, hunterURL, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	return session.Do(request, agent.Name())
}

func hunterCodeError(raw json.RawMessage, msg, message string) (int, error) {
	errText := strings.TrimSpace(msg)
	if errText == "" {
		errText = strings.TrimSpace(message)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, fmt.Errorf("hunter error (code 0): %s", errText)
	}
	var num int
	if err := json.Unmarshal(trimmed, &num); err == nil {
		if num == http.StatusOK {
			return num, nil
		}
		return num, fmt.Errorf("hunter error (code %d): %s", num, errText)
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		s := strings.TrimSpace(str)
		if s == "200" {
			return http.StatusOK, nil
		}
		return 0, fmt.Errorf("hunter error (code %s): %s", s, errText)
	}
	return 0, fmt.Errorf("hunter error (code %s): %s", string(trimmed), errText)
}
