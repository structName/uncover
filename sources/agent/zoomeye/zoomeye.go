package zoomeye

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

	"github.com/projectdiscovery/uncover/sources"
)

const DefaultFields = "ip,port,domain,hostname,os,title,product,version,service,banner,country.name,province.name,city.name,asn,isp.name,organization.name,header.server.name,update_time"

var (
	URL = "https://api.zoomeye.ai/v2/search"
	// MaxPageSize is ZoomEye v2's documented per-page ceiling. The Query
	// loop derives the actual per-page size from query.Limit via
	// sources.ClampPageSize.
	MaxPageSize = 100
)

type Agent struct{}

type ZoomEyeRequest struct {
	Query    string
	Page     int
	PageSize int
	Fields   string
}

func (agent *Agent) Name() string {
	return "zoomeye"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.ZoomEyeToken == "" {
		return nil, errors.New("empty zoomeye keys")
	}
	results := make(chan sources.Result)

	go func() {
		defer close(results)

		currentPage := 1
		pageSize := sources.ClampPageSize(query.Limit, MaxPageSize)
		var numberOfResults int
		var reportedTotal *int
		stopReason := ""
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
			zoomeyeRequest := &ZoomEyeRequest{
				Query:    query.Query,
				Page:     currentPage,
				PageSize: pageSize,
				Fields:   query.Fields,
			}

			emitted, zoomeyeResponse, hasTotal := agent.query(session.ResolveURL(agent.Name(), URL), session, zoomeyeRequest, results, remaining)

			if zoomeyeResponse == nil {
				stopReason = sources.StopReasonError
				break
			}
			currentPage++
			numberOfResults += emitted
			if hasTotal && reportedTotal == nil {
				total := zoomeyeResponse.Total
				reportedTotal = &total
			}

			if reportedTotal != nil && (*reportedTotal == 0 || numberOfResults >= *reportedTotal) {
				stopReason = sources.StopReasonExhausted
				break
			}
			if query.Limit <= 0 || numberOfResults >= query.Limit {
				stopReason = sources.StopReasonLimit
				break
			}
			if len(zoomeyeResponse.Results) == 0 {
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

func (agent *Agent) queryURL(session *sources.Session, URL string, zoomeyeRequest *ZoomEyeRequest) (*http.Response, error) {
	// Encode query to base64
	queryBase64 := base64.StdEncoding.EncodeToString([]byte(zoomeyeRequest.Query))

	fields := strings.TrimSpace(zoomeyeRequest.Fields)
	if fields == "" {
		fields = DefaultFields
	}
	requestBody := map[string]interface{}{
		"qbase64":  queryBase64,
		"page":     zoomeyeRequest.Page,
		"pagesize": zoomeyeRequest.PageSize,
		"fields":   fields,
	}

	jsonBody, err := json.Marshal(requestBody)
	if err != nil {
		return nil, err
	}

	request, err := sources.NewHTTPRequest(http.MethodPost, URL, bytes.NewReader(jsonBody))
	if err != nil {
		return nil, err
	}
	request.Header.Set("API-KEY", session.Keys.ZoomEyeToken)
	request.Header.Set("Content-Type", "application/json")
	return session.Do(request, agent.Name())
}

func (agent *Agent) query(URL string, session *sources.Session, zoomeyeRequest *ZoomEyeRequest, results chan sources.Result, remaining int) (int, *ZoomEyeResponse, bool) {
	resp, err := agent.queryURL(session, URL, zoomeyeRequest)
	if resp != nil && resp.Body != nil {
		defer func() { _ = sources.DrainAndClose(resp.Body) }()
	}
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil, false
		}
		return 0, nil, false
	}

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, sources.MaxResponseBodyBytes))
	if readErr != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: readErr}) {
			return 0, nil, false
		}
		return 0, nil, false
	}

	var env struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
		Error   json.RawMessage `json:"error"`
		Total   *int            `json:"total"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(bodyBytes, &env); err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil, false
		}
		return 0, nil, false
	}
	zoomeyeResponse := &ZoomEyeResponse{
		Code:    env.Code,
		Message: env.Message,
		Error:   env.Error,
	}
	if envErr := zoomeyeEnvelopeError(zoomeyeResponse); envErr != nil {
		session.SendResult(results, sources.Result{Source: agent.Name(), Error: envErr})
		return 0, nil, false
	}
	hasTotal := env.Total != nil
	if hasTotal {
		zoomeyeResponse.Total = *env.Total
	}
	dataRaw := bytes.TrimSpace(env.Data)
	if len(dataRaw) > 0 && !bytes.Equal(dataRaw, []byte("null")) {
		if err := json.Unmarshal(dataRaw, &zoomeyeResponse.Results); err != nil {
			if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
				return 0, nil, false
			}
			return 0, nil, false
		}
	}

	rows := zoomeyeResponse.Results
	if remaining > 0 && len(rows) > remaining {
		rows = rows[:remaining]
	}

	emitted := 0
	for _, zr := range rows {
		sourceResult := sources.Result{Source: agent.Name()}
		sourceResult.IP = zr.IP
		sourceResult.Port = zr.Port
		sourceResult.Host = zr.Hostname
		if sourceResult.Host == "" {
			sourceResult.Host = zr.Domain
		}
		sourceResult.Url = zr.URL

		extras := map[string]string{}
		if zr.Title != "" {
			extras["title"] = zr.Title
		}
		if zr.Product != "" {
			extras["product"] = zr.Product
		}
		if zr.App != "" {
			extras["app"] = zr.App
		}
		if zr.Service != "" {
			extras["service"] = zr.Service
		}
		if zr.Banner != "" {
			extras["banner"] = zr.Banner
		}
		if zr.OS != "" {
			extras["os"] = zr.OS
		}
		if zr.HTTPServer != "" {
			extras["header.server.name"] = zr.HTTPServer
		}
		if zr.Country != "" {
			extras["country"] = zr.Country
		}
		province := zr.Province
		if province == "" {
			province = zr.Subdivisions
		}
		if province != "" {
			extras["province"] = province
		}
		if zr.City != "" {
			extras["city"] = zr.City
		}
		if zr.ASN != "" {
			extras["asn"] = zr.ASN
		}
		if zr.ISP != "" {
			extras["isp"] = zr.ISP
		}
		org := zr.Org
		if org == "" {
			org = zr.ISP
		}
		if org != "" {
			extras["org"] = org
		}
		if zr.StatusCode > 0 {
			extras["status_code"] = strconv.Itoa(zr.StatusCode)
		}
		if zr.CertSerial != "" {
			extras["cert.sn"] = zr.CertSerial
		}
		if zr.CertSubjectCN != "" {
			extras["cert.subject.cn"] = zr.CertSubjectCN
		}
		if zr.UpdateTime != "" {
			extras["timestamp"] = zr.UpdateTime
		}
		if len(extras) > 0 {
			sourceResult.Extras = extras
		}

		raw, _ := json.Marshal(zr)
		sourceResult.Raw = raw
		if !session.SendResult(results, sourceResult) {
			return emitted, nil, hasTotal
		}
		emitted++
	}

	return emitted, zoomeyeResponse, hasTotal
}

func zoomeyeEnvelopeError(resp *ZoomEyeResponse) error {
	if resp == nil {
		return nil
	}
	errRaw := bytes.TrimSpace(resp.Error)
	if len(errRaw) > 0 && !bytes.Equal(errRaw, []byte("null")) && !bytes.Equal(errRaw, []byte("false")) && !bytes.Equal(errRaw, []byte(`""`)) {
		var errStr string
		if err := json.Unmarshal(errRaw, &errStr); err == nil {
			if trimmed := strings.TrimSpace(errStr); trimmed != "" {
				return fmt.Errorf("zoomeye error: %s", trimmed)
			}
		} else {
			return fmt.Errorf("zoomeye error: %s", string(errRaw))
		}
	}
	codeRaw := bytes.TrimSpace(resp.Code)
	if len(codeRaw) == 0 || bytes.Equal(codeRaw, []byte("null")) {
		return nil
	}
	msg := strings.TrimSpace(resp.Message)
	var num int
	if err := json.Unmarshal(codeRaw, &num); err == nil {
		if num == 60000 || num == http.StatusOK {
			return nil
		}
		if msg != "" {
			return fmt.Errorf("zoomeye error (code %d): %s", num, msg)
		}
		return fmt.Errorf("zoomeye error (code %d)", num)
	}
	var str string
	if err := json.Unmarshal(codeRaw, &str); err == nil {
		s := strings.TrimSpace(str)
		if s == "" || s == "60000" || s == "200" {
			return nil
		}
		if msg != "" {
			return fmt.Errorf("zoomeye error (code %s): %s", s, msg)
		}
		return fmt.Errorf("zoomeye error (code %s)", s)
	}
	if msg != "" {
		return fmt.Errorf("zoomeye error (code %s): %s", string(codeRaw), msg)
	}
	return fmt.Errorf("zoomeye error (code %s)", string(codeRaw))
}
