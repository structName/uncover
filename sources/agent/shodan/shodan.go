package shodan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/projectdiscovery/uncover/sources"
)

const (
	URL = "https://api.shodan.io/shodan/host/search?key=%s&query=%s&page=%d"
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "shodan"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.Shodan == "" {
		return nil, errors.New("empty shodan keys")
	}
	results := make(chan sources.Result)

	go func() {
		defer close(results)

		currentPage := 1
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
			shodanRequest := &ShodanRequest{
				Query: query.Query,
				Page:  currentPage,
			}

			emitted, shodanResponse, hasTotal := agent.query(session.ResolveURL(agent.Name(), URL), session, shodanRequest, results, remaining)
			if shodanResponse == nil {
				stopReason = sources.StopReasonError
				break
			}
			currentPage++
			numberOfResults += emitted
			if hasTotal && reportedTotal == nil {
				total := shodanResponse.Total
				reportedTotal = &total
			}

			if hasTotal && shodanResponse.Total == 0 {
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
			if len(shodanResponse.Results) == 0 {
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

func (agent *Agent) queryURL(session *sources.Session, URL string, shodanRequest *ShodanRequest) (*http.Response, error) {
	shodanURL := fmt.Sprintf(URL, session.Keys.Shodan, url.QueryEscape(shodanRequest.Query), shodanRequest.Page)
	request, err := sources.NewHTTPRequest(http.MethodGet, shodanURL, nil)
	if err != nil {
		return nil, err
	}
	return session.Do(request, agent.Name())
}

func (agent *Agent) query(URL string, session *sources.Session, shodanRequest *ShodanRequest, results chan sources.Result, remaining int) (int, *ShodanResponse, bool) {
	resp, err := agent.queryURL(session, URL, shodanRequest)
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

	var decoded struct {
		Total   *int                     `json:"total"`
		Results []map[string]interface{} `json:"matches"`
	}
	dec := json.NewDecoder(bytes.NewReader(bodyBytes))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil, false
		}
		return 0, nil, false
	}

	shodanResponse := &ShodanResponse{
		Results: decoded.Results,
	}
	hasTotal := decoded.Total != nil
	if hasTotal {
		shodanResponse.Total = *decoded.Total
	}

	matches := shodanResponse.Results
	if remaining > 0 && len(matches) > remaining {
		matches = matches[:remaining]
	}

	emitted := 0
	for _, shodanResult := range matches {
		result := sources.Result{Source: agent.Name()}
		if port, ok := jsonNumberToInt(shodanResult["port"]); ok {
			result.Port = port
		}
		if ip, ok := shodanResult["ip_str"].(string); ok {
			result.IP = ip
		}
		if hostnames, ok := shodanResult["hostnames"].([]interface{}); ok {
			for _, hostname := range hostnames {
				result.Host = fmt.Sprint(hostname)
			}
		}

		extras := map[string]string{}
		if v, ok := shodanResult["transport"].(string); ok && v != "" {
			extras["transport"] = v
		}
		if v, ok := shodanResult["product"].(string); ok && v != "" {
			extras["product"] = v
		}
		if v, ok := shodanResult["data"].(string); ok && v != "" {
			extras["data"] = v
		}
		if v, ok := shodanResult["asn"].(string); ok && strings.TrimSpace(v) != "" {
			extras["asn"] = strings.TrimSpace(v)
		}
		if v, ok := shodanResult["org"].(string); ok && strings.TrimSpace(v) != "" {
			extras["org"] = strings.TrimSpace(v)
		}
		if v, ok := shodanResult["timestamp"].(string); ok && strings.TrimSpace(v) != "" {
			extras["timestamp"] = strings.TrimSpace(v)
		}
		if httpData, ok := shodanResult["http"].(map[string]interface{}); ok {
			if v, ok := httpData["title"].(string); ok && v != "" {
				extras["http.title"] = v
			}
			if v, ok := httpData["server"].(string); ok && v != "" {
				extras["http.server"] = v
			}
			if v, ok := jsonNumberToInt(httpData["status"]); ok {
				extras["http.status"] = strconv.Itoa(v)
			}
			if fav, ok := httpData["favicon"].(map[string]interface{}); ok {
				if hashStr := normalizeShodanIntString(fav["hash"]); hashStr != "" {
					extras["http.favicon.hash"] = hashStr
				}
			}
		}
		if sslData, ok := shodanResult["ssl"].(map[string]interface{}); ok {
			if certData, ok := sslData["cert"].(map[string]interface{}); ok {
				if serial := normalizeShodanCertSerial(certData["serial"]); serial != "" {
					extras["ssl.cert.serial"] = serial
				}
				if subject, ok := certData["subject"].(map[string]interface{}); ok {
					if cn := pickStringMap(subject, "CN", "cn"); cn != "" {
						extras["ssl.cert.subject.cn"] = cn
					}
					if org := pickStringMap(subject, "O", "o"); org != "" {
						extras["ssl.cert.subject.o"] = org
					}
				}
			}
		}
		if loc, ok := shodanResult["location"].(map[string]interface{}); ok {
			for _, k := range []string{"country_name", "country_code", "region_code", "city"} {
				if v, ok := loc[k].(string); ok && v != "" {
					extras[k] = v
				}
			}
		}
		if len(extras) > 0 {
			result.Extras = extras
		}

		raw, _ := json.Marshal(shodanResult)
		result.Raw = raw
		if !session.SendResult(results, result) {
			return emitted, nil, hasTotal
		}
		emitted++
	}

	return emitted, shodanResponse, hasTotal
}

func jsonNumberToInt(v interface{}) (int, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return int(i), true
		}
		if f, err := n.Float64(); err == nil {
			return int(f), true
		}
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	}
	return 0, false
}

func normalizeShodanIntString(v interface{}) string {
	switch val := v.(type) {
	case json.Number:
		s := strings.TrimSpace(val.String())
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return strconv.FormatInt(i, 10)
		}
	case string:
		s := strings.TrimSpace(val)
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return strconv.FormatInt(i, 10)
		}
	case float64:
		return strconv.FormatInt(int64(val), 10)
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	}
	return ""
}

func normalizeShodanCertSerial(v interface{}) string {
	switch val := v.(type) {
	case json.Number:
		s := strings.TrimSpace(val.String())
		if s == "" {
			return ""
		}
		if bi, ok := new(big.Int).SetString(s, 10); ok && bi.Sign() >= 0 {
			return bi.Text(16)
		}
		return s
	case string:
		s := strings.TrimSpace(val)
		if s == "" {
			return ""
		}
		if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
			cleaned := strings.ReplaceAll(s[2:], ":", "")
			if bi, ok := new(big.Int).SetString(cleaned, 16); ok && bi.Sign() >= 0 {
				return bi.Text(16)
			}
			return strings.ToLower(cleaned)
		}
		if strings.Contains(s, ":") {
			cleaned := strings.ReplaceAll(s, ":", "")
			if bi, ok := new(big.Int).SetString(cleaned, 16); ok && bi.Sign() >= 0 {
				return bi.Text(16)
			}
			return strings.ToLower(cleaned)
		}
		if bi, ok := new(big.Int).SetString(s, 10); ok && bi.Sign() >= 0 {
			return bi.Text(16)
		}
		if bi, ok := new(big.Int).SetString(s, 16); ok && bi.Sign() >= 0 {
			return bi.Text(16)
		}
		return strings.ToLower(s)
	}
	return ""
}

func pickStringMap(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

type ShodanRequest struct {
	Query string
	Page  int
}
