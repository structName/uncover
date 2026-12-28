package quake

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/projectdiscovery/uncover/sources"
	errorutil "github.com/projectdiscovery/utils/errors"
)

const (
	URL = "https://quake.360.net/api/v3/search/quake_service"
	// Size is Quake's API maximum per-page ceiling. The Query loop
	// derives the actual per-page size from query.Limit via
	// sources.ClampPageSize.
	Size = 100
)

var (
	IgnoreCache = true
	Latest      = true
	StartTime   = ""
	EndTime     = ""
	Include     = []string{
		"ip", "port", "hostname",
		"asn", "org", "transport",
		"service.name",
		"service.banner",
		"service.http.title",
		"service.http.status_code",
		"location.country_cn",
		"location.province_cn",
		"location.city_cn",
		"components",
	}
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "quake"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.QuakeToken == "" {
		return nil, errors.New("empty quake keys")
	}

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		numberOfResults := 0
		var reportedTotal *int
		stopReason := ""
		pageSize := sources.ClampPageSize(query.Limit, Size)
		include := resolveInclude(query.Include)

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
			quakeRequest := &Request{
				Query:       query.Query,
				Size:        pageSize,
				Start:       numberOfResults,
				IgnoreCache: IgnoreCache,
				Latest:      Latest,
				StartTime:   StartTime,
				EndTime:     EndTime,
				Include:     include,
			}
			emitted, quakeResponse := agent.query(session.ResolveURL(agent.Name(), URL), session, quakeRequest, results, remaining)

			if quakeResponse == nil {
				stopReason = sources.StopReasonError
				break
			}

			numberOfResults += emitted
			if quakeResponse.Meta.Pagination.Total != nil && reportedTotal == nil {
				total := *quakeResponse.Meta.Pagination.Total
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
			if len(quakeResponse.Data) == 0 {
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

// resolveInclude prefers request-scoped include; empty falls back to package default.
func resolveInclude(requestInclude []string) []string {
	if len(requestInclude) == 0 {
		return append([]string(nil), Include...)
	}
	out := make([]string, 0, len(requestInclude))
	for _, f := range requestInclude {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), Include...)
	}
	return out
}

func (agent *Agent) query(URL string, session *sources.Session, quakeRequest *Request, results chan sources.Result, remaining int) (int, *Response) {
	resp, err := agent.queryURL(session, URL, quakeRequest)
	if resp != nil && resp.Body != nil {
		defer func() { _ = sources.DrainAndClose(resp.Body) }()
	}
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, nil
		}
		return 0, nil
	}

	respdata, err := io.ReadAll(io.LimitReader(resp.Body, sources.MaxResponseBodyBytes))
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: fmt.Errorf("failed to read quake response: %w", err)}) {
			return 0, nil
		}
		return 0, nil
	}
	var env struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
		Meta    json.RawMessage `json:"meta"`
	}
	if err := json.NewDecoder(bytes.NewReader(respdata)).Decode(&env); err != nil {
		errx := errorutil.NewWithErr(err).Msgf("failed to decode quake response: %v", err)
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: errx}) {
			return 0, nil
		}
		return 0, nil
	}
	if codeErr := quakeCodeError(env.Code, env.Message); codeErr != nil {
		session.SendResult(results, sources.Result{Source: agent.Name(), Error: codeErr})
		return 0, nil
	}
	quakeResponse := &Response{
		Code:    env.Code,
		Message: env.Message,
	}
	metaRaw := bytes.TrimSpace(env.Meta)
	if len(metaRaw) > 0 && !bytes.Equal(metaRaw, []byte("null")) {
		if err := json.Unmarshal(metaRaw, &quakeResponse.Meta); err != nil {
			errx := errorutil.NewWithErr(err).Msgf("failed to decode quake response: %v", err)
			if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: errx}) {
				return 0, nil
			}
			return 0, nil
		}
	}
	dataRaw := bytes.TrimSpace(env.Data)
	if len(dataRaw) > 0 && !bytes.Equal(dataRaw, []byte("null")) {
		if err := json.Unmarshal(dataRaw, &quakeResponse.Data); err != nil {
			errx := errorutil.NewWithErr(err).Msgf("failed to decode quake response: %v", err)
			if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: errx}) {
				return 0, nil
			}
			return 0, nil
		}
	}

	rows := quakeResponse.Data
	if remaining > 0 && len(rows) > remaining {
		rows = rows[:remaining]
	}

	emitted := 0
	for _, qr := range rows {
		result := sources.Result{Source: agent.Name()}
		result.IP = qr.IP
		result.Port = qr.Port
		result.Host = qr.Hostname

		extras := map[string]string{}
		if asn := formatQuakeASN(qr.ASN); asn != "" {
			extras["asn"] = asn
		}
		if org := strings.TrimSpace(qr.Org); org != "" {
			extras["org"] = org
		}
		if transport := strings.TrimSpace(qr.Transport); transport != "" {
			extras["transport"] = transport
		}
		if qr.Service != nil {
			if qr.Service.Name != "" {
				extras["service.name"] = qr.Service.Name
			}
			if qr.Service.Banner != "" {
				extras["service.banner"] = qr.Service.Banner
			}
			if qr.Service.HTTP != nil {
				if qr.Service.HTTP.Title != "" {
					extras["service.http.title"] = qr.Service.HTTP.Title
				}
				if qr.Service.HTTP.StatusCode > 0 {
					extras["service.http.status_code"] = strconv.Itoa(qr.Service.HTTP.StatusCode)
				}
			}
			if sn, cn, org := extractQuakeCertFields(qr.Service); sn != "" || cn != "" || org != "" {
				if sn != "" {
					extras["cert.sn"] = sn
				}
				if cn != "" {
					extras["cert.subject.cn"] = cn
				}
				if org != "" {
					extras["cert.subject.o"] = org
				}
			}
		}
		if qr.Location != nil {
			if qr.Location.CountryCN != "" {
				extras["location.country_cn"] = qr.Location.CountryCN
			}
			if qr.Location.ProvinceCN != "" {
				extras["location.province_cn"] = qr.Location.ProvinceCN
			}
			if qr.Location.CityCN != "" {
				extras["location.city_cn"] = qr.Location.CityCN
			}
		}
		if names := joinQuakeComponents(qr.Components); names != "" {
			extras["components.product_name"] = names
		}
		if len(extras) > 0 {
			result.Extras = extras
		}

		raw, _ := json.Marshal(qr)
		result.Raw = raw
		if !session.SendResult(results, result) {
			return emitted, nil
		}
		emitted++
	}

	return emitted, quakeResponse
}

func quakeCodeError(raw json.RawMessage, message string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	msg := strings.TrimSpace(message)
	var num int
	if err := json.Unmarshal(trimmed, &num); err == nil {
		if num == 0 {
			return nil
		}
		if msg != "" {
			return fmt.Errorf("quake error (code %d): %s", num, msg)
		}
		return fmt.Errorf("quake error (code %d)", num)
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		s := strings.TrimSpace(str)
		if s == "" || s == "0" {
			return nil
		}
		if msg != "" {
			return fmt.Errorf("quake error (code %s): %s", s, msg)
		}
		return fmt.Errorf("quake error (code %s)", s)
	}
	if msg != "" {
		return fmt.Errorf("quake error (code %s): %s", string(trimmed), msg)
	}
	return fmt.Errorf("quake error (code %s)", string(trimmed))
}

func (agent *Agent) queryURL(session *sources.Session, URL string, quakeRequest *Request) (*http.Response, error) {
	body, err := json.Marshal(quakeRequest)
	if err != nil {
		return nil, err
	}

	request, err := sources.NewHTTPRequest(
		http.MethodPost,
		URL,
		bytes.NewReader(body),
	)
	if err != nil {
		return nil, err
	}

	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-QuakeToken", session.Keys.QuakeToken)
	return session.Do(request, agent.Name())
}

func joinQuakeComponents(comps []quakeComponent) string {
	if len(comps) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(comps))
	names := make([]string, 0, len(comps))
	for _, c := range comps {
		name := strings.TrimSpace(c.ProductName)
		if name == "" {
			continue
		}
		norm := strings.ToLower(name)
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}

func formatQuakeASN(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var num int64
	if err := json.Unmarshal(trimmed, &num); err == nil {
		if num <= 0 {
			return ""
		}
		return "AS" + strconv.FormatInt(num, 10)
	}
	var str string
	if err := json.Unmarshal(trimmed, &str); err == nil {
		s := strings.TrimSpace(str)
		if s == "" {
			return ""
		}
		upper := strings.ToUpper(s)
		if strings.HasPrefix(upper, "AS") {
			rest := strings.TrimSpace(upper[2:])
			if rest == "" || rest == "0" {
				return ""
			}
			return "AS" + rest
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if n <= 0 {
				return ""
			}
			return "AS" + strconv.FormatInt(n, 10)
		}
		return s
	}
	return ""
}

func extractQuakeCertFields(svc *quakeService) (string, string, string) {
	if svc == nil {
		return "", "", ""
	}
	var cert *quakeTLSCertificate
	if svc.TLS != nil {
		switch {
		case svc.TLS.HandshakeLog != nil && svc.TLS.HandshakeLog.ServerCertificates != nil && svc.TLS.HandshakeLog.ServerCertificates.Certificate != nil:
			cert = svc.TLS.HandshakeLog.ServerCertificates.Certificate
		case svc.TLS.Certificate != nil:
			cert = svc.TLS.Certificate
		case svc.TLS.Cert != nil:
			cert = svc.TLS.Cert
		}
	}
	if cert == nil {
		cert = svc.Cert
	}
	if cert == nil || cert.Parsed == nil {
		return "", "", ""
	}
	sn := strings.TrimSpace(cert.Parsed.SerialNumberHex)
	if sn == "" {
		sn = decodeRawScalarString(cert.Parsed.SerialNumber)
	}
	var cn, org string
	if cert.Parsed.Subject != nil {
		cn = firstNonEmptyQuakeStrings(cert.Parsed.Subject.CommonName, cert.Parsed.Subject.CN)
		org = firstNonEmptyQuakeStrings(cert.Parsed.Subject.Organization, cert.Parsed.Subject.O)
	}
	return sn, cn, org
}

func decodeRawScalarString(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&num); err == nil {
		return strings.TrimSpace(num.String())
	}
	return ""
}

func firstNonEmptyQuakeStrings(groups ...flexibleStrings) string {
	for _, g := range groups {
		for _, item := range g {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}
