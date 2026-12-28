package censys

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	censyssdkgo "github.com/censys/censys-sdk-go"
	"github.com/censys/censys-sdk-go/models/components"
	"github.com/censys/censys-sdk-go/models/operations"
	"github.com/projectdiscovery/uncover/sources"
)

const (
	MaxPerPage = 100
	// DefaultBaseURL is the default Censys API base URL. The Query method
	// resolves session.BaseURLs["censys"] to override it (used in tests
	// against httptest servers and in staging environments).
	DefaultBaseURL = "https://api.platform.censys.io"
)

type Agent struct{}

func (agent *Agent) Name() string {
	return "censys"
}

func (agent *Agent) Query(session *sources.Session, query *sources.Query) (chan sources.Result, error) {
	if session.Keys.CensysToken == "" || session.Keys.CensysOrgId == "" {
		return nil, errors.New("empty censys keys")
	}

	// Create the Censys SDK client once
	sdkOpts := []censyssdkgo.SDKOption{
		censyssdkgo.WithOrganizationID(session.Keys.CensysOrgId),
		censyssdkgo.WithSecurity(session.Keys.CensysToken),
		censyssdkgo.WithClient(session.Client.HTTPClient),
	}
	if baseURL := session.ResolveURL(agent.Name(), DefaultBaseURL); baseURL != DefaultBaseURL {
		sdkOpts = append(sdkOpts, censyssdkgo.WithServerURL(baseURL))
	}
	s := censyssdkgo.New(sdkOpts...)

	results := make(chan sources.Result)

	go func() {
		defer close(results)

		var numberOfResults int
		var processedHits int
		var skippedHits int
		var reportedTotal *int
		stopReason := ""
		perPage := sources.ClampPageSize(query.Limit, MaxPerPage)
		nextCursor := ""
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
			censysRequest := &CensysRequest{
				Query:   query.Query,
				PerPage: perPage,
				Cursor:  nextCursor,
			}
			emitted, skipped, truncatedInPage, censysResponse := agent.query(session, s, censysRequest, results, remaining)
			numberOfResults += emitted
			skippedHits += skipped
			if censysResponse == nil {
				stopReason = sources.StopReasonError
				break
			}
			result := censysResponse.ResponseEnvelopeSearchQueryResponse.Result
			if result == nil {
				stopReason = sources.StopReasonEmptyPage
				break
			}
			if reportedTotal == nil {
				total := int(result.TotalHits)
				reportedTotal = &total
			}
			processedHits += len(result.Hits)
			if truncatedInPage {
				stopReason = sources.StopReasonLimit
				break
			}
			if len(result.Hits) == 0 {
				if reportedTotal != nil && *reportedTotal == 0 && skippedHits == 0 {
					stopReason = sources.StopReasonExhausted
				} else {
					stopReason = sources.StopReasonEmptyPage
				}
				break
			}
			if result.NextPageToken == "" {
				if skippedHits == 0 {
					stopReason = sources.StopReasonExhausted
				} else {
					stopReason = sources.StopReasonEmptyPage
				}
				break
			}
			if query.Limit <= 0 || numberOfResults >= query.Limit || (numberOfResults == 0 && processedHits >= query.Limit) {
				stopReason = sources.StopReasonLimit
				break
			}
			nextCursor = result.NextPageToken
		}
		if session.Context().Err() == nil {
			session.SendResult(results, sources.Result{
				Source: agent.Name(),
				Summary: &sources.QuerySummary{
					ReportedTotal: reportedTotal,
					RawFetched:    numberOfResults,
					SkippedHits:   skippedHits,
					StopReason:    stopReason,
				},
			})
		}
	}()

	return results, nil
}

func (agent *Agent) queryURL(session *sources.Session, s *censyssdkgo.SDK, censysRequest *CensysRequest) (*operations.V3GlobaldataSearchQueryResponse, error) {
	ctx := context.Background()
	if session != nil {
		ctx = session.Context()
	}

	return s.GlobalData.Search(ctx, operations.V3GlobaldataSearchQueryRequest{
		SearchQueryInputBody: components.SearchQueryInputBody{
			PageSize:  censyssdkgo.Int64(int64(censysRequest.PerPage)),
			Query:     censysRequest.Query,
			PageToken: &censysRequest.Cursor,
		},
	})
}

func (agent *Agent) query(session *sources.Session, s *censyssdkgo.SDK, censysRequest *CensysRequest, results chan sources.Result, remaining int) (int, int, bool, *operations.V3GlobaldataSearchQueryResponse) {
	resp, err := agent.queryURL(session, s, censysRequest)
	if err != nil {
		if !session.SendResult(results, sources.Result{Source: agent.Name(), Error: err}) {
			return 0, 0, false, nil
		}
		return 0, 0, false, nil
	}

	emitted := 0
	skipped := 0
	if result := resp.ResponseEnvelopeSearchQueryResponse.Result; result != nil {
		for _, censysResult := range result.Hits {
			switch {
			case censysResult.HostV1 != nil:
				n, skip, truncated, ok := agent.emitHostHit(session, censysResult.HostV1.Resource, results, remaining-emitted, remaining > 0)
				emitted += n
				skipped += skip
				if !ok {
					return emitted, skipped, false, nil
				}
				if truncated {
					return emitted, skipped, true, resp
				}
			case censysResult.WebpropertyV1 != nil:
				if len(censysResult.WebpropertyV1.Resource.Endpoints) == 0 {
					skipped++
					continue
				}
				for _, host := range censysResult.WebpropertyV1.Resource.Endpoints {
					if remaining > 0 && emitted >= remaining {
						return emitted, skipped, true, resp
					}
					r := buildWebpropertyResult(agent.Name(), host)
					if !session.SendResult(results, r) {
						return emitted, skipped, false, nil
					}
					emitted++
				}
			default:
				skipped++
			}
		}
	}

	return emitted, skipped, false, resp
}

func buildWebpropertyResult(source string, host components.EndpointScanState) sources.Result {
	r := sources.Result{Source: source}
	if host.IP != nil {
		r.IP = *host.IP
	}
	if host.Hostname != nil {
		r.Host = *host.Hostname
	}
	if host.Port != nil {
		r.Port = *host.Port
	}
	if host.HTTP != nil && host.HTTP.URI != nil {
		r.Url = *host.HTTP.URI
	}

	extras := map[string]string{}
	if host.HTTP != nil {
		if host.HTTP.HTMLTitle != nil && *host.HTTP.HTMLTitle != "" {
			extras["http.title"] = *host.HTTP.HTMLTitle
		}
		if host.HTTP.StatusCode != nil && *host.HTTP.StatusCode > 0 {
			extras["http.status_code"] = strconv.Itoa(*host.HTTP.StatusCode)
		}
	}
	if host.Banner != nil && *host.Banner != "" {
		extras["banner"] = *host.Banner
	}
	if len(extras) > 0 {
		r.Extras = extras
	}

	raw, _ := json.Marshal(host)
	r.Raw = raw
	return r
}

func (agent *Agent) emitHostHit(session *sources.Session, hostRes components.Host, results chan sources.Result, limitLeft int, hasLimit bool) (int, int, bool, bool) {
	hostIP := derefTrim(hostRes.IP)
	hostName := extractHostPrimaryDNS(hostRes.DNS)
	baseExtras := extractHostBaseExtras(hostRes)

	if len(hostRes.Services) == 0 {
		if hostIP == "" {
			return 0, 1, false, true
		}
		if hasLimit && limitLeft <= 0 {
			return 0, 0, true, true
		}
		r := sources.Result{
			Source: agent.Name(),
			IP:     hostIP,
			Host:   hostName,
		}
		if len(baseExtras) > 0 {
			r.Extras = baseExtras
		}
		raw, _ := json.Marshal(hostRes)
		r.Raw = raw
		if !session.SendResult(results, r) {
			return 0, 0, false, false
		}
		return 1, 0, false, true
	}

	emitted := 0
	for _, svc := range hostRes.Services {
		if hasLimit && emitted >= limitLeft {
			return emitted, 0, true, true
		}
		r := buildHostServiceResult(agent.Name(), hostIP, hostName, baseExtras, svc)
		if !session.SendResult(results, r) {
			return emitted, 0, false, false
		}
		emitted++
	}
	return emitted, 0, false, true
}

func buildHostServiceResult(source, hostIP, hostName string, baseExtras map[string]string, svc components.Service) sources.Result {
	r := sources.Result{
		Source: source,
		IP:     derefTrim(svc.IP),
		Host:   hostName,
	}
	if r.IP == "" {
		r.IP = hostIP
	}
	if svc.Port != nil {
		r.Port = *svc.Port
	}

	var uri, httpTitle, epIP, epHost, epBanner, epScanTime string
	var epPort, httpStatusCode int
	for _, ep := range svc.Endpoints {
		if epIP == "" {
			epIP = derefTrim(ep.IP)
		}
		if epHost == "" {
			epHost = derefTrim(ep.Hostname)
		}
		if epPort == 0 && ep.Port != nil && *ep.Port > 0 {
			epPort = *ep.Port
		}
		if epBanner == "" {
			epBanner = derefTrim(ep.Banner)
		}
		if epScanTime == "" {
			epScanTime = derefTrim(ep.ScanTime)
		}
		if ep.HTTP != nil {
			if uri == "" {
				uri = derefTrim(ep.HTTP.URI)
			}
			if httpTitle == "" {
				httpTitle = derefTrim(ep.HTTP.HTMLTitle)
			}
			if httpStatusCode == 0 && ep.HTTP.StatusCode != nil && *ep.HTTP.StatusCode > 0 {
				httpStatusCode = *ep.HTTP.StatusCode
			}
		}
	}
	if r.IP == "" {
		r.IP = epIP
	}
	if r.Host == "" {
		r.Host = epHost
	}
	if r.Port == 0 && epPort > 0 {
		r.Port = epPort
	}
	r.Url = uri

	extras := make(map[string]string, len(baseExtras)+10)
	for k, v := range baseExtras {
		extras[k] = v
	}
	if httpTitle != "" {
		extras["http.title"] = httpTitle
	}
	if httpStatusCode > 0 {
		extras["http.status_code"] = strconv.Itoa(httpStatusCode)
	}
	banner := derefTrim(svc.Banner)
	if banner == "" {
		banner = epBanner
	}
	if banner != "" {
		extras["banner"] = banner
	}
	if proto := derefTrim(svc.Protocol); proto != "" {
		extras["protocol"] = proto
	}
	if svc.TransportProtocol != nil {
		if tp := strings.TrimSpace(string(*svc.TransportProtocol)); tp != "" {
			extras["transport"] = tp
		}
	}
	if comp := joinSoftwareComponents(svc.Software); comp != "" {
		extras["component"] = comp
	}
	if svc.Cert != nil && svc.Cert.Parsed != nil {
		sn := derefTrim(svc.Cert.Parsed.SerialNumberHex)
		if sn == "" {
			sn = derefTrim(svc.Cert.Parsed.SerialNumber)
		}
		if sn != "" {
			extras["cert.sn"] = sn
		}
		if svc.Cert.Parsed.Subject != nil {
			if cn := firstNonEmptySlice(svc.Cert.Parsed.Subject.CommonName); cn != "" {
				extras["cert.subject.cn"] = cn
			}
			if org := firstNonEmptySlice(svc.Cert.Parsed.Subject.Organization); org != "" {
				extras["cert.subject.o"] = org
			}
		}
	}
	ts := derefTrim(svc.ScanTime)
	if ts == "" {
		ts = epScanTime
	}
	if ts != "" {
		extras["timestamp"] = ts
	}
	if len(extras) > 0 {
		r.Extras = extras
	}

	raw, _ := json.Marshal(svc)
	r.Raw = raw
	return r
}

func extractHostBaseExtras(hostRes components.Host) map[string]string {
	extras := map[string]string{}
	if hostRes.AutonomousSystem != nil {
		if hostRes.AutonomousSystem.Asn != nil && *hostRes.AutonomousSystem.Asn > 0 {
			extras["asn"] = "AS" + strconv.Itoa(*hostRes.AutonomousSystem.Asn)
		}
		org := derefTrim(hostRes.AutonomousSystem.Organization)
		if org == "" {
			org = derefTrim(hostRes.AutonomousSystem.Name)
		}
		if org == "" {
			org = derefTrim(hostRes.AutonomousSystem.Description)
		}
		if org != "" {
			extras["org"] = org
		}
	}
	if hostRes.Location != nil {
		country := derefTrim(hostRes.Location.Country)
		if country == "" {
			country = derefTrim(hostRes.Location.CountryCode)
		}
		if country != "" {
			extras["country"] = country
		}
		if province := derefTrim(hostRes.Location.Province); province != "" {
			extras["province"] = province
		}
		if city := derefTrim(hostRes.Location.City); city != "" {
			extras["city"] = city
		}
	}
	return extras
}

func extractHostPrimaryDNS(dns *components.HostDNS) string {
	if dns == nil {
		return ""
	}
	if name := firstNonEmptySlice(dns.Names); name != "" {
		return name
	}
	if dns.ReverseDNS != nil {
		if name := firstNonEmptySlice(dns.ReverseDNS.Names); name != "" {
			return name
		}
	}
	if len(dns.ForwardDNS) > 0 {
		keys := make([]string, 0, len(dns.ForwardDNS))
		for k := range dns.ForwardDNS {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if name := derefTrim(dns.ForwardDNS[k].Name); name != "" {
				return name
			}
			if trimmed := strings.TrimSpace(k); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func joinSoftwareComponents(attrs []components.Attribute) string {
	if len(attrs) == 0 {
		return ""
	}
	seen := make(map[string]struct{}, len(attrs))
	out := make([]string, 0, len(attrs))
	for _, attr := range attrs {
		name := derefTrim(attr.Product)
		if name == "" {
			name = derefTrim(attr.Vendor)
		}
		if name == "" {
			continue
		}
		norm := strings.ToLower(name)
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, name)
	}
	return strings.Join(out, ", ")
}

func derefTrim(s *string) string {
	if s == nil {
		return ""
	}
	return strings.TrimSpace(*s)
}

func firstNonEmptySlice(items []string) string {
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type CensysRequest struct {
	Query   string
	PerPage int
	Cursor  string
}
