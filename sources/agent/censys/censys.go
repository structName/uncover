package censys

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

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
			if censysResult.WebpropertyV1 == nil || len(censysResult.WebpropertyV1.Resource.Endpoints) == 0 {
				skipped++
				continue
			}
			for _, host := range censysResult.WebpropertyV1.Resource.Endpoints {
				if remaining > 0 && emitted >= remaining {
					return emitted, skipped, true, resp
				}
				r := sources.Result{Source: agent.Name()}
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
				if !session.SendResult(results, r) {
					return emitted, skipped, false, nil
				}
				emitted++
			}
		}
	}

	return emitted, skipped, false, resp
}

type CensysRequest struct {
	Query   string
	PerPage int
	Cursor  string
}
