package sources

import (
	"encoding/json"
	"fmt"
	"net"
)

const (
	StopReasonExhausted = "exhausted"
	StopReasonLimit     = "limit"
	StopReasonEngineCap = "engine_cap"
	StopReasonError     = "error"
	StopReasonCanceled  = "canceled"
	StopReasonEmptyPage = "empty_page"
)

type QuerySummary struct {
	ReportedTotal *int   `json:"reported_total,omitempty"`
	RawFetched    int    `json:"raw_fetched"`
	SkippedHits   int    `json:"skipped_hits,omitempty"`
	StopReason    string `json:"stop_reason,omitempty"`
}

type Result struct {
	Timestamp int64             `json:"timestamp"`
	Source    string            `json:"source"`
	IP        string            `json:"ip"`
	Port      int               `json:"port"`
	Host      string            `json:"host"`
	Url       string            `json:"url"`
	Extras    map[string]string `json:"extras,omitempty"`
	Summary   *QuerySummary     `json:"summary,omitempty"`
	Raw       []byte            `json:"-"`
	Error     error             `json:"-"`
}

func (result *Result) IpPort() string {
	return net.JoinHostPort(result.IP, fmt.Sprint(result.Port))
}

func (result *Result) HostPort() string {
	return net.JoinHostPort(result.Host, fmt.Sprint(result.Port))
}

func (result *Result) RawData() string {
	return string(result.Raw)
}

func (result *Result) JSON() string {
	data, _ := json.Marshal(result)
	return string(data)
}
