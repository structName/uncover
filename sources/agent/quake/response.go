package quake

import (
	"bytes"
	"encoding/json"
	"strings"
)

type quakeService struct {
	Name   string               `json:"name"`
	Banner string               `json:"banner"`
	HTTP   *quakeServiceHTTP    `json:"http,omitempty"`
	TLS    *quakeServiceTLS     `json:"tls,omitempty"`
	Cert   *quakeTLSCertificate `json:"cert,omitempty"`
}

type quakeServiceHTTP struct {
	Title      string `json:"title"`
	StatusCode int    `json:"status_code"`
}

type quakeServiceTLS struct {
	HandshakeLog *quakeTLSHandshakeLog `json:"handshake_log,omitempty"`
	Certificate  *quakeTLSCertificate  `json:"certificate,omitempty"`
	Cert         *quakeTLSCertificate  `json:"cert,omitempty"`
}

type quakeTLSHandshakeLog struct {
	ServerCertificates *quakeTLSServerCertificates `json:"server_certificates,omitempty"`
}

type quakeTLSServerCertificates struct {
	Certificate *quakeTLSCertificate `json:"certificate,omitempty"`
}

type quakeTLSCertificate struct {
	Parsed *quakeTLSCertParsed `json:"parsed,omitempty"`
}

type quakeTLSCertParsed struct {
	SerialNumber    json.RawMessage      `json:"serial_number,omitempty"`
	SerialNumberHex string               `json:"serial_number_hex,omitempty"`
	Subject         *quakeTLSCertSubject `json:"subject,omitempty"`
}

type quakeTLSCertSubject struct {
	CommonName   flexibleStrings `json:"common_name,omitempty"`
	Organization flexibleStrings `json:"organization,omitempty"`
	CN           flexibleStrings `json:"CN,omitempty"`
	O            flexibleStrings `json:"O,omitempty"`
}

type flexibleStrings []string

func (f *flexibleStrings) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*f = nil
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err == nil {
		*f = list
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		if s := strings.TrimSpace(single); s != "" {
			*f = []string{s}
		} else {
			*f = nil
		}
		return nil
	}
	*f = nil
	return nil
}

type quakeLocation struct {
	CountryCN  string `json:"country_cn"`
	ProvinceCN string `json:"province_cn"`
	CityCN     string `json:"city_cn"`
}

type quakeComponent struct {
	ProductName string `json:"product_name"`
	Version     string `json:"version"`
}

type responseData struct {
	Hostname   string           `json:"hostname"`
	IP         string           `json:"ip"`
	Port       int              `json:"port"`
	ASN        json.RawMessage  `json:"asn,omitempty"`
	Org        string           `json:"org,omitempty"`
	Transport  string           `json:"transport,omitempty"`
	Service    *quakeService    `json:"service,omitempty"`
	Location   *quakeLocation   `json:"location,omitempty"`
	Components []quakeComponent `json:"components,omitempty"`
}

type pagination struct {
	Count     int  `json:"count"`
	PageIndex int  `json:"page_index"`
	PageSize  int  `json:"page_size"`
	Total     *int `json:"total"`
}

type meta struct {
	Pagination pagination `json:"pagination"`
}

type Response struct {
	Code    json.RawMessage `json:"code"`
	Data    []responseData  `json:"data"`
	Message string          `json:"message"`
	Meta    meta            `json:"meta"`
}
