package zoomeye

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
)

type ZoomEyeResponse struct {
	Code    json.RawMessage `json:"code"`
	Message string          `json:"message"`
	Error   json.RawMessage `json:"error"`
	Total   int             `json:"total"`
	Results []ZoomEyeResult `json:"data"`
}

type ZoomEyeResult struct {
	IP            string `json:"ip"`
	Port          int    `json:"port"`
	Hostname      string `json:"hostname"`
	Domain        string `json:"domain"`
	URL           string `json:"url"`
	Title         string `json:"title"`
	Product       string `json:"product,omitempty"`
	App           string `json:"app,omitempty"`
	Service       string `json:"service"`
	Banner        string `json:"banner"`
	OS            string `json:"os"`
	Country       string `json:"country"`
	Province      string `json:"province"`
	Subdivisions  string `json:"subdivisions,omitempty"`
	City          string `json:"city"`
	Version       string `json:"version"`
	ASN           string `json:"asn,omitempty"`
	ISP           string `json:"isp,omitempty"`
	Org           string `json:"org,omitempty"`
	StatusCode    int    `json:"http.status_code,omitempty"`
	HTTPServer    string `json:"header.server.name,omitempty"`
	CertSerial    string `json:"ssl.cert.serial,omitempty"`
	CertSubjectCN string `json:"ssl.cert.subject.cn,omitempty"`
	UpdateTime    string `json:"update_time,omitempty"`
}

func (z *ZoomEyeResult) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	app := joinFlexibleStrings(raw["app"])
	product := joinFlexibleStrings(raw["product"])
	if product == "" {
		product = app
	}
	country := firstStringFromMap(raw, "country.name")
	if country == "" {
		country = firstStringOrNestedName(raw, "country")
	}
	province := firstStringFromMap(raw, "province.name")
	if province == "" {
		province = firstStringOrNestedName(raw, "province")
	}
	subdivisions := firstStringOrNestedName(raw, "subdivisions")
	if province == "" {
		province = subdivisions
	}
	city := firstStringFromMap(raw, "city.name")
	if city == "" {
		city = firstStringOrNestedName(raw, "city")
	}
	isp := firstStringFromMap(raw, "isp.name")
	if isp == "" {
		isp = firstStringOrNestedName(raw, "isp")
	}
	org := firstStringFromMap(raw, "organization.name", "org", "organization")
	if org == "" {
		org = firstStringOrNestedName(raw, "organization")
	}
	httpServer := firstStringFromMap(raw, "header.server.name", "http.header.server")
	if httpServer == "" {
		if hdr, ok := raw["header"].(map[string]any); ok {
			httpServer = firstStringOrNestedName(hdr, "server")
		}
	}
	*z = ZoomEyeResult{
		IP:            firstStringFromMap(raw, "ip"),
		Port:          firstIntFromMap(raw, "port"),
		Hostname:      firstStringFromMap(raw, "hostname"),
		Domain:        firstStringFromMap(raw, "domain"),
		URL:           firstStringFromMap(raw, "url"),
		Title:         firstStringFromMap(raw, "title"),
		Product:       product,
		App:           app,
		Service:       firstStringFromMap(raw, "service"),
		Banner:        preserveStringValue(raw["banner"]),
		OS:            firstStringFromMap(raw, "os"),
		Country:       country,
		Province:      province,
		Subdivisions:  subdivisions,
		City:          city,
		Version:       firstStringFromMap(raw, "version"),
		ASN:           formatZoomEyeASN(raw["asn"]),
		ISP:           isp,
		Org:           org,
		StatusCode:    firstIntFromMap(raw, "http.status_code", "status_code"),
		HTTPServer:    httpServer,
		CertSerial:    firstScalarStringFromMap(raw, "ssl.cert.serial", "cert.sn"),
		CertSubjectCN: firstStringFromMap(raw, "ssl.cert.subject.cn", "cert.subject.cn"),
		UpdateTime:    firstStringFromMap(raw, "update_time", "timestamp"),
	}
	if httpObj, ok := raw["http"].(map[string]any); ok {
		if z.StatusCode == 0 {
			z.StatusCode = firstIntFromMap(httpObj, "status_code", "status")
		}
		if z.HTTPServer == "" {
			if hdr, ok := httpObj["header"].(map[string]any); ok {
				z.HTTPServer = firstStringFromMap(hdr, "server", "Server")
			}
		}
	}
	if sslObj, ok := raw["ssl"].(map[string]any); ok {
		if certObj, ok := sslObj["cert"].(map[string]any); ok {
			if z.CertSerial == "" {
				z.CertSerial = firstScalarStringFromMap(certObj, "serial", "serial_number")
			}
			if z.CertSubjectCN == "" {
				if subj, ok := certObj["subject"].(map[string]any); ok {
					z.CertSubjectCN = firstStringFromMap(subj, "cn", "CN", "common_name")
				}
			}
		}
	}
	return nil
}

func firstStringFromMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := extractFlexibleString(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func firstScalarStringFromMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := extractScalarString(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func firstStringOrNestedName(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s := extractFlexibleString(v); s != "" {
		return s
	}
	if sub, ok := v.(map[string]any); ok {
		if s := firstStringFromMap(sub, "name", "en", "zh-CN"); s != "" {
			return s
		}
		if names, ok := sub["names"].(map[string]any); ok {
			return firstStringFromMap(names, "en", "zh-CN")
		}
	}
	return ""
}

func preserveStringValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func extractFlexibleString(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case []any:
		for _, item := range val {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func joinFlexibleStrings(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case []any:
		seen := make(map[string]struct{}, len(val))
		parts := make([]string, 0, len(val))
		for _, item := range val {
			s, ok := item.(string)
			if !ok {
				continue
			}
			trimmed := strings.TrimSpace(s)
			if trimmed == "" {
				continue
			}
			norm := strings.ToLower(trimmed)
			if _, dup := seen[norm]; dup {
				continue
			}
			seen[norm] = struct{}{}
			parts = append(parts, trimmed)
		}
		return strings.Join(parts, ", ")
	}
	return ""
}

func extractScalarString(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case json.Number:
		return strings.TrimSpace(val.String())
	case float64:
		return strconv.FormatInt(int64(val), 10)
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	}
	return ""
}

func firstIntFromMap(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if n, ok := parseFlexibleInt(m[k]); ok && n > 0 {
			return n
		}
	}
	return 0
}

func parseFlexibleInt(v any) (int, bool) {
	switch val := v.(type) {
	case json.Number:
		if i, err := val.Int64(); err == nil {
			return int(i), true
		}
		if f, err := val.Float64(); err == nil {
			return int(f), true
		}
	case string:
		if i, err := strconv.Atoi(strings.TrimSpace(val)); err == nil {
			return i, true
		}
	case float64:
		return int(val), true
	case int:
		return val, true
	case int64:
		return int(val), true
	}
	return 0, false
}

func formatZoomEyeASN(v any) string {
	raw := extractScalarString(v)
	if raw == "" {
		return ""
	}
	upper := strings.ToUpper(raw)
	if strings.HasPrefix(upper, "AS") {
		num := strings.TrimSpace(upper[2:])
		if num == "" || num == "0" {
			return ""
		}
		return "AS" + num
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n <= 0 {
			return ""
		}
		return "AS" + strconv.FormatInt(n, 10)
	}
	return raw
}
