//go:build !ios_extension && !sidecar_http

// Read one machine-generated attachment, bounded as at intake. The
// device needs alignment from every source, including third-party senders.
// No address or free text leaves this parser.
package sidecar

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/netip"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// Reject a second attachment or an ambiguous MIME description. Treat
// message/rfc822 as opaque. A summary must come from an aggregate itself.
func (self *MailGuidedSettings) summary(raw []byte, domain, reporter string) *mailGuidedSummary {
	rule := self.Report
	if rule == nil || rule.HeaderBytes <= 0 || rule.MimeDepth <= 0 || rule.MimeParts <= 0 || rule.InflateBytes <= 0 || rule.InflateRatio <= 0 {
		return nil
	}
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if end < 0 || end+4 > rule.HeaderBytes {
		return nil
	}
	header, err := textproto.NewReader(bufio.NewReader(bytes.NewReader(raw[:end+4]))).ReadMIMEHeader()
	if err != nil {
		return nil
	}
	// Intake verifies DKIM. Require the authenticated row's signer to be
	// present on this exact copy too, even if two arrivals share a time.
	signed := false
	for _, signature := range header.Values("DKIM-Signature") {
		found := false
		for _, item := range strings.Split(signature, ";") {
			name, value, ok := strings.Cut(item, "=")
			if !ok || strings.TrimSpace(name) != "d" {
				continue
			}
			if found {
				return nil
			}
			found = true
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(value), "."), reporter) {
				signed = true
			}
		}
	}
	if !signed {
		return nil
	}
	var summary *mailGuidedSummary
	parts := 0
	var walk func(textproto.MIMEHeader, io.Reader, int) bool
	walk = func(h textproto.MIMEHeader, body io.Reader, depth int) bool {
		if depth > rule.MimeDepth || len(h.Values("Content-Type")) > 1 || len(h.Values("Content-Transfer-Encoding")) > 1 || len(h.Values("Content-Disposition")) > 1 {
			return false
		}
		kind, params, err := mime.ParseMediaType(h.Get("Content-Type"))
		if err != nil && h.Get("Content-Type") != "" {
			return false
		}
		if strings.HasPrefix(kind, "multipart/") {
			if params["boundary"] == "" {
				return false
			}
			reader := multipart.NewReader(body, params["boundary"])
			for {
				part, err := reader.NextRawPart()
				if err == io.EOF {
					return true
				}
				if err != nil || !walk(part.Header, part, depth+1) {
					return false
				}
			}
		}
		parts++
		if parts > rule.MimeParts {
			return false
		}
		name := params["name"]
		if value := h.Get("Content-Disposition"); value != "" {
			_, metadata, err := mime.ParseMediaType(value)
			if err != nil {
				return false
			}
			if metadata["filename"] != "" {
				name = metadata["filename"]
			}
		}
		packing := MailReportPlain
		switch kind {
		case "application/xml", "text/xml":
		case "application/gzip", "application/x-gzip":
			packing = MailReportGzip
		case "application/zip", "application/x-zip", "application/x-zip-compressed":
			packing = MailReportZip
		case "application/octet-stream":
			name = strings.ToLower(name)
			switch {
			case strings.HasSuffix(name, ".xml"):
			case strings.HasSuffix(name, ".gz") || strings.HasSuffix(name, ".gzip"):
				packing = MailReportGzip
			case strings.HasSuffix(name, ".zip"):
				packing = MailReportZip
			default:
				return false
			}
		case "", "text/plain", "text/html":
			return name == ""
		default:
			return false
		}
		if summary != nil {
			return false
		}
		switch strings.ToLower(h.Get("Content-Transfer-Encoding")) {
		case "", "7bit", "8bit", "binary":
		case "base64":
			body = base64.NewDecoder(base64.StdEncoding, body)
		case "quoted-printable":
			body = quotedprintable.NewReader(body)
		default:
			return false
		}
		packed, err := rule.ReadBounded(body, rule.InflateBytes)
		if err != nil {
			return false
		}
		defer clear(packed)
		data, err := rule.Inflate(packed, packing)
		if err != nil {
			return false
		}
		defer clear(data)
		summary = self.readDmarcXml(data, domain)
		return summary != nil
	}
	if !walk(header, bytes.NewReader(raw[end+4:]), 0) {
		return nil
	}
	return summary
}

// Only direct, unambiguous feedback fields count. Reject an unusable
// source instead of dropping a row and mistaking a partial report for clean.
func (self *MailGuidedSettings) readDmarcXml(data []byte, domain string) *mailGuidedSummary {
	decoder := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	var path []string
	var namespace string
	fields := map[string]string{}
	var row map[string]string
	var active string
	var value strings.Builder
	summary := &mailGuidedSummary{aligned: true}
	closed := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil
		}
		switch current := token.(type) {
		case xml.Directive:
			return nil
		case xml.StartElement:
			if active != "" || closed || len(path) >= self.Report.XmlDepth {
				return nil
			}
			if len(path) == 0 {
				if current.Name.Local != "feedback" {
					return nil
				}
				namespace = current.Name.Space
			}
			if namespace != current.Name.Space {
				return nil
			}
			path = append(path, current.Name.Local)
			name := strings.Join(path, ">")
			switch name {
			case "feedback>report_metadata", "feedback>policy_published", "feedback>report_metadata>date_range":
				if fields[name] != "" {
					return nil
				}
				fields[name] = "present"
			case "feedback>report_metadata>report_id", "feedback>report_metadata>date_range>begin", "feedback>report_metadata>date_range>end",
				"feedback>policy_published>domain", "feedback>policy_published>p", "feedback>policy_published>adkim",
				"feedback>policy_published>aspf", "feedback>policy_published>pct":
				if _, found := fields[name]; found {
					return nil
				}
				active = name
			case "feedback>record":
				row = map[string]string{}
			case "feedback>record>row", "feedback>record>identifiers", "feedback>record>row>policy_evaluated":
				if row[name] != "" {
					return nil
				}
				row[name] = "present"
			case "feedback>record>row>source_ip", "feedback>record>row>count", "feedback>record>identifiers>header_from",
				"feedback>record>row>policy_evaluated>dkim", "feedback>record>row>policy_evaluated>spf":
				if _, found := row[name]; found {
					return nil
				}
				active = name
			default:
				// Additional authentication results are common. Disallow
				// hidden rows or metadata at any other nesting level.
				switch current.Name.Local {
				case "record", "row", "count", "source_ip", "identifiers", "header_from", "policy_evaluated",
					"report_metadata", "report_id", "date_range", "policy_published":
					return nil
				}
			}
		case xml.CharData:
			if active != "" {
				if value.Len()+len(current) > self.Report.ValueBytes {
					return nil
				}
				value.Write(current)
			} else if len(path) == 0 && len(bytes.TrimSpace(current)) > 0 {
				return nil
			}
		case xml.EndElement:
			if active != "" {
				target := fields
				if row != nil {
					target = row
				}
				target[active] = strings.TrimSpace(value.String())
				value.Reset()
				active = ""
			}
			if len(path) == 2 && current.Name.Local == "record" {
				address, err := netip.ParseAddr(row["feedback>record>row>source_ip"])
				if err != nil || address.Zone() != "" || !strings.EqualFold(row["feedback>record>identifiers>header_from"], domain) {
					return nil
				}
				count, err := strconv.ParseUint(row["feedback>record>row>count"], 10, 64)
				if err != nil || count == 0 || summary.messages+count < summary.messages {
					return nil
				}
				dkim := strings.ToLower(row["feedback>record>row>policy_evaluated>dkim"])
				spf := strings.ToLower(row["feedback>record>row>policy_evaluated>spf"])
				if dkim != "pass" && dkim != "fail" || spf != "pass" && spf != "fail" {
					return nil
				}
				summary.messages += count
				switch {
				case dkim == "pass" && spf == "pass":
					summary.both += count
				case dkim == "pass":
					summary.dkimOnly += count
				case spf == "pass":
					summary.spfOnly += count
				default:
					summary.aligned = false
				}
				row = nil
			}
			path = path[:len(path)-1]
			closed = len(path) == 0
		}
	}
	summary.id = fields["feedback>report_metadata>report_id"]
	summary.level = strings.ToLower(fields["feedback>policy_published>p"])
	summary.aspf = "r"
	if value, found := fields["feedback>policy_published>aspf"]; found {
		summary.aspf = strings.ToLower(value)
		if summary.aspf != "s" && summary.aspf != "r" {
			return nil
		}
	}
	if value, found := fields["feedback>policy_published>pct"]; found && value != "100" {
		return nil
	}
	if !closed || summary.id == "" || summary.messages == 0 || !strings.EqualFold(fields["feedback>policy_published>domain"], domain) ||
		!strings.EqualFold(fields["feedback>policy_published>adkim"], "s") {
		return nil
	}
	first, err := strconv.ParseInt(fields["feedback>report_metadata>date_range>begin"], 10, 64)
	if err != nil || first <= 0 {
		return nil
	}
	last, err := strconv.ParseInt(fields["feedback>report_metadata>date_range>end"], 10, 64)
	if err != nil || last <= first {
		return nil
	}
	day := time.Unix(first, 0).UTC()
	if day.Year() > 9999 || !day.Equal(day.Truncate(24*time.Hour)) {
		return nil
	}
	end := day.AddDate(0, 0, 1)
	if last != end.Unix()-1 && last != end.Unix() {
		return nil
	}
	summary.begin = day.UnixMilli()
	summary.end = end.UnixMilli()
	return summary
}
