//go:build !ios_extension && !sidecar_http

// The device-local preparation for Burner's one-click unsubscribe (DESIGN.md §15.9, DESIGN-UI.md B19).
// Only an explicitly confirmed action on a received message in an inbox or group can prepare a candidate.
// The candidate is kept in process. Sending also requires verified DKIM coverage and outward authorization.

package sidecar

import (
	"bufio"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
)

const mailUnsubscribeOneClick = "List-Unsubscribe=One-Click"

var (
	errMailUnsubscribeConfirmation = errors.New("mail_unsubscribe_confirmation_required")
	errMailUnsubscribeScope        = errors.New("mail_unsubscribe_scope_refused")
	errMailUnsubscribeHeader       = errors.New("mail_unsubscribe_header_refused")
	errMailUnsubscribeTarget       = errors.New("mail_unsubscribe_target_refused")
)

// The method and secret-bearing destination under consideration for a confirmed action.
type mailUnsubscribeEnvelope struct {
	method string
	target *url.URL
}

// Prepares a candidate from metadata and raw headers of the same message, both sourced from the device's mailbox.
// Refusals carry no sender-supplied values or underlying parser errors.
func prepareMailUnsubscribe(confirmed bool, message *MailInboxMessage, rawMessage io.Reader, parseSettings *MailParseSettings, fetcher *FetchClient) (*mailUnsubscribeEnvelope, error) {
	if !confirmed {
		return nil, errMailUnsubscribeConfirmation
	}
	if message == nil || message.BurnerLabel != "" || slices.Contains(message.Labels, MailLabelSent) {
		return nil, errMailUnsubscribeScope
	}
	switch message.AddressKind {
	case "admin", "id", "group", "agent":
	default:
		return nil, errMailUnsubscribeScope
	}

	if parseSettings == nil {
		parseSettings = DefaultMailParseSettings()
	}
	if rawMessage == nil || parseSettings.HeaderMaxByteCount <= 0 {
		return nil, errMailUnsubscribeHeader
	}
	bounded := io.LimitReader(rawMessage, int64(parseSettings.HeaderMaxByteCount))
	reader := textproto.NewReader(bufio.NewReaderSize(bounded, mailParseBufferByteCount))
	header, err := reader.ReadMIMEHeader()
	if err != nil {
		return nil, errMailUnsubscribeHeader
	}
	listValues := header.Values("List-Unsubscribe")
	postValues := header.Values("List-Unsubscribe-Post")
	if len(listValues) != 1 || len(postValues) != 1 || postValues[0] != mailUnsubscribeOneClick {
		return nil, errMailUnsubscribeHeader
	}
	if fetcher == nil || fetcher.settings == nil {
		return nil, sidecarEgressRefusal(SidecarEgressCodeUnavailable, nil, "no fetch settings on this device")
	}
	target, err := mailUnsubscribeTarget(listValues[0], fetcher)
	if err != nil {
		return nil, err
	}
	return &mailUnsubscribeEnvelope{method: http.MethodPost, target: target}, nil
}

// Finds the single HTTPS URI among bracketed list entries and applies fetch's local URL, host and port checks.
func mailUnsubscribeTarget(list string, fetcher *FetchClient) (*url.URL, error) {
	var target *url.URL
	for {
		value, opens := strings.CutPrefix(strings.TrimLeft(list, " \t"), "<")
		rawUrl, rest, closes := strings.Cut(value, ">")
		scheme, _, hasScheme := strings.Cut(rawUrl, ":")
		if !opens || !closes || !hasScheme || strings.ContainsAny(rawUrl, " \t\r\n<") {
			return nil, errMailUnsubscribeTarget
		}
		switch strings.ToLower(scheme) {
		case "https":
			if target != nil {
				return nil, errMailUnsubscribeTarget
			}
			checked, err := fetcher.checkUrl(rawUrl)
			if err != nil {
				return nil, errMailUnsubscribeTarget
			}
			target = checked
		case "http":
			return nil, errMailUnsubscribeTarget
		default:
			if parsed, err := url.ParseRequestURI(rawUrl); err != nil || parsed.Scheme == "" {
				return nil, errMailUnsubscribeTarget
			}
		}
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" {
			break
		}
		var more bool
		if list, more = strings.CutPrefix(rest, ","); !more {
			return nil, errMailUnsubscribeTarget
		}
	}
	if target == nil {
		return nil, errMailUnsubscribeTarget
	}
	if !EgressPortAllowed(fetchUrlPort(target), fetcher.settings) {
		return nil, sidecarEgressRefusal(SidecarEgressCodePortRefused, nil, "the unsubscribe port is outside the egress policy")
	}
	host := target.Hostname()
	if address, err := netip.ParseAddr(host); err == nil {
		if err := (&EgressAddressCheck{}).Check(address); err != nil {
			return nil, err
		}
	} else if _, ok := egressHostName(host, fetcher.settings); !ok || EgressPrivateName(host, []string{"localhost"}) {
		return nil, sidecarEgressRefusal(SidecarEgressCodeNameRefused, nil, "the unsubscribe host is not a public name")
	}
	return target, nil
}
