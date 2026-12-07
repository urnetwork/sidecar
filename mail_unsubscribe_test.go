//go:build !ios_extension && !sidecar_http

// Burner's device-local unsubscribe checks use raw messages and inspect the prepared method and target in memory.

package sidecar

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// A reader that fails if a refusal opens the message.
type testMailUnsubscribeUnread struct{ t *testing.T }

func (self testMailUnsubscribeUnread) Read([]byte) (int, error) {
	self.t.Fatal("read a message before checking its unsubscribe scope and confirmation")
	return 0, io.EOF
}

// A synthetic message with its one-click headers at the top level.
func testMailUnsubscribeMessage(list string) string {
	return "From: list@sender.example\r\n" +
		"List-Unsubscribe: " + list + "\r\n" +
		"List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\n" +
		"body text"
}

// Confirmation and mailbox scope are checked before reading any bytes.
func TestMailUnsubscribeChecksConfirmationAndScopeBeforeReading(t *testing.T) {
	cases := []struct {
		name      string
		confirmed bool
		message   *MailInboxMessage
		want      error
	}{
		{name: "before a tap", message: &MailInboxMessage{AddressKind: "id"}, want: errMailUnsubscribeConfirmation},
		{name: "no message", confirmed: true, want: errMailUnsubscribeScope},
		{name: "category", confirmed: true, message: &MailInboxMessage{AddressKind: "burner"}, want: errMailUnsubscribeScope},
		{name: "reverse alias", confirmed: true, message: &MailInboxMessage{AddressKind: "reverse_alias"}, want: errMailUnsubscribeScope},
		{name: "category label", confirmed: true, message: &MailInboxMessage{AddressKind: "id", BurnerLabel: "garden-1"}, want: errMailUnsubscribeScope},
		{name: "sent copy", confirmed: true, message: &MailInboxMessage{AddressKind: "id", Labels: []string{MailLabelSent}}, want: errMailUnsubscribeScope},
		{name: "unknown mailbox", confirmed: true, message: &MailInboxMessage{}, want: errMailUnsubscribeScope},
	}
	for _, c := range cases {
		envelope, err := prepareMailUnsubscribe(c.confirmed, c.message, testMailUnsubscribeUnread{t: t}, nil, nil)
		if envelope != nil || !errors.Is(err, c.want) {
			t.Errorf("%s: got a candidate %v, error %v, want %v", c.name, envelope != nil, err, c.want)
		}
	}
}

// An inbox or group message with a folded list preserves the HTTPS path and query byte for byte.
func TestMailUnsubscribePreparesTheOneClickTarget(t *testing.T) {
	fetcher, err := NewFetchClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	target := "https://list.example/unsubscribe%2Fone?token=fixture%2Bvalue&order=2&order=1"
	header := testMailUnsubscribeMessage("<mailto:leave@list.example>,\r\n\t<" + target + ">")
	for _, kind := range []string{"admin", "id", "group", "agent"} {
		envelope, err := prepareMailUnsubscribe(true, &MailInboxMessage{AddressKind: kind}, strings.NewReader(header), nil, fetcher)
		if err != nil || envelope == nil || envelope.method != http.MethodPost || envelope.target.String() != target {
			t.Errorf("%s: did not prepare the one-click method and exact HTTPS target, error %v", kind, err)
		}
	}
}

// An absent or uninitialized fetch client gives the same refusal for a valid message.
func TestMailUnsubscribeRefusesUnconfiguredFetcher(t *testing.T) {
	message := &MailInboxMessage{AddressKind: "id"}
	raw := testMailUnsubscribeMessage("<https://list.example/leave>")
	for _, fetcher := range []*FetchClient{nil, new(FetchClient)} {
		envelope, err := prepareMailUnsubscribe(true, message, strings.NewReader(raw), nil, fetcher)
		if envelope != nil || SidecarEgressCodeOf(err) != SidecarEgressCodeUnavailable {
			t.Errorf("fetch client present %v: got a candidate %v, error %v, want egress_unavailable", fetcher != nil, envelope != nil, err)
		}
	}
}

// A missing, ambiguous, malformed or truncated top-level header never yields a candidate.
func TestMailUnsubscribeRequiresCompleteUnambiguousHeaders(t *testing.T) {
	fetcher, err := NewFetchClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	valid := testMailUnsubscribeMessage("<https://list.example/leave>")
	message := &MailInboxMessage{AddressKind: "id"}
	cases := []struct {
		name    string
		message string
	}{
		{name: "missing list", message: strings.Replace(valid, "List-Unsubscribe: <https://list.example/leave>\r\n", "", 1)},
		{name: "missing one-click marker", message: strings.Replace(valid, "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n", "", 1)},
		{name: "wrong marker", message: strings.Replace(valid, "List-Unsubscribe=One-Click", "other-value", 1)},
		{name: "duplicate list", message: "list-unsubscribe: <https://list.example/other>\r\n" + valid},
		{name: "duplicate marker", message: "list-unsubscribe-post: List-Unsubscribe=One-Click\r\n" + valid},
		{name: "body only", message: "From: list@sender.example\r\n\r\n" + valid},
		{name: "malformed trailing field", message: strings.Replace(valid, "\r\n\r\n", "\r\nMalformed\r\n\r\n", 1)},
	}
	for _, c := range cases {
		envelope, err := prepareMailUnsubscribe(true, message, strings.NewReader(c.message), nil, fetcher)
		if envelope != nil || !errors.Is(err, errMailUnsubscribeHeader) {
			t.Errorf("%s: got a candidate %v, error %v", c.name, envelope != nil, err)
		}
	}

	settings := DefaultMailParseSettings()
	settings.HeaderMaxByteCount = strings.Index(valid, "\r\n\r\n") + len("\r\n")
	raw := strings.NewReader(valid)
	envelope, err := prepareMailUnsubscribe(true, message, raw, settings, fetcher)
	if envelope != nil || !errors.Is(err, errMailUnsubscribeHeader) || len(valid)-raw.Len() != settings.HeaderMaxByteCount {
		t.Errorf("bounded header: got a candidate %v, error %v, read %d bytes", envelope != nil, err, len(valid)-raw.Len())
	}
}

// URL and static egress refusals carry codes and omit the supplied target.
func TestMailUnsubscribeRefusesInvalidAndNonPublicTargets(t *testing.T) {
	fetcher, err := NewFetchClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	message := &MailInboxMessage{AddressKind: "group"}
	cases := []struct {
		name string
		list string
		want string
	}{
		{name: "http", list: "<http://list.example/leave>", want: errMailUnsubscribeTarget.Error()},
		{name: "mailto only", list: "<mailto:leave@list.example>", want: errMailUnsubscribeTarget.Error()},
		{name: "two https targets", list: "<https://list.example/leave>, <https://other.example/leave>", want: errMailUnsubscribeTarget.Error()},
		{name: "credentials", list: "<https://fixture-secret@list.example/leave>", want: errMailUnsubscribeTarget.Error()},
		{name: "invalid URI", list: "<https://list.example/leave?token=fixture-secret value>", want: errMailUnsubscribeTarget.Error()},
		{name: "private IPv4", list: "<https://10.123.45.67/leave>", want: string(SidecarEgressCodeAddressRefused)},
		{name: "loopback IPv4", list: "<https://127.0.0.1/leave>", want: string(SidecarEgressCodeAddressRefused)},
		{name: "mapped loopback", list: "<https://[::ffff:127.0.0.1]/leave>", want: string(SidecarEgressCodeAddressRefused)},
		{name: "localhost", list: "<https://test.localhost/leave>", want: string(SidecarEgressCodeNameRefused)},
		{name: "disallowed port", list: "<https://list.example:25/leave>", want: string(SidecarEgressCodePortRefused)},
	}
	for _, c := range cases {
		envelope, err := prepareMailUnsubscribe(true, message, strings.NewReader(testMailUnsubscribeMessage(c.list)), nil, fetcher)
		if envelope != nil || err == nil {
			t.Errorf("%s: expected a refusal", c.name)
			continue
		}
		code := string(SidecarEgressCodeOf(err))
		if code == "" {
			code = err.Error()
		}
		if code != c.want || strings.Contains(err.Error(), "fixture-secret") {
			t.Errorf("%s: expected refusal code %s with no target details, got %v", c.name, c.want, err)
		}
	}
}
