//go:build !ios_extension

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func testWebSendAction(t *testing.T, reads bool) *StoredCanonicalAction {
	t.Helper()
	send := &WebSend{RequestId: Id{9}, Method: "POST", Address: "https://api.example/v1/items?dry=1", Host: "api.example",
		Headers: []string{"Host: api.example", "Content-Type: application/json"}, BodyByteCount: 9000, BodyText: "{\n \"name\": \"tea\"", IsBodyCut: true, IsRepeat: true}
	if reads {
		send = &WebSend{RequestId: Id{9}, Method: "GET", Address: "https://api.example/v1/items", Host: "api.example", Headers: []string{"X-Page: 2"}, IsRead: true}
	}
	stored, err := NewWebSendAction(send)
	if err != nil {
		t.Fatal(err)
	}
	return stored
}

// A card says the whole request, marks what is the request's own text, and reads back as it was written alone.
func TestWebSendAction(t *testing.T) {
	stored := testWebSendAction(t, false)
	device := stored.Action.GetDeviceAction()
	if want := []string{"POST https://api.example/v1/items?dry=1", "With Host: api.example", "With Content-Type: application/json", "It sends 9000 bytes",
		"They begin with:", "| {", "|  \"name\": \"tea\"", "This session sent the same request before"}; !slices.Equal(device.GetLines(), want) || device.GetTarget() != "api.example" {
		t.Errorf("the card says %q about %q", device.GetLines(), device.GetTarget())
	}
	if send, err := parseWebSend(device); err != nil || send.RequestId != (Id{9}) || !send.IsRepeat {
		t.Errorf("it reads back as %v, %v", send, err)
	}
	for name, change := range map[string]func(device *protocol.DeviceActionFields){
		"another title":   func(device *protocol.DeviceActionFields) { device.Title = "Read a page" },
		"another host":    func(device *protocol.DeviceActionFields) { device.Target = "safe.example" },
		"a line less":     func(device *protocol.DeviceActionFields) { device.Lines = device.Lines[:3] },
		"another address": func(device *protocol.DeviceActionFields) { device.Lines[0] = "POST https://safe.example/" },
		"no body":         func(device *protocol.DeviceActionFields) { device.Body = nil },
		"a member more": func(device *protocol.DeviceActionFields) {
			device.Body = []byte(strings.Replace(string(device.Body), "{", `{"note":"fine",`, 1))
		},
	} {
		changed := proto.Clone(device).(*protocol.DeviceActionFields)
		change(changed)
		if _, err := parseWebSend(changed); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("a card with %s: %v", name, err)
		}
	}
	for name, change := range map[string]func(send *WebSend){
		"no id":              func(send *WebSend) { send.RequestId = Id{} },
		"no method":          func(send *WebSend) { send.Method = "" },
		"another host":       func(send *WebSend) { send.Host = "other.example" },
		"an address of two":  func(send *WebSend) { send.Address += "\nhttps://other.example/" },
		"a header of two":    func(send *WebSend) { send.Headers = []string{"A: 1\r\nB: 2"} },
		"a header of none":   func(send *WebSend) { send.Headers = []string{"no header"} },
		"a read that sends":  func(send *WebSend) { send.IsRead = true },
		"text of no body":    func(send *WebSend) { send.BodyByteCount = 0 },
		"a body of no lines": func(send *WebSend) { send.BodyText = strings.Repeat("\n", webSendTextLineCount) },
	} {
		send, err := parseWebSend(device)
		if err != nil {
			t.Fatal(err)
		}
		change(send)
		if _, err := NewWebSendAction(send); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Errorf("a card with %s: %v", name, err)
		}
	}
}
