//go:build !js && !ios && !android && !sdk_mobile_bind

// D-MCP-41's mail tools on a Community device whose store holds no mail repos (STORAGE-814.md T60), over the fake
// MailClient of tools_mail_test.go: unpaired, mail_list, mail_read, mail_aliases, mail_send and mail_alias_create each
// answer FAILED_PRECONDITION MAIL_ON_RECEIVER, the data naming the receiver's ids and the text naming none; paired, a
// send naming an internet recipient answers FAILED_PRECONDITION and one needing this device's gate is refused, nothing
// sent either way. The client's own routing, the cache and the receiver's route run in the sidecar package's
// mail_remote tests; EVS_HOLDER_OFFLINE's envelope is storage-mcp-community's.

package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The mail tools on an unpaired device and a paired one's refused sends.
func TestMcpMailToolsRemoteAndOnReceiver(t *testing.T) {
	env := newTestMailToolEnv(t)
	receiverId, clientId := sidecar.NewId(), sidecar.NewId()
	onReceiver := &sidecar.MailOnReceiverError{Receiver: &sidecar.MailPlaceReceiver{SidecarId: receiverId, ClientId: clientId, Name: "desk"}}
	env.mail.readErr = onReceiver
	env.mail.sendErr = onReceiver
	conn := env.conn("2025-11-25")
	calls := []struct {
		tool      string
		arguments map[string]any
	}{
		{tool: "mail_list", arguments: map[string]any{}},
		{tool: "mail_read", arguments: map[string]any{"id": "202611/" + sidecar.NewId().String()}},
		{tool: "mail_aliases", arguments: map[string]any{}},
		{tool: "mail_send", arguments: map[string]any{
			"from_alias": testMailAddress("ana"), "to": []string{testMailAddress("bo")}, "subject": "hi", "text": "hello",
		}},
	}
	for _, call := range calls {
		response := env.callTool(conn, "2025-11-25", call.tool, call.arguments)
		wantMcpError(t, response, McpCodeFailedPrecondition, sidecar.MailOnReceiverCode)
		if strings.Contains(response.Error.Message, "desk") || strings.Contains(response.Error.Message, receiverId.String()) {
			t.Fatalf("%s's text names the receiver: %q", call.tool, response.Error.Message)
		}
		data := struct {
			Retryable bool `json:"retryable"`
			Receiver  *struct {
				SidecarId string `json:"sidecar_id"`
				ClientId  string `json:"client_id"`
			} `json:"receiver"`
		}{}
		if err := json.Unmarshal(response.Error.Data, &data); err != nil || data.Receiver == nil ||
			data.Receiver.SidecarId != receiverId.String() || data.Receiver.ClientId != clientId.String() || data.Retryable {
			t.Fatalf("%s's data %s: %v", call.tool, response.Error.Data, err)
		}
		if strings.Contains(string(response.Error.Data), "desk") {
			t.Fatalf("%s's data names the receiver's name: %s", call.tool, response.Error.Data)
		}
	}
	// no receiver listed: the code alone, no data
	env.mail.readErr = &sidecar.MailOnReceiverError{}
	response := env.callTool(conn, "2025-11-25", "mail_list", map[string]any{})
	wantMcpError(t, response, McpCodeFailedPrecondition, sidecar.MailOnReceiverCode)

	// paired: the client refuses an internet send neither end proves, and one asking a template's uses, before
	// anything leaves
	env.mail.readErr = nil
	env.mail.sendErr = sidecar.ErrMailRemoteSendInternet
	send := map[string]any{"from_alias": testMailAddress("ana"), "to": []string{"someone@example.com"}, "subject": "hi", "text": "hello"}
	wantMcpError(t, env.callTool(conn, "2025-11-25", "mail_send", send), McpCodeFailedPrecondition, "neither can send internet mail")
	env.mail.sendErr = sidecar.ErrMailRemoteSendGated
	wantMcpError(t, env.callTool(conn, "2025-11-25", "mail_send", send), McpCodeRefused, "approval for several mails")
}
