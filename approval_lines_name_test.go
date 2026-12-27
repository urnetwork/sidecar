//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The page of a public name's approval says the whole name, the program on the port and whether strangers can reach it.
// Only the sentence of the computer that asks for a person says so: an agent's words, and words that the action doesn't
// bear out, stay the text they are.
func TestApprovalNameLines(t *testing.T) {
	action := testBuildableActions()["tls_publish"]
	action.Host, action.Port, action.Audience = "demo", 443, uint32(protocol.AclAudience_ACL_AUDIENCE_PUBLIC)
	stored := buildTestAction(t, action).Bytes
	said := &approvalName{host: "demo.acme.example.net", port: 8080, service: "vite: the public name x"}
	render := func(edit func(request *protocol.ApprovalRequest)) map[string]*ApprovalLine {
		t.Helper()
		request := testRecordRequest(t, stored)
		request.RunId, request.AgentId = nil, nil
		request.LocalPort, request.Summary = 8080, said.summary()
		edit(request)
		encoded, err := proto.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParseStoredApprovalRequest(encoded)
		if err != nil {
			t.Fatal(err)
		}
		lines := map[string]*ApprovalLine{}
		for _, line := range RenderApprovalRequest(parsed).pageLines() {
			lines[line.Id] = line
		}
		return lines
	}
	lines := render(func(request *protocol.ApprovalRequest) {})
	if lines[ApprovalLinePublicName] == nil || lines[ApprovalLinePublicName].Values[0].Text != said.host || lines[ApprovalLinePortProgram] == nil ||
		lines[ApprovalLinePortProgram].Values[0].Text != said.service || !lines[ApprovalLinePortProgram].Outside || lines[ApprovalLineStrangers] == nil ||
		lines[ApprovalLineAgentReason] != nil || lines[ApprovalLineLocalPort] == nil || lines[ApprovalLineAudience] == nil || lines[ApprovalLineUntil] == nil {
		t.Fatalf("%+v", lines)
	}
	unknown := render(func(request *protocol.ApprovalRequest) {
		request.Summary = (&approvalName{host: said.host, port: 8080}).summary()
	})
	if unknown[ApprovalLinePortProgram] == nil || unknown[ApprovalLinePortProgram].Values[0].Id != ApprovalWordNotRead || unknown[ApprovalLinePortProgram].Outside {
		t.Fatalf("%+v", unknown[ApprovalLinePortProgram])
	}
	for name, edit := range map[string]func(request *protocol.ApprovalRequest){
		"an agent's":   func(request *protocol.ApprovalRequest) { request.AgentId = bytes.Repeat([]byte{0x88}, 16) },
		"a run's":      func(request *protocol.ApprovalRequest) { request.RunId = bytes.Repeat([]byte{0x77}, 16) },
		"another port": func(request *protocol.ApprovalRequest) { request.LocalPort = 8081 },
		"another host": func(request *protocol.ApprovalRequest) {
			request.Summary = "Give port 8080 the public name demos.acme.example.net"
		},
		"more words": func(request *protocol.ApprovalRequest) { request.Summary = "Please. " + said.summary() },
		"another number": func(request *protocol.ApprovalRequest) {
			request.Summary = "Give port 08080 the public name demo.acme.example.net"
		},
		"no host's": func(request *protocol.ApprovalRequest) {
			request.Summary = "Give port 8080 the public name demo.acme net"
		},
	} {
		lines := render(edit)
		if lines[ApprovalLinePublicName] != nil || lines[ApprovalLinePortProgram] != nil || lines[ApprovalLineStrangers] != nil || lines[ApprovalLineAgentReason] == nil {
			t.Errorf("%s: %+v", name, lines)
		}
	}
	// a page on an own domain says that address first, and the name of ours only where it is made from it
	own := &approvalName{host: "www-example-com.acme.example.net", own: "www.example.com", port: 8080, service: "vite"}
	action.Host = "www-example-com"
	stored = buildTestAction(t, action).Bytes
	lines = render(func(request *protocol.ApprovalRequest) { request.Summary = own.summary() })
	if lines[ApprovalLinePublicName] == nil || lines[ApprovalLinePublicName].Values[0].Text != own.own || lines[ApprovalLinePublicNameAlso] == nil ||
		lines[ApprovalLinePublicNameAlso].Values[0].Text != own.host || lines[ApprovalLinePortProgram].Values[0].Text != "vite" || lines[ApprovalLineStrangers] == nil {
		t.Fatalf("%+v", lines)
	}
	own.own = "shop.example.com"
	if lines := render(func(request *protocol.ApprovalRequest) { request.Summary = own.summary() }); lines[ApprovalLinePublicName] != nil || lines[ApprovalLineAgentReason] == nil {
		t.Fatalf("a name of ours that isn't the address's own is said as if it were: %+v", lines)
	}
	for audience, strangers := range map[protocol.AclAudience]bool{
		protocol.AclAudience_ACL_AUDIENCE_MEMBERS: false, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE: false,
		protocol.AclAudience_ACL_AUDIENCE_LINK: true, protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS: true, protocol.AclAudience_ACL_AUDIENCE_INVITED: true,
		protocol.AclAudience_ACL_AUDIENCE_UNSPECIFIED: true, 99: true,
	} {
		if approvalNameStrangers(audience) != strangers {
			t.Errorf("%s: strangers %v", audience, !strangers)
		}
	}
}

// The name of ours of an own address is one label, says the address and is the same on every device.
func TestTlsNameOwnLabel(t *testing.T) {
	long := strings.Repeat("a-long-label.", 9) + "example.com"
	for host, label := range map[string]string{"www.example.com": "www-example-com", "example.com": "example-com"} {
		if tlsNameOwnLabel(host) != label {
			t.Errorf("%s: %s", host, tlsNameOwnLabel(host))
		}
	}
	if label := tlsNameOwnLabel(long); 61 < len(label) || !tlsNameOwnLabelOf(long, label+"-2") || tlsNameOwnLabelOf("b."+long, label) {
		t.Errorf("%s", label)
	}
	for label, is := range map[string]bool{"www-example-com": true, "www-example-com-2": true, "www-example-com-9.team": true, "www-example-com-10": false,
		"www-example-com-02": false, "www-example-com-1": false, "www-example-com2": false, "www-example-com-": false, "www-example": false} {
		if tlsNameOwnLabelOf("www.example.com", label) != is {
			t.Errorf("%s: %v", label, !is)
		}
	}
}
