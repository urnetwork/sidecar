//go:build !ios_extension

// The address at which one computer of a person serves their private tools to assistants outside URnetwork, such as
// Claude and ChatGPT (DESIGN-MCP.md §51.30, and §51.9 for the enclave's; owner decisions 1593, 1596 and 1597), and the one
// rule for who may serve them:
//
//	the network's MCP enclave   mcp.<net>.<root>, under its Team plan (computeservice's enclave_mcp.go)
//	a person's own computer     assistant-<h>.<net>.<root>, on every plan, once its person turned it on there. <h> is the first
//	                            assistantHostHashCharCount characters of the lowercase, unpadded base32 SHA-256 of the
//	                            network and the device, so a device can take its own host and no other, and nobody finds
//	                            one by trying names (assistant_host.go)
//	a person's cloud computer   the same, by the same rules (owner decision 1613), once its person approved that address in the
//	                            network's log (acl_assistant_publish.go), from any device of theirs, and while it runs with
//	                            internet access
//	anything else               nothing: a phone, a browser, every other enclave and another person's device
//
// TLS ends on that computer in each case. The label's shape alone is no permission: the sockets service holds the host
// to the device that registers it (AssistantEvidence).

package sidecar

import (
	"errors"
	"strings"
)

// Where the tools are served below the host.
const AssistantMcpPath = "/mcp"

// The device's Team scope gives it no host of its own.
var ErrAssistantScope = errors.New("assistants: this computer's place in the team gives it no address")

// Whether name is the socket name of such a host.
func socketAssistantName(name string) bool {
	host, ok := strings.CutPrefix(name, "tls/443/")
	if !ok {
		return false
	}
	_, _, ok = ParseAssistantHost(host)
	return ok
}

// Why a device can't serve, as every screen, the command line and the daemon name it. "" is that it can.
type AssistantServeRefusal string

const (
	AssistantServes AssistantServeRefusal = ""
	// A phone or a tablet, which approves and doesn't serve.
	AssistantServeRefusedPhone AssistantServeRefusal = "phone"
	AssistantServeRefusedPage  AssistantServeRefusal = "page"
	// A computer in the cloud, turned on from the person's own devices and never on itself; or an enclave of another kind.
	AssistantServeRefusedEnclave AssistantServeRefusal = "enclave"
	// A person's cloud computer whose address they haven't approved, or have taken back.
	AssistantServeRefusedGrant AssistantServeRefusal = "grant"
	// A person's cloud computer without internet access.
	AssistantServeRefusedInternet AssistantServeRefusal = "no_internet"
	// A person's cloud computer that doesn't answer their device now.
	AssistantServeRefusedUnreachable AssistantServeRefusal = "unreachable"
	// This device may only read, or was paired by code.
	AssistantServeRefusedDevice AssistantServeRefusal = "device"
	// It isn't signed in to a network, or its network has no name.
	AssistantServeRefusedNetwork AssistantServeRefusal = "network"
	// The computer could, and this app has no server in it: `ur` on the same computer serves.
	AssistantServeRefusedApp AssistantServeRefusal = "app"
)

// The facts of the rule about one device.
type AssistantServeFacts struct {
	// As this device knows itself, or as the network's signed config lists it.
	Phone bool
	Page  bool
	// An enclave that isn't a person's cloud computer.
	Enclave bool
	// It may write, and signs for a member who stands behind it now; or it is a cloud computer whose sponsor does.
	MemberDevice bool
	// A person's cloud computer, and whether they approved its address and it has internet access.
	Cloud    bool
	Granted  bool
	Internet bool
	Network  bool
}

// The one rule for whose computer may serve. The person's switch comes after it, and each assistant's approval after that.
func (self *AssistantServeFacts) Refusal() AssistantServeRefusal {
	switch {
	case self == nil || !self.Network:
		return AssistantServeRefusedNetwork
	case self.Phone:
		return AssistantServeRefusedPhone
	case self.Page:
		return AssistantServeRefusedPage
	case self.Enclave:
		return AssistantServeRefusedEnclave
	case !self.MemberDevice:
		return AssistantServeRefusedDevice
	case self.Cloud && !self.Granted:
		return AssistantServeRefusedGrant
	case self.Cloud && !self.Internet:
		return AssistantServeRefusedInternet
	}
	return AssistantServes
}
