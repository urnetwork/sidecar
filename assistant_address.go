//go:build !ios_extension

// The address at which one computer of a person serves their private tools to assistants outside URnetwork, such as
// Claude and ChatGPT (DESIGN-MCP.md §51.9; owner decisions 1593, 1596 and 1597), and the one rule for who may serve them:
//
//	the network's MCP enclave   mcp.<net>.<root>, under its Team plan (computeservice's enclave_mcp.go)
//	a person's own computer     assistant-<h>.<net>.<root>, on every plan, once its person turned it on there. <h> is the first
//	                            assistantHostHashCharCount characters of the lowercase, unpadded base32 SHA-256 of the
//	                            network and the device, so a device can take its own host and no other, and nobody finds
//	                            one by trying names
//	anything else               nothing: a phone, a browser, a computer in the cloud and another person's device
//
// TLS ends on that computer in both cases. The label's shape alone is no permission: the sockets service holds the host
// to the device that registers it (AssistantEvidence).

package sidecar

import (
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Prefix of the host at which a computer serves its person's assistants.
const assistantHostPrefix = "assistant-"

// 80 bits: a host isn't found by trying.
const assistantHostHashCharCount = 16

// Separates the hash from every other one over the same ids.
const assistantHostContext = "urnetwork-sidecar-v1/assistant-host"

// Where the tools are served below the host.
const AssistantMcpPath = "/mcp"

// Whether label belongs to the hosts of this file, well formed or not, so that no other listener, DNS record or Team scope
// takes one. The enclave's own label, mcp, is another one.
func AssistantLabelReserved(label string) bool {
	return strings.HasPrefix(label, assistantHostPrefix)
}

// Whether label is well formed.
func IsAssistantLabel(label string) bool {
	hash, ok := strings.CutPrefix(label, assistantHostPrefix)
	if !ok || len(hash) != assistantHostHashCharCount {
		return false
	}
	for _, c := range hash {
		if !('a' <= c && c <= 'z' || '2' <= c && c <= '7') {
			return false
		}
	}
	return true
}

// The label and the scope of a host within its network, false for one that isn't of this file.
func ParseAssistantHost(host string) (label string, scope string, ok bool) {
	first, second, scoped := strings.Cut(host, ".")
	if !IsAssistantLabel(first) || scoped && (!isScreenLabel(second) || AssistantLabelReserved(second)) {
		return "", "", false
	}
	return first, second, true
}

// The label under which sidecarId serves in networkId.
func AssistantLabel(networkId Id, sidecarId Id) string {
	digest := sha256.New()
	digest.Write([]byte(assistantHostContext))
	digest.Write([]byte{0})
	digest.Write(networkId.Bytes())
	digest.Write(sidecarId.Bytes())
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(digest.Sum(nil))
	return assistantHostPrefix + strings.ToLower(encoded)[:assistantHostHashCharCount]
}

// AssistantLabel under the Team scope the device holds, "" for none: its certificate names no host outside of it.
func AssistantHost(networkId Id, sidecarId Id, scope string) string {
	label := AssistantLabel(networkId, sidecarId)
	if scope == "" {
		return label
	}
	return label + "." + scope
}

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
	// A computer in the cloud: the network's MCP enclave is the one that serves.
	AssistantServeRefusedEnclave AssistantServeRefusal = "enclave"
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
	Phone   bool
	Page    bool
	Enclave bool
	// It may write, and signs for a member who stands behind it now.
	MemberDevice bool
	Network      bool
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
	}
	return AssistantServes
}

// What the network's verified rows say of a device that asks for its host.
type AssistantEvidence struct {
	host string
}

// The evidence for device at now, nil for one that may not serve. No other source counts: neither the caller's word nor
// its membership alone.
func (self *AclGateSnapshot) AssistantEvidence(network Id, device Id, now time.Time) *AssistantEvidence {
	if self == nil || self.Config == nil || self.Acl == nil || network == (Id{}) || device == (Id{}) || self.Config.NetworkId() != network {
		return nil
	}
	facts := &AssistantServeFacts{Network: true}
	if row := self.Config.SidecarRow(device); row != nil {
		const refused = bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY | bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED
		memberId, err := IdFromBytes(row.GetMemberId())
		facts.Enclave = self.Acl.assistantEnclave(device)
		facts.MemberDevice = err == nil && row.GetRevokedAt() == 0 && row.GetCapabilities()&uint32(refused) == 0 && self.Acl.EvsMember(device, memberId, now)
	}
	if facts.Refusal() != AssistantServes {
		return nil
	}
	scope, err := assistantScope(self.Config, device)
	if err != nil {
		return nil
	}
	return &AssistantEvidence{host: AssistantHost(network, device, scope)}
}

// The label of the Team scope that device holds, "" for none. One that is a tag's or another member's, and two at once,
// name no host for it.
func assistantScope(config *ConfigState, device Id) (string, error) {
	scope, scoped := config.TeamScopeForDevice(device)
	if !scoped {
		return "", nil
	}
	memberId, err := IdFromBytes(config.SidecarRow(device).GetMemberId())
	if err != nil || scope.Label == "" || scope.MemberId != memberId || scope.TagId != (Id{}) || strings.Contains(scope.Label, ".") {
		return "", ErrAssistantScope
	}
	return scope.Label, nil
}

// Whether the network's config lists device as a computer in the cloud.
func (self *AclState) assistantEnclave(device Id) bool {
	row := self.sidecarState(device)
	return row != nil && configRowEnclave(row.facts.Row)
}

// Whether the device may take host.
func (self *AssistantEvidence) Holds(host string) bool {
	return self != nil && host != "" && host == self.host
}
