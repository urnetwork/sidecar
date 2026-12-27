//go:build !ios_extension

// The approval of a public name for a port (tls_names.go) says on its page what the person is asked to open: the whole
// name, the program that listens on the port, and that strangers can reach it, beside the lines of the action itself.
// A page with an address on a person's own domain says that one first, and the name of ours that opens it too.
// The computer that asks writes the first two into the request's summary, in one sentence that every device can read,
// also one that has no lines for it. A summary is text that came with the request, so only that sentence is taken
// apart, only where a person asked and no agent, and only where it agrees with the action's host and port. Otherwise it
// stays the text it is.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	approvalNamePort    = "Give port "
	approvalNameService = ": "
	approvalNameHost    = " the public name "
	approvalNameAlso    = ", also at "
)

// What a public name's request says beside its action. An empty service is one the computer can't name.
type approvalName struct {
	// The name of ours, which the action has the label of.
	host string
	// The address on a person's own domain, empty for none. Its name of ours is made from it (tlsNameOwnLabel).
	own     string
	port    int
	service string
}

// The sentence.
func (self *approvalName) summary() string {
	text := approvalNamePort + strconv.Itoa(self.port)
	if self.own != "" {
		text += approvalNameHost + self.own + approvalNameAlso + self.host
	} else {
		text += approvalNameHost + self.host
	}
	if self.service != "" {
		text += approvalNameService + self.service
	}
	return text
}

// The sentence taken apart, nil for any other text.
func parseApprovalName(text string) *approvalName {
	rest, found := strings.CutPrefix(text, approvalNamePort)
	if !found {
		return nil
	}
	port, rest, found := strings.Cut(rest, approvalNameHost)
	if !found {
		return nil
	}
	name := &approvalName{}
	hosts, service, _ := strings.Cut(rest, approvalNameService)
	name.host, name.service = hosts, service
	if own, host, both := strings.Cut(hosts, approvalNameAlso); both {
		name.own, name.host = own, host
	}
	name.port, _ = strconv.Atoi(port)
	if name.host == "" || name.port < 1 || 65535 < name.port || name.summary() != text {
		return nil
	}
	for _, char := range name.host + name.own {
		if !(char == '-' || char == '.' || '0' <= char && char <= '9' || 'a' <= char && char <= 'z') {
			return nil
		}
	}
	return name
}

// What the request says of a public name, nil for one that says nothing of it or that its action doesn't bear out.
func approvalNameOf(request *StoredApprovalRequest) *approvalName {
	action := request.Action.Action
	if SidecarActionKind(action.GetKind()) != SidecarActionPublish || action.GetScope() || action.GetPort() != 443 ||
		recordIdOf(request.Request.GetRunId()) != (Id{}) || recordIdOf(request.Request.GetAgentId()) != (Id{}) {
		return nil
	}
	name := parseApprovalName(request.Request.GetSummary())
	if name == nil || uint32(name.port) != request.Request.GetLocalPort() || !strings.HasPrefix(name.host, action.GetHost()+".") {
		return nil
	}
	if name.own != "" && !tlsNameOwnLabelOf(name.own, action.GetHost()) {
		return nil
	}
	return name
}

// How many names of ours a computer tries for one own address: with -2 to -9 behind it where the first is taken.
const tlsNameOwnLabelMaxCount = 9

// The name of ours that opens the page of an own address as well: the address with a hyphen for each dot, so that the
// one says the other, and shortened by its hash where that is too long for one label.
func tlsNameOwnLabel(host string) string {
	label := strings.ReplaceAll(host, ".", "-")
	if len(label) <= 60 {
		return label
	}
	hash := sha256.Sum256([]byte(host))
	return strings.TrimRight(label[:48], "-") + "-" + hex.EncodeToString(hash[:5])
}

// Whether label, which may end in a team's scope, is one that a computer gives the page of host.
func tlsNameOwnLabelOf(host string, label string) bool {
	label, _, _ = strings.Cut(label, ".")
	rest, found := strings.CutPrefix(label, tlsNameOwnLabel(host))
	if !found || rest == "" {
		return found
	}
	count, err := strconv.Atoi(strings.TrimPrefix(rest, "-"))
	return err == nil && 2 <= count && count <= tlsNameOwnLabelMaxCount && rest == "-"+strconv.Itoa(count)
}

// Whether someone outside the network can open a name of audience. One this build doesn't know counts as one.
func approvalNameStrangers(audience protocol.AclAudience) bool {
	return audience != protocol.AclAudience_ACL_AUDIENCE_MEMBERS && audience != protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE
}

// The lines.
func (self *approvalName) lines(strangers bool) []*ApprovalLine {
	service := &ApprovalNoteValue{Id: ApprovalWordNotRead, Kind: ApprovalValueWord, Text: "not known"}
	if self.service != "" {
		service = approvalContent(ApprovalLinePortProgram, strings.Join(ApprovalUntrustedLines(self.service), " "))
	}
	program := approvalLineSaying(ApprovalLinePortProgram, "summary.service", service)
	program.Outside = self.service != ""
	lines := []*ApprovalLine{}
	if self.own != "" {
		lines = append(lines, approvalLineSaying(ApprovalLinePublicName, "summary.own", approvalContent(ApprovalLinePublicName, self.own)),
			approvalLineSaying(ApprovalLinePublicNameAlso, "summary.name", approvalContent(ApprovalLinePublicNameAlso, self.host)))
	} else {
		lines = append(lines, approvalLineSaying(ApprovalLinePublicName, "summary.name", approvalContent(ApprovalLinePublicName, self.host)))
	}
	lines = append(lines, program)
	if strangers {
		lines = append(lines, approvalLineSaying(ApprovalLineStrangers, "summary.strangers",
			&ApprovalNoteValue{Id: ApprovalWordYes, Kind: ApprovalValueWord, Text: "yes"}))
	}
	return lines
}
