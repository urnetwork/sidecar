//go:build !ios_extension

// The approval of a public name for a port (tls_names.go) says on its page what the person is asked to open: the whole
// name, the program that listens on the port, and that strangers can reach it, beside the lines of the action itself.
// The computer that asks writes the first two into the request's summary, in one sentence that every device can read,
// also one that has no lines for it. A summary is text that came with the request, so only that sentence is taken
// apart, only where a person asked and no agent, and only where it agrees with the action's host and port. Otherwise it
// stays the text it is.

package sidecar

import (
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	approvalNamePort    = "Give port "
	approvalNameService = ": "
	approvalNameHost    = " the public name "
)

// What a public name's request says beside its action. An empty service is one the computer can't name.
type approvalName struct {
	host    string
	port    int
	service string
}

// The sentence.
func (self *approvalName) summary() string {
	text := approvalNamePort + strconv.Itoa(self.port)
	text += approvalNameHost + self.host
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
	name.host, name.service, _ = strings.Cut(rest, approvalNameService)
	name.port, _ = strconv.Atoi(port)
	if name.host == "" || name.port < 1 || 65535 < name.port || name.summary() != text {
		return nil
	}
	for _, char := range name.host {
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
	return name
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
	lines := []*ApprovalLine{
		approvalLineSaying(ApprovalLinePublicName, "summary.name", approvalContent(ApprovalLinePublicName, self.host)),
		approvalLineSaying(ApprovalLinePortProgram, "summary.service", service),
	}
	lines[1].Outside = self.service != ""
	if strangers {
		lines = append(lines, approvalLineSaying(ApprovalLineStrangers, "summary.strangers",
			&ApprovalNoteValue{Id: ApprovalWordYes, Kind: ApprovalValueWord, Text: "yes"}))
	}
	return lines
}
