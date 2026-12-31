//go:build !ios_extension

// The person's word for a request that an agent sends to a site with curl (DESIGN-COMPUTE.md §16.3, §22.9; CO-291;
// harness_web.go), a kind of version 5's device action (QD-1675):
//
//	38  web_send  an agent's request that brings something to a site, or that carries what the agent put into it
//
// It is the person's alone, for one request: the answer comes from an approval-capable device or by their presence, never
// from the safety classifier, a harness's own prompt, a schedule's standing approval or a rule. The body names the request
// by an id that no other has, and the device that holds the request sends those very bytes. It says the method, the whole
// address, each header and the beginning of what is sent. A value that looks like a secret is said by its length alone,
// since the body is kept in the record. The title, target and lines follow from the body, and a device withholds a card
// that says anything else.
//
// An address that the agent composed and that carries nothing else is asked about as a fetch's is, by kind 23.

package sidecar

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	webSendTool = "web_send"

	// what a card holds at most
	webSendMethodByteCount  = 64
	webSendAddressByteCount = 8 * 1024
	webSendHeaderCount      = 100
	webSendHeaderByteCount  = 2 * 1024
	webSendTextByteCount    = 4 * 1024
	webSendTextLineCount    = 120
)

// One request, as the person is asked about it.
type WebSend struct {
	// The request, on the device that holds it.
	RequestId Id     `json:"request_id"`
	Method    string `json:"method"`
	// The whole address, but for secrets.
	Address string `json:"address"`
	// The host in it, as an approver's device shows it.
	Host string `json:"host"`
	// Each header as "Name: value", but for secrets.
	Headers []string `json:"headers,omitempty"`
	// Whether it changes nothing at a site that keeps to the standard: a GET, a HEAD or an OPTIONS without anything to send.
	IsRead bool `json:"read,omitempty"`
	// How much is sent after the headers, and the beginning of it where that is text.
	BodyByteCount int64  `json:"body_byte_count,omitempty"`
	BodyText      string `json:"body_text,omitempty"`
	// Whether the body has more than BodyText.
	IsBodyCut bool `json:"body_cut,omitempty"`
	// Whether the session sent this same request before.
	IsRepeat bool `json:"repeat,omitempty"`
}

// Whether text can stand on a card as one line.
func webSendLine(text string, byteCount int) bool {
	return text != "" && len(text) <= byteCount && utf8.ValidString(text) && !strings.ContainsAny(text, "\r\n\x00")
}

// Whether the record holds.
func (self *WebSend) check() error {
	if self == nil || self.RequestId == (Id{}) || !webSendLine(self.Method, webSendMethodByteCount) || !webSendLine(self.Address, webSendAddressByteCount) ||
		webSendHeaderCount < len(self.Headers) || self.BodyByteCount < 0 || webSendTextByteCount < len(self.BodyText) || !utf8.ValidString(self.BodyText) ||
		webSendTextLineCount <= strings.Count(self.BodyText, "\n") ||
		self.IsRead && self.BodyByteCount != 0 || self.BodyByteCount == 0 && (self.BodyText != "" || self.IsBodyCut) {
		return ErrCanonicalActionInvalid
	}
	if host, ok := ApprovalUntrustedUrlHost(self.Address); !ok || host != self.Host {
		return ErrCanonicalActionInvalid
	}
	for _, header := range self.Headers {
		if name, _, isHeader := strings.Cut(header, ":"); name == "" || !isHeader || !webSendLine(header, webSendHeaderByteCount) {
			return ErrCanonicalActionInvalid
		}
	}
	return nil
}

// The heading the person reads.
func (self *WebSend) title() string {
	if self.IsRead {
		return "Ask a site for something"
	}
	return "Send something to a site"
}

// The card's lines, the same on the device that asks and the one that answers.
func (self *WebSend) Lines() []string {
	lines := []string{self.Method + " " + self.Address}
	for _, header := range self.Headers {
		lines = append(lines, "With "+header)
	}
	if self.BodyByteCount != 0 {
		lines = append(lines, fmt.Sprintf("It sends %d bytes", self.BodyByteCount))
	}
	switch {
	case self.BodyText != "" && self.IsBodyCut:
		lines = append(lines, "They begin with:")
	case self.BodyText != "":
		lines = append(lines, "They are:")
	case self.IsBodyCut:
		lines = append(lines, "They aren't text, so they can't be shown here")
	}
	if self.BodyText != "" {
		// each line marked, so that none passes for one of the card's own
		for _, line := range strings.Split(self.BodyText, "\n") {
			lines = append(lines, "| "+line)
		}
	}
	if self.IsRepeat {
		lines = append(lines, "This session sent the same request before")
	}
	return lines
}

// The page's lines, in the place of the card's English ones. What approving does is said by its meanings
// (approval_meaning.go).
func (self *WebSend) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineMethod, "send.method", self.Method).Outside = true
	said.text(ApprovalFieldUrl, "send.address", self.Address).Outside = true
	if len(self.Headers) != 0 {
		said.text(ApprovalLineWebHeaders, "send.headers", self.Headers...).Outside = true
	}
	if self.BodyByteCount != 0 {
		said.add(ApprovalLineBodySize, "send.body_size", &ApprovalNoteValue{Id: ApprovalLineBodySize, Kind: ApprovalValueSize, Number: self.BodyByteCount})
	}
	said.text(ApprovalLineContent, "send.body", self.BodyText).Outside = true
	said.support("send.request_id", self.RequestId.String())
	return said.lines
}

// The action a device is asked to approve.
func (self *WebSend) deviceAction() (*protocol.DeviceActionFields, error) {
	if err := self.check(); err != nil {
		return nil, err
	}
	return gitHostDeviceAction(webSendTool, self.title(), self.Host, self.Lines(), self)
}

// The action a person's yes to the request is given for.
func NewWebSendAction(send *WebSend) (*StoredCanonicalAction, error) {
	device, err := send.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionWebSend), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Reads a request back, refusing one whose words don't follow from its body.
func parseWebSend(action *protocol.DeviceActionFields) (*WebSend, error) {
	send := &WebSend{}
	if action == nil || programActionDecode(action.GetBody(), send) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	if expected, err := send.deviceAction(); err != nil || !proto.Equal(action, expected) {
		return nil, ErrCanonicalActionInvalid
	}
	return send, nil
}
