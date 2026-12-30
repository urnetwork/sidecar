//go:build !sidecar_http && !ios_extension

// The registration and the front of a computer's own address for outside assistants (assistant_server.go): §13.9's third
// system publish, tls/443/assistant-<h>[.<scope>], beside the mail receiver's and the program shares'. It takes no tls/ grant
// and asks no approval, since it lets nobody in: the person's switch opens it, held asks that again for the registration,
// each stream and each connection, and each assistant needs a yes of its own. On a cloud computer that switch is a grant in
// the network's log (acl_assistant_publish.go), which the log's readers look for and this registration doesn't name. The sockets
// service holds the host to the device that registers it (AssistantEvidence). Listen refuses every assistant- host, so
// nothing else reaches one.

package sidecar

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether host is one that only this device's own components serve: a program share's or an assistants' address, well
// formed or not.
func socketComponentHostReserved(host string) bool {
	return socketProgramShareHostReserved(host) || AssistantLabelReserved(host)
}

// Whether name is a well formed one of those.
func socketComponentHostName(name string) bool {
	return socketProgramShareName(name) || socketAssistantName(name)
}

// The front's policy for the address: public, since every path but the tools' is a sign-in's own, and the tools ask for
// one themselves. No grant while the computer doesn't serve, so its connections end with it.
type assistantFrontPolicy struct {
	TlsFrontPolicy
	host string
	held func(now time.Time) bool
}

// See TlsFrontPolicy.
func (self *assistantFrontPolicy) PublishGrant(name string, host string, now time.Time) *TlsPublishGrant {
	if host != self.host || name != "tls/443/"+self.host || !self.held(now) {
		return nil
	}
	return &TlsPublishGrant{
		Audience:    protocol.AclAudience_ACL_AUDIENCE_PUBLIC,
		AppMode:     protocol.AclAppMode_ACL_APP_MODE_HTTP,
		VisitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF,
	}
}

// See TlsFrontPolicy: the address takes no link.
func (self *assistantFrontPolicy) PublishGrantOf(signerId Id, grantId []byte, name string, host string, now time.Time) *TlsPublishGrant {
	return nil
}

// Serves handler at host until the closer is closed.
func (self *Sidecar) serveAssistantPublish(ctx context.Context, host string, handler http.Handler, held func(now time.Time) bool) (io.Closer, error) {
	networkId, identity := self.enrolledNetworkId(), self.currentIdentity()
	if networkId == nil || identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	label, _, ok := ParseAssistantHost(host)
	if !ok || label != AssistantLabel(*networkId, identity.SidecarId) {
		return nil, &net.OpError{Op: "listen", Net: "ur", Err: &SocketCodeError{Err: ErrSocketDenied}}
	}
	return self.serveProgramSharePublish(ctx, host, nil, handler, &assistantFrontPolicy{TlsFrontPolicy: self.tlsFrontConfigPolicy(), host: host, held: held}, held)
}
