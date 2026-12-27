// The address at which a person's own computer serves their tools to outside assistants has its own TLS system publish
// (sidecar's assistant_address.go; owner decision 1597): tls/443/assistant-<h>[.<scope>], as a program page has
// tls/443/programs-<h> (system_publish_programs.go).
//
//	host      derived from the network and the device, so the service computes the one host a caller may take and compares
//	projection the verified rows say that a member's own device asks, that isn't a cloud computer's and doesn't only read
//	          (AclGateSnapshot.AssistantEvidence)
//	community the service holds no log of the network, so the caller's own account row names the device, and the device
//	          holds itself to the rest of the rule before it asks
//
// It takes no tls/ grant, since the address lets nobody in: the computer asks its person about each assistant. Neither
// membership alone nor a caller's word stands in for the evidence.
package socketsservice

import (
	"errors"
	"strings"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
)

// A view with verified device and member rows.
type socketAssistantView interface {
	assistantEvidence(network connect.Id, device connect.Id, now time.Time) *sidecar.AssistantEvidence
}

// See socketAssistantView.
func (self *socketProjectionView) assistantEvidence(network connect.Id, device connect.Id, now time.Time) *sidecar.AssistantEvidence {
	if self == nil {
		return nil
	}
	return self.snapshot.AssistantEvidence(sidecar.Id(network), sidecar.Id(device), now)
}

// Whether name is among these, well formed or not, so that no malformed one and no other port reaches ordinary admission.
func socketAssistantReserved(name *socketParsedName) bool {
	return name != nil && name.namespace == sidecar.SocketNamespaceTls && sidecar.AssistantLabelReserved(name.name[strings.LastIndexByte(name.name, '/')+1:])
}

// Whether name is a well formed one, on port 443 alone.
func socketAssistantPublish(name string) bool {
	port, host, ok := tlsListenNameParts(name)
	if !ok || port != "443" {
		return false
	}
	_, _, ok = sidecar.ParseAssistantHost(host)
	return ok
}

// The grantless verdict for request's own device at now.
func socketAssistantListen(view SocketGateView, request *SocketGateRequest, appMode string, now time.Time) *SocketGateVerdict {
	if view == nil || request == nil || request.NetworkId == (connect.Id{}) || request.CallerNetworkId != request.NetworkId ||
		request.SidecarId == nil || *request.SidecarId == (connect.Id{}) || len(request.NameToken) != 0 ||
		appMode != socketDefaultTlsAppMode || !socketAssistantPublish(request.Name) {
		return &SocketGateVerdict{}
	}
	_, host, _ := tlsListenNameParts(request.Name)
	holds := false
	switch view := view.(type) {
	case socketAssistantView:
		holds = view.assistantEvidence(request.NetworkId, *request.SidecarId, now).Holds(host)
	case *socketCommunityView:
		// no Team scope: a network without a hosted log has none
		holds = view.member(request) && host == sidecar.AssistantHost(sidecar.Id(request.NetworkId), sidecar.Id(*request.SidecarId), "")
	}
	if !holds {
		return &SocketGateVerdict{}
	}
	return &SocketGateVerdict{Allowed: true, PolicyVersion: view.Position()}
}

// See TlsNamespaceHooks.validateProgramShare, whose lines these are.
func (self *TlsNamespaceHooks) validateAssistant(check *SocketListenCheck, device connect.Id, host string) error {
	now := self.clock.Now()
	if check.Listen == nil || !check.Listen.Allowed || check.View == nil || check.Listen.PolicyVersion != check.View.Position() ||
		len(check.Listen.GrantId) != 0 || check.Listen.GrantExpireMillis != 0 || check.Registration.GrantExpireMillis != 0 || tlsAcmeOnlyRegistration(check.Registration) {
		return tlsListenRefused("an assistants' address needs a current system listen")
	}
	request := &SocketGateRequest{NetworkId: check.NetworkId, CallerNetworkId: check.NetworkId, CallerClientId: check.ListenerClientId,
		SubjectClientId: check.ListenerClientId, SidecarId: &device, Name: check.Name}
	if !socketAssistantListen(check.View, request, check.Registration.AppMode, now).Allowed {
		return tlsListenRefused("no current authorization for this assistants' address")
	}
	if err := self.assistantFacts(check.NetworkId, device, host, now); err != nil {
		return err
	}
	check.Registration.CertifiedNames, check.Registration.AcmeNames = nil, nil
	return nil
}

// The network's own facts are a program page's: verified, not suspended, a device of the person's, a certificate that
// names the host.
func (self *TlsNamespaceHooks) assistantFacts(network connect.Id, device connect.Id, host string, now time.Time) error {
	err := self.programShareFacts(network, device, host, now)
	if err != nil && !errors.Is(err, ErrSocketListenUnavailable) {
		return tlsListenRefused("no assistants' address in the network's standing, or no current certificate for it")
	}
	return err
}

// A sweep and each picked listener ask all of it again.
func (self *SocketsService) checkAssistant(view SocketGateView, request *SocketGateRequest, listener *SocketStoreListener, now time.Time) (socketListenerCheck, *SocketGateVerdict) {
	if listener.Registration == nil || listener.Registration.GrantExpireMillis != 0 || tlsAcmeOnlyRegistration(listener.Registration) {
		return socketListenerRefused, nil
	}
	verdict := socketAssistantListen(view, request, listener.Registration.AppMode, now)
	if !verdict.Allowed {
		return socketListenerRefused, nil
	}
	hooks, _ := self.namespaces.lookup(sidecar.SocketNamespaceTls)
	tls, ok := hooks.(*TlsNamespaceHooks)
	if !ok || tls == nil {
		return socketListenerUnjudged, nil
	}
	_, host, _ := tlsListenNameParts(request.Name)
	if err := tls.assistantFacts(request.NetworkId, *request.SidecarId, host, now); errors.Is(err, ErrSocketListenUnavailable) {
		return socketListenerUnjudged, nil
	} else if err != nil {
		return socketListenerRefused, nil
	}
	return socketListenerPassed, verdict
}
