// The program page has its own TLS system publish (§29.11). The member's
// current consent and the member-derived host replace an ordinary publish
// grant. No membership-only or caller-supplied claim can stand in for it.
package socketsservice

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Facts from one pinned projection. An unknown, revoked or suspended
// device, including an expired enclave, has no such evidence.
type socketProgramShareEvidence struct {
	member sidecar.Id
	mode   protocol.ProgramsShareMode
	scope  sidecar.AclScope
	scoped bool
}

// Only a view with verified device and member rows can admit shares.
// A Community view that only knows the network must refuse these names.
type socketProgramShareView interface {
	programShareEvidence(network, device connect.Id, now time.Time) *socketProgramShareEvidence
}

// EvsMember checks current consent, including an agents' enclave's
// admission interval and its sponsor's consent at admission.
func (self *socketProjectionView) programShareEvidence(network, device connect.Id, now time.Time) *socketProgramShareEvidence {
	if self == nil || self.snapshot == nil || self.snapshot.Config == nil || self.snapshot.Acl == nil ||
		self.snapshot.Config.NetworkId() != sidecar.Id(network) {
		return nil
	}
	id := sidecar.Id(device)
	row := self.snapshot.Config.SidecarRow(id)
	if row == nil || row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY|bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0 {
		return nil
	}
	member, err := sidecar.IdFromBytes(row.GetMemberId())
	if err != nil || !self.snapshot.Acl.EvsMember(id, member, now) {
		return nil
	}
	scope, scoped := self.snapshot.Config.TeamScopeForDevice(id)
	return &socketProgramShareEvidence{member: member, scope: scope, scoped: scoped, mode: sidecar.ProgramsShareOfRows(self.snapshot.Acl.ComputeRows())}
}

// All labels starting with the reserved prefix stay out of ordinary
// listener admission, including malformed hashes and unsupported ports.
func socketProgramShareReserved(name *socketParsedName) bool {
	if name == nil || name.namespace != sidecar.SocketNamespaceTls {
		return false
	}
	host := name.name[strings.LastIndexByte(name.name, '/')+1:]
	return sidecar.ProgramShareLabelReserved(host)
}

// Only the fixed HTTP program page, at its canonical host on port 443.
func socketProgramSharePublish(name string) bool {
	port, host, ok := tlsListenNameParts(name)
	if !ok || port != "443" {
		return false
	}
	_, _, ok = sidecar.ParseProgramShareHost(host)
	return ok
}

// A grantless verdict stamped at the consent projection. Hosted shares
// are derived from the member id. A historical island hash needs distinct
// member-to-host evidence and cannot match through a network wildcard.
func socketProgramShareListen(view SocketGateView, request *SocketGateRequest, appMode string, now time.Time) *SocketGateVerdict {
	source, ok := view.(socketProgramShareView)
	if !ok || request == nil || request.NetworkId == (connect.Id{}) || request.CallerNetworkId != request.NetworkId ||
		request.SidecarId == nil || *request.SidecarId == (connect.Id{}) || len(request.NameToken) != 0 ||
		appMode != socketDefaultTlsAppMode || !socketProgramSharePublish(request.Name) {
		return &SocketGateVerdict{}
	}
	facts := source.programShareEvidence(request.NetworkId, *request.SidecarId, now)
	if facts == nil || sidecar.ProgramsShareModeOf(facts.mode) == protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF {
		return &SocketGateVerdict{}
	}
	label, err := sidecar.ProgramCommunityShareHost(facts.member, sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, nil)
	if err != nil {
		return &SocketGateVerdict{}
	}
	host, err := sidecar.ProgramShareScopedHost(label, facts.scope, facts.scoped, facts.member)
	if err != nil || request.Name != "tls/443/"+host {
		return &SocketGateVerdict{}
	}
	return &SocketGateVerdict{Allowed: true, PolicyVersion: view.Position()}
}

// The same registration and reuse checks. A scope needs its own pair.
// Cold facts defer a decision until the worker can prove them.
func (self *TlsNamespaceHooks) programShareFacts(network, device connect.Id, host string, now time.Time) error {
	facts, loaded := self.facts(network, now)
	if !loaded || facts == nil {
		return fmt.Errorf("%w: no share listen facts yet", ErrSocketListenUnavailable)
	}
	if facts.hosted(device) || !facts.Verified || !facts.Standing.Known() || facts.Standing == sidecar.AbuseStandingSuspended {
		return tlsListenRefused("program sharing unavailable")
	}
	if !facts.Certified(device, host, now) {
		return tlsListenRefused("no current certificate for the program page")
	}
	return nil
}

// Validate every line independent of the ordinary publish path. No
// custom-domain claim, challenge, time box or endpoint unit applies.
func (self *TlsNamespaceHooks) validateProgramShare(check *SocketListenCheck, device connect.Id, host string) error {
	now := self.clock.Now()
	if check.Listen == nil || !check.Listen.Allowed || check.View == nil || check.Listen.PolicyVersion != check.View.Position() ||
		len(check.Listen.GrantId) != 0 || check.Listen.GrantExpireMillis != 0 || check.Registration.GrantExpireMillis != 0 || tlsAcmeOnlyRegistration(check.Registration) {
		return tlsListenRefused("a program page needs a current system listen")
	}
	request := &SocketGateRequest{NetworkId: check.NetworkId, CallerNetworkId: check.NetworkId, CallerClientId: check.ListenerClientId,
		SubjectClientId: check.ListenerClientId, SidecarId: &device, Name: check.Name}
	if !socketProgramShareListen(check.View, request, check.Registration.AppMode, now).Allowed {
		return tlsListenRefused("no current authorization for this program page")
	}
	if err := self.programShareFacts(check.NetworkId, device, host, now); err != nil {
		return err
	}
	check.Registration.CertifiedNames, check.Registration.AcmeNames = nil, nil
	return nil
}

// A sweep and each selected listener recheck both the member's consent
// and the network facts without touching a grant or issuing a new one.
func (self *SocketsService) checkProgramShare(view SocketGateView, request *SocketGateRequest, listener *SocketStoreListener, now time.Time) (socketListenerCheck, *SocketGateVerdict) {
	if listener.Registration == nil || listener.Registration.GrantExpireMillis != 0 || tlsAcmeOnlyRegistration(listener.Registration) {
		return socketListenerRefused, nil
	}
	verdict := socketProgramShareListen(view, request, listener.Registration.AppMode, now)
	if !verdict.Allowed {
		return socketListenerRefused, nil
	}
	hooks, _ := self.namespaces.lookup(sidecar.SocketNamespaceTls)
	tls, ok := hooks.(*TlsNamespaceHooks)
	if !ok || tls == nil {
		return socketListenerUnjudged, nil
	}
	_, host, _ := tlsListenNameParts(request.Name)
	err := tls.programShareFacts(request.NetworkId, *request.SidecarId, host, now)
	if err != nil {
		if errors.Is(err, ErrSocketListenUnavailable) {
			return socketListenerUnjudged, nil
		}
		return socketListenerRefused, nil
	}
	return socketListenerPassed, verdict
}
