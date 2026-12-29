// The program page has its own TLS system publish (§29.11). The member's
// current consent and the member-derived host replace an ordinary publish
// grant. No membership-only or caller-supplied claim can stand in for it.
//
// Where the network's log is here, its rows say whose device asks. Where the
// network keeps its own, three things together do (QD-1984): the device's own
// signed statement of whose host this is (sidecar's program_share_claim.go),
// the key and the member that api holds for the device, and that the device
// is one of that member's own by the member's own yes, which api reads from
// what the member's devices signed (TlsListenFacts.ProgramShareDevices). The
// statement ends by itself after an hour, and every heartbeat, sweep and
// visitor asks all of it again. It says nothing of the program.
package socketsservice

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only a view with verified device and member rows can admit shares by
// itself. A Community view knows the network alone, and the facts the rest.
type socketProgramShareView interface {
	programShareEvidence(network, device connect.Id, now time.Time) *sidecar.ProgramShareEvidence
}

// EvsMember checks current consent, including an agents' enclave's
// admission interval and its sponsor's consent at admission.
func (self *socketProjectionView) programShareEvidence(network, device connect.Id, now time.Time) *sidecar.ProgramShareEvidence {
	if self == nil {
		return nil
	}
	return self.snapshot.ProgramShareEvidence(sidecar.Id(network), sidecar.Id(device), now)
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

// What registration's claim says host was made from, once it says so of this
// host and at now, or nil. Its signature is the caller's to check.
func socketProgramShareOrigin(registration *sidecar.SocketRegistration, host string, now time.Time) *sidecar.ProgramShareHostOrigin {
	if registration == nil || len(registration.Claim) == 0 {
		return nil
	}
	signed, claim := &bridge.Signed{}, &protocol.SocketRegistrationClaim{}
	if proto.Unmarshal(registration.Claim, signed) != nil || proto.Unmarshal(signed.GetBody(), claim) != nil || claim.GetProgramShare() == nil {
		return nil
	}
	origin, err := sidecar.CheckProgramShareClaim(claim.GetProgramShare(), host, now)
	if err != nil {
		return nil
	}
	return origin
}

// A grantless verdict stamped at the consent projection. The host is the
// verified member's alone, or an island's that the device's statement names
// for that member. On a Community view the verdict says only that the caller
// is of the network and states a host in its time: programShareDevice, which
// both callers ask next, says whether the statement counts.
func socketProgramShareListen(view SocketGateView, request *SocketGateRequest, registration *sidecar.SocketRegistration, now time.Time) *SocketGateVerdict {
	if view == nil || registration == nil || request == nil || request.NetworkId == (connect.Id{}) || request.CallerNetworkId != request.NetworkId ||
		request.SidecarId == nil || *request.SidecarId == (connect.Id{}) || len(request.NameToken) != 0 ||
		registration.AppMode != socketDefaultTlsAppMode || !socketProgramSharePublish(request.Name) {
		return &SocketGateVerdict{}
	}
	_, host, _ := tlsListenNameParts(request.Name)
	holds := false
	switch view := view.(type) {
	case socketProgramShareView:
		evidence := view.programShareEvidence(request.NetworkId, *request.SidecarId, now)
		holds = evidence.Holds(host) || evidence.HoldsMade(host, socketProgramShareOrigin(registration, host, now))
	case *socketCommunityView:
		// no Team scope: a network without a hosted log has none
		holds = view.member(request) && sidecar.IsProgramShareLabel(host) && socketProgramShareOrigin(registration, host, now) != nil
	}
	if !holds {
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

// Whether registration, at a view that holds no log, is signed by a device
// that may serve its person's pages and says so of that person's own host.
// The facts name the device, its person and its key. Any other view's rows
// have said it, and claimHolds checked the signature.
func (self *TlsNamespaceHooks) programShareDevice(view SocketGateView, registration *sidecar.SocketRegistration, network, device connect.Id, host string, now time.Time) error {
	if !socketCommunityViewOf(view) {
		return nil
	}
	facts, loaded := self.facts(network, now)
	if !loaded || facts == nil {
		return fmt.Errorf("%w: no share listen facts yet", ErrSocketListenUnavailable)
	}
	origin, counted := socketProgramShareOrigin(registration, host, now), facts.shareDevice(device, now)
	if origin == nil || counted == nil || connect.Id(origin.MemberId) != counted.MemberId || !self.programShareSigned(registration.Claim, counted.IdentityPublicKey) {
		return tlsListenRefused("no current evidence that this device serves this member's program page")
	}
	return nil
}

// Whether claim is a registration's, signed under publicKey. One seen
// signed under it passes from memory.
func (self *TlsNamespaceHooks) programShareSigned(claim []byte, publicKey []byte) bool {
	if len(publicKey) != bridge.SigningPublicKeyByteCount {
		return false
	}
	hash := sha256.New()
	hash.Write([]byte("urnetwork-sidecar-v1/share-claim-memo"))
	for _, value := range [][]byte{publicKey, claim} {
		hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(value))))
		hash.Write(value)
	}
	key := [sha256.Size]byte(hash.Sum(nil))
	if self.shareClaims.holds(key) {
		return true
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(claim, signed) != nil ||
		bridge.VerifySigned(signed, sidecar.SocketRegistrationPurpose, bridge.SignedType_SIGNED_SOCKET_REGISTRATION, bridge.SignedKeyAlgSigning, publicKey) != nil {
		return false
	}
	self.shareClaims.add(key)
	return true
}

// Reads the network's facts again, as certifiedFacts does and rationed with
// it, where they show no certificate for host or, at a Community view, don't
// count the device: it was let in, or got its certificate, since the read,
// and a refusal would hold the first link back for a minute.
func (self *TlsNamespaceHooks) rereadProgramShareFacts(ctx context.Context, view SocketGateView, network, device connect.Id, host string, now time.Time) {
	facts, loaded := self.loadedFacts(network)
	if !loaded || facts.Certified(device, host, now) && (!socketCommunityViewOf(view) || facts.shareDevice(device, now) != nil) ||
		!self.takeReread(network, device, now) {
		return
	}
	// a read that fails leaves the facts that were held
	self.load(ctx, network)
}

// Validate every line independent of the ordinary publish path. No
// custom-domain claim, challenge, time box or endpoint unit applies.
func (self *TlsNamespaceHooks) validateProgramShare(ctx context.Context, check *SocketListenCheck, device connect.Id, host string) error {
	now := self.clock.Now()
	if check.Listen == nil || !check.Listen.Allowed || check.View == nil || check.Listen.PolicyVersion != check.View.Position() ||
		len(check.Listen.GrantId) != 0 || check.Listen.GrantExpireMillis != 0 || check.Registration.GrantExpireMillis != 0 || tlsAcmeOnlyRegistration(check.Registration) {
		return tlsListenRefused("a program page needs a current system listen")
	}
	request := &SocketGateRequest{NetworkId: check.NetworkId, CallerNetworkId: check.NetworkId, CallerClientId: check.ListenerClientId,
		SubjectClientId: check.ListenerClientId, SidecarId: &device, Name: check.Name}
	if !socketProgramShareListen(check.View, request, check.Registration, now).Allowed {
		return tlsListenRefused("no current authorization for this program page")
	}
	self.rereadProgramShareFacts(ctx, check.View, check.NetworkId, device, host, now)
	if err := self.programShareFacts(check.NetworkId, device, host, now); err != nil {
		return err
	}
	if err := self.programShareDevice(check.View, check.Registration, check.NetworkId, device, host, now); err != nil {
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
	verdict := socketProgramShareListen(view, request, listener.Registration, now)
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
	if err == nil {
		err = tls.programShareDevice(view, listener.Registration, request.NetworkId, *request.SidecarId, host, now)
	}
	if err != nil {
		if errors.Is(err, ErrSocketListenUnavailable) {
			return socketListenerUnjudged, nil
		}
		return socketListenerRefused, nil
	}
	return socketListenerPassed, verdict
}
