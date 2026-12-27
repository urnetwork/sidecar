//go:build !ios_extension && !sidecar_http

// Each member's device's own look at the network's indexer enclave, before that member's stored mail is shared with it and
// for the notice each member reads (DESIGN-COMPUTE.md §11.10). It takes nobody's word for it, neither the broker's nor
// another member's:
//
//	admitted  the network's signed log names the enclave as its indexer, and holds the incarnation's admission by an
//	          Owner's or Admin's device under that enclave's own tag, for the indexer's role alone
//	answers   this device asks the incarnation itself, over its own private connection, and the one that answers holds the
//	          key that the admission names
//	role      what it answers names this network, this enclave and the indexer's role
//
// That says which computer it is, never what runs in it. A room at Cathedral gives no evidence of that, so nothing here or
// in an app calls one checked or genuine, and the notice names who else can read its mail (owner decision 1499). An
// enclave in the person's own cloud does give evidence, which needs its release and machine to be judged: until a member's
// device can do that, it refuses such a reader, and none is given the network's mail.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What an incarnation last answered this device.
type enclaveIndexerAnswer struct {
	enclaveId Id
	sidecarId Id
	provider  string
	receiving bool
	at        time.Time
}

// The device's look at the indexer, and the last answer of each incarnation it asked.
type enclaveIndexerCheck struct {
	device *Sidecar

	stateLock sync.Mutex
	answers   map[Id]enclaveIndexerAnswer
}

// The settings this Sidecar runs with, or the defaults.
func (self *Sidecar) enclaveSettings() *EnclaveSettings {
	if self.settings != nil && self.settings.Enclave != nil {
		return self.settings.Enclave
	}
	return DefaultEnclaveSettings()
}

func newEnclaveIndexerCheck(device *Sidecar) *enclaveIndexerCheck {
	return &enclaveIndexerCheck{device: device, answers: map[Id]enclaveIndexerAnswer{}}
}

// What every Sidecar installs for itself.
func (self *enclaveIndexerCheck) verification() *EnclaveIndexerVerification {
	return &EnclaveIndexerVerification{Services: self.services, Receives: self.receives, Verify: self.verify,
		Checks: func(provider string) bool { return provider == EnclaveProviderCathedral }}
}

// The designation's services, opened with the keys this device's mail reads them with, or while its mail isn't open with
// the installed config keys; false while it has neither.
func (self *enclaveIndexerCheck) services(indexer ConfigIndexer) ([]protocol.IndexerService, bool) {
	if mail, ok := self.device.mail.Load().(*MailClient); ok && mail != nil {
		if binding, _, err := mail.bound(); err == nil && binding.IndexerServices != nil {
			return binding.IndexerServices(indexer)
		}
	}
	keys := self.device.configKeys()
	if keys == nil {
		return nil, false
	}
	return ConfigIndexerServicesOpener(keys.ConfigKeyAt)(indexer)
}

// Whether the incarnation told this device a short time ago that the mail edge gives it streams. It asks nothing.
func (self *enclaveIndexerCheck) receives(sidecarId Id) bool {
	answer, ok := self.answer(sidecarId)
	return ok && answer.receiving && self.device.clock.Now().Sub(answer.at) < self.device.enclaveSettings().UnreachableAfter
}

func (self *enclaveIndexerCheck) answer(sidecarId Id) (enclaveIndexerAnswer, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answer, ok := self.answers[sidecarId]
	return answer, ok
}

// The last answer of any incarnation of the enclave, the newest first.
func (self *enclaveIndexerCheck) lastAnswer(enclaveId Id) (enclaveIndexerAnswer, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	last, found := enclaveIndexerAnswer{}, false
	for _, answer := range self.answers {
		if answer.enclaveId == enclaveId && (!found || last.at.Before(answer.at)) {
			last, found = answer, true
		}
	}
	return last, found
}

// Keeps the answer, and those of the enclave's other incarnations that the log still holds.
func (self *enclaveIndexerCheck) keep(answer enclaveIndexerAnswer, incarnations []Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for sidecarId, held := range self.answers {
		if held.enclaveId != answer.enclaveId || !slices.Contains(incarnations, sidecarId) {
			delete(self.answers, sidecarId)
		}
	}
	self.answers[answer.sidecarId] = answer
}

// Asks the incarnation now (EnclaveIndexerVerification.Verify). A refusal wraps ErrEnclaveIndexerGrant.
func (self *enclaveIndexerCheck) verify(ctx context.Context, enclaveId Id, sidecarId Id) (EnclaveIndexerConsent, error) {
	none := EnclaveIndexerConsent{}
	refused := func(why string) (EnclaveIndexerConsent, error) {
		return none, fmt.Errorf("%w: %s", ErrEnclaveIndexerGrant, why)
	}
	if !self.admitted(enclaveId, sidecarId) {
		return refused("no Owner or Admin let this computer in as the network's indexer")
	}
	link := self.device.runningSubprotocol()
	if link == nil {
		return none, ErrEnclaveSettingsUnavailable
	}
	clientId, err := self.device.listenersHostClient(ctx, link, sidecarId)
	if err != nil {
		return none, err
	}
	if err := link.EnsureHello(ctx, clientId); err != nil {
		return none, err
	}
	verifier, err := self.device.EnclaveVerifier()
	if err != nil {
		return none, err
	}
	nonce, err := verifier.Nonce()
	if err != nil {
		return none, err
	}
	request, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.EnclaveEvidenceRequest{Nonce: nonce})
	if err != nil {
		return none, err
	}
	peer, ok := link.PeerIdentity(clientId)
	if !ok || peer == nil {
		return none, ErrEnclaveSettingsUnavailable
	}
	raw, err := link.Call(ctx, clientId, protocol.MessageType_EVIDENCE, request, nil)
	if err != nil {
		return none, err
	}
	after, ok := link.PeerIdentity(clientId)
	state, err := self.device.verifiedConfigState()
	if err != nil {
		return none, err
	}
	// the same computer before and after the answer, and still the one that was let in
	if !ok || !samePeerIdentity(peer, after) || peer.SidecarId != sidecarId || !self.admitted(enclaveId, sidecarId) ||
		!state.IdentityKeyMatches(sidecarId, peer.IdentityPublicKey) {
		return refused("another computer answered")
	}
	result := &protocol.EnclaveEvidenceResult{}
	if !enclaveReadCanonical(raw, result) {
		return refused("its answer can't be read")
	}
	provider, err := enclaveIndexerAnswerOf(result, state.NetworkId(), enclaveId, peer.IdentityPublicKey, self.device.enclaveSettings().Formats)
	if err != nil {
		return none, err
	}
	incarnations := []Id{sidecarId}
	if indexer, ok := state.EnclaveIndexer(self.device.clock.Now().UnixMilli(), 0, nil); ok && indexer.EnclaveId == enclaveId {
		incarnations = append(incarnations, indexer.Incarnations...)
	}
	self.keep(enclaveIndexerAnswer{enclaveId: enclaveId, sidecarId: sidecarId, provider: provider, receiving: result.MailReceiving,
		at: self.device.clock.Now()}, incarnations)
	return EnclaveIndexerConsent{EnclaveId: enclaveId, Provider: provider}, nil
}

// Whether the log holds sidecarId standing as an incarnation of the enclave, for the indexer's role.
func (self *enclaveIndexerCheck) admitted(enclaveId Id, sidecarId Id) bool {
	state, err := self.device.verifiedConfigState()
	if err != nil || state == nil || !state.AuthFeatureOn(AuthFeatureEnclaves) {
		return false
	}
	row, standing := state.standingSidecar(sidecarId, self.device.clock.Now().UnixMilli())
	admission, ok := ConfigRowEnclaveAdmission(row)
	return standing && ok && !admission.Agents && admission.EnclaveTagId == EnclaveIdTagAtom(enclaveId) &&
		!state.Suspended(sidecarId) && !state.Parked(sidecarId)
}

// Where the incarnation runs, by an answer that names this network's enclave as an indexer and the key of the peer that
// gave it. A broker's room is at the one seller whose rooms this build takes. An enclave in a person's own cloud is
// refused (the file's header).
func enclaveIndexerAnswerOf(result *protocol.EnclaveEvidenceResult, networkId Id, enclaveId Id, identity []byte, formats *EnclaveFormatSettings) (string, error) {
	refused := func(why string) (string, error) {
		return "", fmt.Errorf("%w: %s", ErrEnclaveIndexerGrant, why)
	}
	bootstrap, err := ParseEnclaveBootstrap(result.GetBootstrap(), formats)
	if err != nil {
		return refused("its answer names no enclave")
	}
	if !bytes.Equal(bootstrap.GetNetworkId(), networkId.Bytes()) || !bytes.Equal(bootstrap.GetEnclaveId(), enclaveId.Bytes()) ||
		bootstrap.GetRole() != protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER || result.GetHarnessServing() || result.GetCardsTakenOver() {
		return refused("it answers for another enclave or another role")
	}
	if bootstrap.GetCloud() != "" {
		return "", fmt.Errorf("%w: %w", ErrEnclaveIndexerGrant, ErrEnclaveUnattested)
	}
	key := bridge.SigningKeyHash(identity)
	if !enclaveRoomAnswer(result.GetAnswer(), false) || !bytes.Equal(result.GetAnswer().GetKeys().GetIdentityPublicKey(), key[:]) {
		return refused("its answer holds another computer's key")
	}
	return EnclaveProviderCathedral, nil
}

// What this device's member is told of the network's indexer enclave, nil for a network that has none. It asks nothing
// of the network: AskEnclaveIndexer does, and what that learned is in the next notice. The notice stands from the
// designation on, whether or not the enclave answers, and says who can read the mail either way.
func (self *Sidecar) EnclaveIndexerNotice(ctx context.Context) (*EnclaveIndexerNotice, error) {
	component, err := sidecarComputeComponent[enclaveMailboxComponent](self, enclaveMailboxComponentName)
	if err != nil {
		return nil, err
	}
	verification := component.current()
	if verification == nil {
		return nil, ErrEnclaveIndexerUnavailable
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	now, settings := self.clock.Now(), self.enclaveSettings()
	answer, answered := enclaveIndexerAnswer{}, false
	notice, err := state.IndexerNotice(now, settings, verification.Services, func(enclaveId Id) (string, string, error) {
		if component.check != nil {
			answer, answered = component.check.lastAnswer(enclaveId)
		}
		provider := answer.provider
		if !answered {
			// not asked yet: the one place where an enclave can receive mail today, with what is to be said of it
			provider = EnclaveProviderCathedral
		}
		return provider, self.enclaveDisclosureLine(provider), nil
	})
	if err != nil || notice == nil {
		return nil, err
	}
	memberOf := func(sidecarId Id) Id {
		memberId, _ := configRowMember(state.SidecarRow(sidecarId))
		return memberId
	}
	names, emails, ownId := self.deviceNames(), self.computeConfigMemberEmails(), Id{}
	if identity := self.currentIdentity(); identity != nil {
		ownId = memberOf(identity.SidecarId)
	}
	notice.SignerMemberId = memberOf(notice.SignerId)
	notice.SignerName, notice.SignerDevice = emails[notice.SignerMemberId], names[notice.SignerId]
	notice.Mine = ownId != (Id{}) && ownId == notice.SignerMemberId
	notice.Administrator = ownId != (Id{}) && configRoleAdmitsMembers(state.Member(ownId).GetRole())
	notice.SavedMail = self.enclaveSavedMail(ctx, notice.EnclaveId)
	if indexer, ok := state.EnclaveIndexer(now.UnixMilli(), settings.IndexerTeamReceptionDelay, verification.Receives); ok && indexer.HasRunning {
		notice.SidecarId = indexer.Running
		// the log lets it listen and its time has come, and it told this device itself that the mail edge has it
		acl, err := state.Acl()
		notice.Receiving = indexer.Receiving && err == nil && acl.mayReceive(AclSidecarSubject(indexer.Running), AclScope{}, now).Allowed &&
			verification.Receives(indexer.Running)
		if signers := state.SidecarRow(indexer.Running).GetAdmissionSigners(); len(signers) != 0 {
			if starterId, err := IdFromBytes(signers[0]); err == nil {
				notice.StarterId, notice.StarterMemberId = starterId, memberOf(starterId)
			}
			// let in after the enclave was made the indexer: another computer than the first
			if indexer.At < state.SidecarRow(indexer.Running).GetAdmittedAt() && notice.Administrator {
				notice.Restarted, notice.StarterDevice = true, names[notice.StarterId]
			}
		}
	}
	if answered && answer.sidecarId == notice.SidecarId {
		notice.Answered = answer.at
	}
	return notice, ctx.Err()
}

// Whether this member's own settings let the enclave read their saved mail, "" where they can't be read now.
func (self *Sidecar) enclaveSavedMail(ctx context.Context, enclaveId Id) string {
	config, err := self.MemberHarnessConfig()
	if err != nil {
		return ""
	}
	read, err := config.Read(ctx)
	if err != nil || read.Gap != "" {
		return ""
	}
	raw, ok := read.Key("compute", "indexer_grant")
	held := EnclaveIndexerConsent{}
	if ok && json.Unmarshal(raw, &held) != nil {
		return ""
	}
	if ok && held.EnclaveId == enclaveId {
		return EnclaveSavedMailShared
	}
	return EnclaveSavedMailNotShared
}

// The provider's own line, or the sentence that matters most of it where the line can't be read.
func (self *Sidecar) enclaveDisclosureLine(provider string) string {
	if registry, err := self.ComputeDisclosureRegistry(); err == nil {
		if line, err := registry.Line(string(ComputeDisclosureFamilyEnclave)+":"+provider, ""); err == nil && line != "" {
			return line
		}
	}
	return enclaveIndexerCathedralMailWarning
}

// Asks each incarnation of the network's indexer enclave whether it is the one that was let in. Nil where one answered as
// that, or the network has none.
func (self *Sidecar) AskEnclaveIndexer(ctx context.Context) error {
	component, err := sidecarComputeComponent[enclaveMailboxComponent](self, enclaveMailboxComponentName)
	if err != nil {
		return err
	}
	verification := component.current()
	if verification == nil {
		return ErrEnclaveIndexerUnavailable
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return err
	}
	indexer, ok := state.EnclaveIndexer(self.clock.Now().UnixMilli(), 0, nil)
	if !ok {
		return nil
	}
	failed := error(ErrEnclaveSettingsUnavailable)
	answered := false
	for _, sidecarId := range indexer.Incarnations {
		if _, err := verification.Verify(ctx, indexer.EnclaveId, sidecarId); err != nil {
			failed = err
		} else {
			answered = true
		}
	}
	if answered {
		return nil
	}
	return failed
}
