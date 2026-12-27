// sidecarAct (CORE-M2-02, D-CORE-13, D-CORE-20, D-TEAM-32, C-02): every act that signs §7.9 or §8.8 statements runs
// through one runner, which owns the order and the rule and nothing of the rule's content:
//
//	build     every statement of the act first, each with its StatementHeader (network, the verified pin, a fresh
//	          16-byte nonce, a not_after inside §7.9's 7 days); Add lets another track join statements to an act, and
//	          AddStaleRevocations puts §7.10's stale revocations first (identity_act_stale.go)
//	presence  if the log says any statement is covered (SidecarAuthority.PresenceRequired, never the caller), one check
//	          over the act's countersigned bytes, PresenceActBytes(signer, m, RFC 9162's root over each statement's
//	          signed bytes); evidence that does not verify against a live key of this sidecar's signs nothing
//	for api   a statement that api alone takes joins the act last (addMemberAct), so one check confirms it with the log's
//	          own; the caller sends it before it files the rest
//	unlock    where the log asks for none and the act lets in a device, what the caller on a computer asks the person
//	          (identity_device_unlock.go)
//	sign      each statement by the identity key (Sidecar.Sign), the countersignature riding each with its own
//	          inclusion path
//	remove    on Community, each SidecarRevoke but unpaired and each MemberRevoke kept as pending-remove/<id> before the
//	          statements are, and posted to api's remove-client {signed} once they are kept, ahead of every config post
//	          (identity_remove_api.go); Pro and Team keep none
//	keep      every signed statement in keychain.ur's pending records (identity_pending.go) before any is posted
//	post      each to POST /network/config/delta in act order, testHookBarrier around each, a stale revocation re-checked
//	          first; a statement whose answer is lost stays pending with the rest of its act, and PostPendingStatements
//	          retries the same bytes in the same order until its not_after
//
// The check is the caller's function value: the daemon's presence prompt, §16's, or an app's SidecarPresenceSigner.
// A remote-mode app's takes two calls (CORE-M8-03): the daemon holds the act through Run's context (sidecarActHold)
// once it is built, the first call answering its countersigned bytes and the second bringing the evidence, which
// Countersign verifies. A sidecar with no live key signs on the person's confirmation alone, which the origin carries,
// and a recovery key's statements are not this runner's.
//
// Mode grants nothing (D-CORE-13): an act whose origin is not a person's confirmation, MCP's, a hook's or an
// unconfirmed control call's, signs only §5.8's own-resource filings, a closed list of types (sidecarOwnResourceTypes),
// and an outward one of those only after §5.4's gate (sidecar_gate.go) passed it; and the RepoCreate of an agents or an
// agent repo, which registering an agent makes unasked (sidecarAgentRepoCreate), or of a Team's directory or team record,
// in the act of the device that files them (sidecarTeamRepoCreate). SidecarActStanding, which
// no call carries, signs one type more (identity_act_standing.go).
//
// On every leg: root Id, no connect type. An act is used by one goroutine; Run once.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Who asked for an act, and whether a person confirmed it.
type SidecarActOrigin int

const (
	// A person confirmed it: a ur command on /dev/tty, an app's UI, or a remote-mode app's control call its host
	// confirmed (§5.8).
	SidecarActConfirmed SidecarActOrigin = iota + 1
	// An MCP session's tool call.
	SidecarActMcp
	// A harness hook's event.
	SidecarActHook
	// A control-mode call no person confirmed.
	SidecarActUnconfirmed
	// No one's call: this device's own filing of what a person said before, whose content the log's rows give
	// (identity_act_standing.go).
	SidecarActStanding
)

// The check an act runs when the log covers it: given the act's countersigned bytes, the presence key's evidence over
// them (§16.6's countersign profile), or an error when the person refused or the key failed.
type SidecarPresenceCheck func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error)

// check as the request ctx carries asks it, nil for none: the person's time, which has an end of its own
// (Ingest.PresencePromptTimeout), stands outside that request's bound (§5.8; QD-518). Counted within it, a person who
// takes longer than the bound is told that the request timed out while the prompt stands, and answering it signs the act
// all the same.
func presenceCheckWithin(ctx context.Context, check SidecarPresenceCheck) SidecarPresenceCheck {
	if check == nil {
		return nil
	}
	return func(countersignedBytes []byte) (*bridge.WebAuthnEvidence, error) {
		defer pauseRequest(ctx)()
		return check(countersignedBytes)
	}
}

// What a caller holds an act at, carried by the context Run takes (withSidecarActHold), for a remote-mode app's two
// calls (§5.8; daemon_approvals.go, CORE-M8-03): once the act's statements are built and its countersigned bytes known,
// and before any check or signature, Run hands the hold those bytes and whether the log covers them, then goes on with
// what it answers, in place of the check: the evidence a covered act verifies as Countersign does, and nothing for an
// act the log does not cover. An error signs nothing, and so does a covered act's missing or failing evidence. The
// first call answers the bytes and the act waits here, unsigned, for the second, whether or not the log covers it.
type sidecarActHold func(countersignedBytes []byte, presence bool) (*bridge.WebAuthnEvidence, error)

// The context key of an act's hold.
type sidecarActHoldKey struct{}

// The context key of an act that waits for the storage's device.
type sidecarActWaitsKey struct{}

// ctx, with every act Run under it kept where the device that holds the network's log is offline, as a revocation is, and
// posted once it is back: for an act that only takes something away, and whose rest was done already.
func withSidecarActWaits(ctx context.Context) context.Context {
	return context.WithValue(ctx, sidecarActWaitsKey{}, true)
}

// ctx, with every act Run under it held at hold.
func withSidecarActHold(ctx context.Context, hold sidecarActHold) context.Context {
	return context.WithValue(ctx, sidecarActHoldKey{}, hold)
}

var (
	// The act's origin is not a person's confirmation, and a statement is not an own-resource filing (D-CORE-13).
	ErrSidecarActMode = errors.New("this statement needs the person's confirmation on /dev/tty or in an app, never MCP, a hook or an unconfirmed call")
	// The log covers the act and no check passed: it failed, was refused, or sent no evidence verifying against a live
	// presence key of this sidecar's. Nothing was signed (REVOKE_CANCELLED).
	ErrSidecarActPresence = errors.New("the presence check failed, was refused or did not verify")
	// No verified config state is installed, so no statement can carry a pin or be judged.
	ErrSidecarActNoAuthority = errors.New("no verified config state")
	// api or a verifier refused a statement at the tip, or none landed by its not_after (REVOKE_REFUSED).
	ErrSidecarActRefused = errors.New("api refused the statement")
	// An act with no statement, or one run twice.
	ErrSidecarActState = errors.New("the act has no statement, or has run")
	// The act signed and kept its statements, and a post's answer was lost or api was unavailable: they stay pending
	// and go again on their own with the same bytes (retryPendingStatements). The decision is made; nothing is to be signed again.
	ErrSidecarActPending = errors.New("the statements are signed and pending: their post goes again")
)

// §5.8's own-resource filings, signed from any mode: a GrantActivate of this sidecar's own approved request, a
// GrantRevoke of a grant whose subject it is, the ApprovalDelivery of an answer it signed on its person's word, its own
// BridgeAddress for its first map, and the BridgeRoute, BridgeMap and BridgeWithdraw of its own rules. Closed: a type joins only with the design's change. Whether the resource is this
// sidecar's own is the statement's verifier's rule (§8.8, §17), which refuses another's.
var sidecarOwnResourceTypes = map[bridge.SignedType]bool{
	bridge.SignedType_SIGNED_GRANT_ACTIVATE:    true,
	bridge.SignedType_SIGNED_GRANT_REVOKE:      true,
	bridge.SignedType_SIGNED_APPROVAL_DELIVERY: true,
	bridge.SignedType_SIGNED_BRIDGE_ADDRESS:    true,
	bridge.SignedType_SIGNED_BRIDGE_ROUTE:      true,
	bridge.SignedType_SIGNED_BRIDGE_MAP:        true,
	bridge.SignedType_SIGNED_BRIDGE_WITHDRAW:   true,
}

// Whether statement is the RepoCreate that registering an agent makes on any device, with nobody asked: the member's
// agents repo, or an agent's own (DESIGN-COMPUTE §20.4, §20.5). The verifiers give either to the signer's own member, so
// it hands nobody a right; every other kind of repo, and an inbox of any role, waits for the person.
func sidecarAgentRepoCreate(signedType bridge.SignedType, statement proto.Message) bool {
	create, ok := statement.(*protocol.RepoCreate)
	return ok && signedType == bridge.SignedType_SIGNED_REPO_CREATE && create.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE &&
		(create.GetKind() == protocol.RepoKind_REPO_KIND_AGENTS || create.GetKind() == protocol.RepoKind_REPO_KIND_AGENT)
}

// Whether statement is the RepoCreate of a Team's directory or team record, which a config writer's device files with
// nobody asked (§7.5, §8.8; owner decision 303; team_repos.go). Only that device's own act may sign it so (teamRepo): one a
// tool, a hook or an unconfirmed control call begins signs neither.
func sidecarTeamRepoCreate(signedType bridge.SignedType, statement proto.Message) bool {
	create, ok := statement.(*protocol.RepoCreate)
	return ok && signedType == bridge.SignedType_SIGNED_REPO_CREATE && create.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE &&
		(create.GetKind() == protocol.RepoKind_REPO_KIND_DIRECTORY || create.GetKind() == protocol.RepoKind_REPO_KIND_TEAM_RECORD)
}

// Whether statement makes the device sidecarId, itself, an admin of a repo: what a member's consented device files of its
// member's mailbox once it holds the mailbox's key (§15.7, mail_component.go), and what a device files of a merged repo
// that lost its last repo admin, to sign for what was moved in there (§11.13.1's vouch row, sidecar_moved_again.go), both
// with nobody asked. Only that device's own act may sign it so (mailboxAdmin, movedAdmin). The verifiers take it for an
// owner-bound repo from its owner's consented device alone, which reads the repo already, and elsewhere from a repo admin
// or a config writer, so it hands nobody else a right.
func sidecarMailboxAdminAdd(signedType bridge.SignedType, statement proto.Message, sidecarId Id) bool {
	admin, ok := statement.(*protocol.RepoAdmin)
	return ok && signedType == bridge.SignedType_SIGNED_REPO_ADMIN && admin.GetChange() == protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD &&
		bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes())
}

// Whether statement is the RepoCreate of a general repo, which a device that a store left files on its own island for the
// changes it held waiting (DESIGN 11.13.1's move row). Only that filing's own act may sign it so (leftRepo).
func sidecarLeftRepoCreate(signedType bridge.SignedType, statement proto.Message) bool {
	create, ok := statement.(*protocol.RepoCreate)
	return ok && signedType == bridge.SignedType_SIGNED_REPO_CREATE && create.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE &&
		create.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL
}

// What an act runs on: its tunables.
type sidecarActSettings struct {
	// How long a statement may wait to land: its StatementHeader's not_after, at most §7.9's 7 days.
	statementTimeout time.Duration
}

// One statement of an act.
type sidecarActStatement struct {
	signedType bridge.SignedType
	purpose    string
	// the statement's bytes with its header, as they are signed
	body []byte
	// the header's not_after, ms since the epoch
	notAfterMs int64
	// set on §7.10's stale revocations, which each post and retry re-checks (identity_act_stale.go)
	stale *sidecarStaleRevocation
	// whether a device stopped at a fork signs it (signedAtFork)
	atFork bool
	// api takes it in a request of its own, and the log never: it is signed with the act, and neither kept nor posted
	// (identity_member_act.go)
	forApi bool
}

// One act. Construct with Sidecar.newAct.
type sidecarAct struct {
	sidecar   *Sidecar
	authority SidecarAuthority
	origin    SidecarActOrigin
	identity  *SidecarIdentity
	// the verified pin every statement's header carries
	at         *bridge.AuthPin
	random     io.Reader
	statements []*sidecarActStatement
	// The device's own filing of its Team's directory or team record, the one act that signs those unasked.
	teamRepo bool
	// The device's own filing of itself as an admin of its member's mailbox, the one act that signs that unasked.
	mailboxAdmin bool
	// The device's own filing of itself as an admin of a merged repo that has none left.
	movedAdmin bool
	// The device's own filing of a repo on its island for the changes a store that left it did not take.
	leftRepo bool
	// Set by a browser admission; its second statement depends on the first becoming verified config state.
	browserTarget *Id
	// set by CountersignedBytes and Countersign
	countersigned []byte
	presence      bool
	// the person's key confirms the act though the log asks none of it, which it then carries as it carries one the log
	// asks for; never the other way round
	keyed bool
	// what a browser's sheet says of the act beside its statements' own lines
	adds []*ApprovalLine
	// Asked once the presence check or the hold has answered, right before anything is signed: a person may take minutes
	// over either, the log moves on meanwhile, and what they confirmed may no longer hold. Its error signs nothing. Nil
	// where the act means the same wherever the log stands.
	ready func() error
	// how long its statements last, 0 for StatementTimeout
	lifetime time.Duration
	// what the person said may be lost for good with it, which the sheet that asks for a browser's key names again
	losses   []*InboxKeys
	evidence *bridge.WebAuthnEvidence
	ran      bool
	// each statement's Signed bytes once Run signed them, in act order
	signed [][]byte
	// api refused one of the act's removals, so its device's app stays signed in (identity_remove_api.go)
	stillSignedIn bool
}

// A new act of origin's, at the installed authority's pin. ErrSidecarActNoAuthority with none installed and
// ErrSidecarNoIdentity before enrollment.
func (self *Sidecar) newAct(origin SidecarActOrigin) (*sidecarAct, error) {
	authority := self.authority()
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	pin := authority.Pin()
	if pin == nil {
		return nil, ErrSidecarActNoAuthority
	}
	return &sidecarAct{
		sidecar:   self,
		authority: authority,
		origin:    origin,
		identity:  identity,
		at:        &bridge.AuthPin{Version: pin.GetVersion(), Chain: bytes.Clone(pin.GetChain())},
		random:    rand.Reader,
	}, nil
}

// Adds statement, a §7.9 or §8.8 message whose field 1 is its StatementHeader, which Add sets: this network, the act's
// pin, a fresh nonce and a not_after StatementTimeout from now. Refuses a type the identity key does not sign under a
// statement purpose, and, unless the origin is a person's confirmation, any but an own-resource filing, the RepoCreate
// of an agent's registration, or in the device's own filing that of its Team's directory or team record, of a repo its
// island starts with, or its RepoAdmin of its member's mailbox.
func (self *sidecarAct) Add(signedType bridge.SignedType, statement proto.Message) error {
	return self.AddSealed(signedType, statement, nil)
}

// Add, with seal run on the statement once its StatementHeader is set and before it is encoded, nil for none: what a
// statement with a sealed field needs, since the seal binds the header's network and nonce
// (plan-TEAM-sealed-field-format), as IndexerSet's services (TEAM-M2-18). §17.8's log statements sign under purpose
// bridge: those beyond the own-resource filings, a BridgeEgress or a BridgeAlias, only on a person's confirmation; a
// BridgeBlock rides a head and carries no StatementHeader, so it is no act's.
func (self *sidecarAct) AddSealed(signedType bridge.SignedType, statement proto.Message, seal func(header *bridge.StatementHeader, statement proto.Message) error) error {
	if self.ran {
		return ErrSidecarActState
	}
	purpose, ok := sidecarIdentitySignedPurpose(signedType)
	if !ok || (purpose != bridge.SignedPurposeAuthority && purpose != bridge.SignedPurposeAcl && purpose != bridge.SignedPurposeBridge && !sidecarOwnResourceTypes[signedType]) {
		return fmt.Errorf("%w: type %#x is no statement this act signs", ErrSidecarSignRefused, int32(signedType))
	}
	if self.origin != SidecarActConfirmed && !sidecarOwnResourceTypes[signedType] && !self.standingFiles(signedType) && !sidecarAgentRepoCreate(signedType, statement) &&
		!(self.teamRepo && sidecarTeamRepoCreate(signedType, statement)) && !(self.leftRepo && sidecarLeftRepoCreate(signedType, statement)) &&
		!((self.mailboxAdmin || self.movedAdmin) && sidecarMailboxAdminAdd(signedType, statement, self.identity.SidecarId)) {
		return ErrSidecarActMode
	}
	atFork := self.signedAtFork(signedType, statement)
	if err := self.checkStop(signedType, atFork); err != nil {
		return err
	}
	headerField := statement.ProtoReflect().Descriptor().Fields().ByNumber(1)
	if headerField == nil || headerField.Kind() != protoreflect.MessageKind ||
		headerField.Message().FullName() != (&bridge.StatementHeader{}).ProtoReflect().Descriptor().FullName() {
		return fmt.Errorf("%w: the statement carries no StatementHeader", ErrSidecarSignRefused)
	}
	nonce := make([]byte, configNonceByteCount)
	if _, err := io.ReadFull(self.random, nonce); err != nil {
		return fmt.Errorf("no randomness for a nonce: %w", err)
	}
	notAfterMs := self.notAfterMs()
	header := &bridge.StatementHeader{
		NetworkId:  self.identity.NetworkId.Bytes(),
		At:         &bridge.AuthPin{Version: self.at.GetVersion(), Chain: bytes.Clone(self.at.GetChain())},
		Nonce:      nonce,
		NotAfterMs: notAfterMs,
	}
	withHeader := proto.Clone(statement)
	withHeader.ProtoReflect().Set(headerField, protoreflect.ValueOfMessage(header.ProtoReflect()))
	if seal != nil {
		if err := seal(header, withHeader); err != nil {
			return err
		}
	}
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(withHeader)
	if err != nil {
		return err
	}
	self.statements = append(self.statements, &sidecarActStatement{
		signedType: signedType,
		purpose:    purpose,
		body:       body,
		notAfterMs: notAfterMs,
		atFork:     atFork,
	})
	self.countersigned = nil
	self.evidence = nil
	return nil
}

// Adds statement as §7.9's several row asks at the act's state: on its own where one counted signer suffices, else
// inside an AuthorityProposal this sidecar signs as its first counted signer, which cosigns then complete
// (SidecarProposalAuthority.ProposalRequired, the log's answer, never the caller's). seal, nil for none, runs on the
// statement once its own header is set, as AddSealed's does. Answers whether it went as a proposal, whose proposal_id
// proposalId then gives. An authority that cannot say takes the statement on its own, which verifiers refuse where
// k > 1 asks for a proposal, so nothing takes effect.
func (self *sidecarAct) addCounted(signedType bridge.SignedType, statement proto.Message, seal func(header *bridge.StatementHeader, statement proto.Message) error) (bool, error) {
	if self.ran {
		return false, ErrSidecarActState
	}
	proposal := false
	if proposals, ok := self.authority.(SidecarProposalAuthority); ok {
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(statement)
		if err != nil {
			return false, err
		}
		proposal = proposals.ProposalRequired(&SidecarStatement{SignerId: self.identity.SidecarId, Type: signedType, Body: body})
	}
	if !proposal {
		return false, self.AddSealed(signedType, statement, seal)
	}
	return true, self.addProposal(signedType, statement, seal)
}

// Adds statement inside an AuthorityProposal this sidecar signs as its proposer, the statement under a StatementHeader
// of its own set here as Add sets one, whichever kind the log then fixes for it: where addCounted found the log asks
// for one, or where the caller knows the statement goes as a proposal, as an agents' enclave's admission does with
// self_admit off (PROPOSAL_KIND_ENCLAVE). Only on a person's confirmation. seal, nil for none, runs as AddSealed's does.
func (self *sidecarAct) addProposal(signedType bridge.SignedType, statement proto.Message, seal func(header *bridge.StatementHeader, statement proto.Message) error) error {
	if self.ran {
		return ErrSidecarActState
	}
	if self.origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	headerField := statement.ProtoReflect().Descriptor().Fields().ByNumber(1)
	if headerField == nil || headerField.Message() == nil ||
		headerField.Message().FullName() != (&bridge.StatementHeader{}).ProtoReflect().Descriptor().FullName() {
		return fmt.Errorf("%w: the statement carries no StatementHeader", ErrSidecarSignRefused)
	}
	nonce := make([]byte, configNonceByteCount)
	if _, err := io.ReadFull(self.random, nonce); err != nil {
		return fmt.Errorf("no randomness for a nonce: %w", err)
	}
	header := &bridge.StatementHeader{
		NetworkId:  self.identity.NetworkId.Bytes(),
		At:         &bridge.AuthPin{Version: self.at.GetVersion(), Chain: bytes.Clone(self.at.GetChain())},
		Nonce:      nonce,
		NotAfterMs: self.notAfterMs(),
	}
	withHeader := proto.Clone(statement)
	withHeader.ProtoReflect().Set(headerField, protoreflect.ValueOfMessage(header.ProtoReflect()))
	if seal != nil {
		if err := seal(header, withHeader); err != nil {
			return err
		}
	}
	proposedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(withHeader)
	if err != nil {
		return err
	}
	return self.Add(bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, &protocol.AuthorityProposal{
		StatementType: uint32(signedType),
		Statement:     proposedBytes,
	})
}

// §7.9's proposal_id of the act's statement at index, an AuthorityProposal: the id cosigns and vetoes name
// (config_records.go's ProposalId, over the signed purpose, type and body). Nil for any other statement.
func (self *sidecarAct) proposalId(index int) []byte {
	if index < 0 || len(self.statements) <= index || self.statements[index].signedType != bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		return nil
	}
	return self.statementId(index)
}

// The id the log knows the act's statement at index by, a proposal's proposal_id among them.
func (self *sidecarAct) statementId(index int) []byte {
	statement := self.statements[index]
	statementId := bridge.SignedBytesSha256(statement.purpose, statement.signedType, statement.body)
	return statementId[:]
}

// A statement's expiry uses the sequencer's clock. Its HTTP Date was reached by the time the response arrived,
// so a device whose clock runs fast reads it no later than it is, until that clock is set again.
func (self *Sidecar) statementTime() time.Time {
	if self.sidecarApi != nil {
		return self.sidecarApi.statementTime()
	}
	return self.clock.Now()
}

// Whether statementTime is the sequencer's time by now: before api's first answer it is what this device's clock shows,
// which may be ahead or behind by any time.
func (self *Sidecar) statementClockRead() bool {
	return self.sidecarApi == nil || self.sidecarApi.clockRead()
}

// The clock of a network's key client and its reader key's upkeep: this device's waits, and the time
// its statements are dated by. A key delivery dated by a clock ten minutes fast stands at gkm, which takes one delivery
// for a recipient, and the recipient judges none before its time has come (§10.9): a device admitted beside that one
// would wait those minutes for its first key.
func (self *Sidecar) statementClock() Clock {
	return &sidecarStatementClock{Clock: self.clock, sidecar: self}
}

// The device's clock, moved to the time its statements carry.
type sidecarStatementClock struct {
	Clock
	sidecar *Sidecar
}

// The time a statement signed now carries.
func (self *sidecarStatementClock) Now() time.Time {
	return self.sidecar.statementTime()
}

// See ClockAt: a wait for a time of this clock is one on the device's, for what that shows then.
func (self *sidecarStatementClock) AfterAt(at time.Time) <-chan time.Time {
	return ClockAfterAt(self.Clock, self.deviceTime(at))
}

// Calls function when statements carry at, set on the device's clock at the time that stands for it.
func (self *sidecarStatementClock) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	return ClockAfterFuncAt(self.Clock, self.deviceTime(at), function)
}

// What the device's clock shows when this one shows at.
func (self *sidecarStatementClock) deviceTime(at time.Time) time.Time {
	if self.sidecar.sidecarApi == nil {
		return at
	}
	return at.Add(-self.sidecar.sidecarApi.statementOffset())
}

// Adds the configured timeout to the statement clock, limiting the timeout to the verifier's maximum lifetime less
// StatementClockMargin, which a clock set forward since the sequencer's last answer uses up.
func (self *Sidecar) statementNotAfterMs() int64 {
	maxTimeout := time.Duration(configStatementMaxLifetimeMs)*time.Millisecond - max(0, self.settings.StatementClockMargin)
	timeout := min(self.settings.statementTimeout(), maxTimeout)
	return self.statementTime().Add(timeout).UnixMilli()
}

// Uses the sidecar's expiry policy for each statement header the act prepares.
func (self *sidecarAct) notAfterMs() int64 {
	notAfterMs := self.sidecar.statementNotAfterMs()
	if 0 < self.lifetime {
		notAfterMs = min(notAfterMs, self.sidecar.statementTime().Add(self.lifetime).UnixMilli())
	}
	return notAfterMs
}

// The statement digests in act order, which an act's tree hashes.
func (self *sidecarAct) digests() [][sha256.Size]byte {
	digests := make([][sha256.Size]byte, 0, len(self.statements))
	for _, statement := range self.statements {
		digests = append(digests, bridge.SignedBytesSha256(statement.purpose, statement.signedType, statement.body))
	}
	return digests
}

// The act's countersigned bytes, and whether the log requires a presence check over them: true when §7.9's presence
// row covers any of its statements as this sidecar signs them (SidecarAuthority.PresenceRequired), read here, never
// from a caller, or the act is keyed. A remote-mode app's first call (CORE-M8-03).
func (self *sidecarAct) CountersignedBytes() ([]byte, bool, error) {
	if len(self.statements) == 0 || self.ran {
		return nil, false, ErrSidecarActState
	}
	presence := self.keyed
	for _, statement := range self.statements {
		if self.authority.PresenceRequired(&SidecarStatement{SignerId: self.identity.SidecarId, Type: statement.signedType, Body: statement.body}) {
			presence = true
		}
	}
	root, err := bridge.PresenceActRoot(self.digests())
	if err != nil {
		return nil, false, err
	}
	self.countersigned = bridge.PresenceActBytes(self.identity.SidecarId.Bytes(), uint32(len(self.statements)), root)
	self.presence = presence
	return bytes.Clone(self.countersigned), presence, nil
}

// What the act does, for a browser's sheet: nil, so that nobody is asked, where its statements can't be said.
func (self *sidecarAct) facts() []*ApprovalLine {
	lines := self.sidecar.signedActFacts(self.statements)
	if lines == nil {
		return nil
	}
	return append(lines, self.adds...)
}

// The countersignature statement i carries: evidence with its act fields set.
func (self *sidecarAct) countersignatureAt(evidence *bridge.WebAuthnEvidence, index int) (*bridge.WebAuthnEvidence, error) {
	path, err := bridge.PresenceActPath(self.digests(), uint32(index))
	if err != nil {
		return nil, err
	}
	countersignature := proto.Clone(evidence).(*bridge.WebAuthnEvidence)
	countersignature.ActSize = uint32(len(self.statements))
	countersignature.ActIndex = uint32(index)
	countersignature.ActPath = path
	return countersignature, nil
}

// Whether the network's log says that the sidecar runs in a browser (Browsers, §7.9). False where nothing says so.
func authorityBrowser(authority SidecarAuthority, sidecarId Id) bool {
	if authority == nil {
		return false
	}
	own := authority.Admission(sidecarId)
	return own != nil && own.Row.GetCapabilities()&configCapabilityBrowser != 0
}

// Takes evidence over the countersigned bytes CountersignedBytes answered, verifying it for every statement against
// the live presence key its key_id names (VerifyPresenceCountersignature), as api and every member device will. A
// remote-mode app's second call (CORE-M8-03). ErrSidecarActPresence when it does not verify.
func (self *sidecarAct) Countersign(evidence *bridge.WebAuthnEvidence) error {
	if self.countersigned == nil || self.ran {
		return ErrSidecarActState
	}
	if evidence == nil || len(evidence.GetKeyId()) == 0 {
		return ErrSidecarActPresence
	}
	var key *bridge.KeyRow
	for _, liveKey := range self.authority.LiveKeys(self.identity.SidecarId) {
		if bytes.Equal(liveKey.GetKeyId(), evidence.GetKeyId()) {
			key = liveKey
		}
	}
	if key == nil {
		return fmt.Errorf("%w: no live presence key of this sidecar's has that key_id", ErrSidecarActPresence)
	}
	isBrowser := authorityBrowser(self.authority, self.identity.SidecarId)
	for index, statement := range self.statements {
		countersignature, err := self.countersignatureAt(evidence, index)
		if err != nil {
			return err
		}
		signed := &bridge.Signed{
			Body:     statement.body,
			SignerId: self.identity.SidecarId.Bytes(),
			Type:     uint32(statement.signedType),
			Webauthn: countersignature,
		}
		if err := verifyPresenceCountersignatureOf(isBrowser, signed, statement.purpose, key); err != nil {
			return fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
		}
	}
	self.evidence = proto.Clone(evidence).(*bridge.WebAuthnEvidence)
	return nil
}

// One statement as a presence decision is signed (§16.6's presence channel; D-MCP-43; owner decision 821's answer 2):
// the identity key's double signature over body as signedType under purpose (Sign), with the countersignature beside
// it of a presence key over the act of that one statement, act_size 1, index 0 and no path, so no presence key signs
// anything alone. check is asked once over the act's countersigned bytes, PresenceActBytes(this sidecar, 1, the
// statement's leaf), before anything is signed; key resolves the evidence's key_id to the presence key the caller
// takes, nil for none, and the countersignature must verify under that row (VerifyPresenceCountersignature) before the
// identity key signs (presenceCountersignature). A check that fails or is refused, or evidence that names no key the
// caller takes or does not verify, signs nothing: ErrSidecarActPresence. The act is the statement's own and goes
// through no runner: the caller files the Signed where its kind goes (record_approval_decide.go), and §7.9's presence
// row covers no approval. facts says what the statement does, for a browser's sheet (harness_save_facts.go).
func (self *Sidecar) signPresenceCountersigned(
	purpose string,
	signedType bridge.SignedType,
	body []byte,
	check SidecarPresenceCheck,
	key func(keyId []byte) *bridge.KeyRow,
	facts []*ApprovalLine,
) (*bridge.Signed, error) {
	countersignature, err := self.presenceCountersignature(purpose, signedType, body, check, key, facts)
	if err != nil {
		return nil, err
	}
	signed, err := self.signIdentityStatement(purpose, signedType, body, nil, true)
	if err != nil {
		return nil, err
	}
	signed.Webauthn = countersignature
	return signed, nil
}

// signPresenceCountersigned's first half, which signs nothing by the identity key: check asked once, and its evidence
// verified as the countersignature of body's act of one. A local check that files nothing ends here (harness_save.go).
func (self *Sidecar) presenceCountersignature(
	purpose string,
	signedType bridge.SignedType,
	body []byte,
	check SidecarPresenceCheck,
	key func(keyId []byte) *bridge.KeyRow,
	facts []*ApprovalLine,
) (*bridge.WebAuthnEvidence, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, ErrSidecarNoIdentity
	}
	if check == nil || key == nil {
		return nil, fmt.Errorf("%w: no presence check", ErrSidecarActPresence)
	}
	root, err := bridge.PresenceActRoot([][sha256.Size]byte{bridge.SignedBytesSha256(purpose, signedType, body)})
	if err != nil {
		return nil, err
	}
	asked := bridge.PresenceActBytes(identity.SidecarId.Bytes(), 1, root)
	defer self.presenceSigns.note(asked, func() []*ApprovalLine { return facts }, presenceActSignOf(purpose, signedType, body))()
	evidence, err := check(asked)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
	}
	if evidence == nil || len(evidence.GetKeyId()) == 0 || len(evidence.GetSignature()) == 0 {
		return nil, fmt.Errorf("%w: no evidence", ErrSidecarActPresence)
	}
	row := key(evidence.GetKeyId())
	if row == nil {
		return nil, fmt.Errorf("%w: no presence key this act takes has that key_id", ErrSidecarActPresence)
	}
	countersignature := proto.Clone(evidence).(*bridge.WebAuthnEvidence)
	countersignature.ActSize = 1
	countersignature.ActIndex = 0
	countersignature.ActPath = nil
	countersigned := &bridge.Signed{
		Body:     body,
		SignerId: identity.SidecarId.Bytes(),
		Type:     uint32(signedType),
		Webauthn: countersignature,
	}
	if err := verifyPresenceCountersignatureOf(authorityBrowser(self.authority(), identity.SidecarId), countersigned, purpose, row); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
	}
	return countersignature, nil
}

// Runs the act: the presence check where the log requires one, check being called with the countersigned bytes unless
// Countersign already took evidence; then signs every statement, keeps each in the pending records with its place in
// the act, and posts each in act order, re-checking a stale revocation first (identity_act_stale.go). Answers each
// statement's entry (n, A_n), in act order, nil for a stale revocation dropped unposted. A failed, refused or
// non-verifying check signs nothing (ErrSidecarActPresence); an act needing presence with no check is the same. A
// statement api refuses is dropped (ErrSidecarActRefused); one whose answer is lost stays pending with the rest of its
// act, ErrSidecarActPending, and PostPendingStatements retries the same bytes in the same order.
func (self *sidecarAct) Run(ctx context.Context, check SidecarPresenceCheck) ([]*bridge.AuthPin, error) {
	signedStatements, err := self.sign(ctx, check)
	if err != nil {
		return nil, err
	}
	return self.file(ctx, signedStatements)
}

// A held act (§7.9's pair row): its statements signed, after the presence check where the log covers them, and kept
// in memory alone, neither in the pending records nor posted, until File. Dropping it, or a kill, leaves nothing: no
// record, no post, no entry.
type sidecarHeldAct struct {
	act              *sidecarAct
	signedStatements []*sidecarPendingStatement
	filed            bool
}

// Runs the act's check and signs its statements as Run does, but keeps them in memory alone: the answer files them on
// demand. ErrSidecarActPresence and every other error of Run's signing half sign nothing.
func (self *sidecarAct) Hold(ctx context.Context, check SidecarPresenceCheck) (*sidecarHeldAct, error) {
	signedStatements, err := self.sign(ctx, check)
	if err != nil {
		return nil, err
	}
	return &sidecarHeldAct{act: self, signedStatements: signedStatements}, nil
}

// Files a held act's statements as Run's second half does: kept in the pending records, then posted in act order.
// ErrSidecarActState once filed.
func (self *sidecarHeldAct) File(ctx context.Context) ([]*bridge.AuthPin, error) {
	if self == nil || self.filed {
		return nil, ErrSidecarActState
	}
	if err := self.act.checkStops(); err != nil {
		return nil, err
	}
	self.filed = true
	return self.act.file(ctx, self.signedStatements)
}

// The held statements' Signed bytes, in act order. Copies.
func (self *sidecarHeldAct) Signed() [][]byte {
	return self.act.Signed()
}

// A Go app's call files what is this device's own and nothing else, whatever origin the act was made with.
func (self *sidecarAct) programMaySign(ctx context.Context) error {
	if !SidecarProgramCalls(ctx) {
		return nil
	}
	for _, statement := range self.statements {
		if !sidecarOwnResourceTypes[statement.signedType] {
			return ErrSidecarActMode
		}
	}
	return nil
}

// Run's first half: the check where the log covers the act, then each statement signed, nothing kept or posted.
func (self *sidecarAct) sign(ctx context.Context, check SidecarPresenceCheck) ([]*sidecarPendingStatement, error) {
	if len(self.statements) == 0 || self.ran {
		return nil, ErrSidecarActState
	}
	if err := self.programMaySign(ctx); err != nil {
		return nil, err
	}
	if self.countersigned == nil {
		if _, _, err := self.CountersignedBytes(); err != nil {
			return nil, err
		}
	}
	if !self.presence {
		if err := askActUnlock(ctx); err != nil {
			return nil, err
		}
	}
	if hold, ok := ctx.Value(sidecarActHoldKey{}).(sidecarActHold); ok && hold != nil && self.evidence == nil {
		// a remote-mode app's first call ends here, and its second brings what goes on
		evidence, err := hold(bytes.Clone(self.countersigned), self.presence)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
		}
		if self.presence {
			if err := self.Countersign(evidence); err != nil {
				return nil, err
			}
		}
	}
	if self.presence && self.evidence == nil {
		if check == nil {
			return nil, fmt.Errorf("%w: the log requires a presence check and none was given", ErrSidecarActPresence)
		}
		evidence, err := func() (*bridge.WebAuthnEvidence, error) {
			signs := make([]PresenceActSign, 0, len(self.statements))
			for _, statement := range self.statements {
				if statement.forApi && 1 < len(self.statements) {
					continue
				}
				signs = append(signs, presenceActSignOf(statement.purpose, statement.signedType, statement.body))
			}
			defer self.sidecar.presenceSigns.note(self.countersigned, self.facts, signs...)()
			return presenceCheckWithin(ctx, check)(bytes.Clone(self.countersigned))
		}()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSidecarActPresence, err)
		}
		if err := self.Countersign(evidence); err != nil {
			return nil, err
		}
	}
	if self.ready != nil {
		if err := self.ready(); err != nil {
			return nil, err
		}
	}
	if err := self.checkStops(); err != nil {
		return nil, err
	}
	self.ran = true

	// the act's id and each statement's place in it, kept beside each, so a retry posts them in this order
	var actId Id
	if _, err := io.ReadFull(self.random, actId[:]); err != nil {
		return nil, fmt.Errorf("no randomness for an act id: %w", err)
	}
	signedStatements := make([]*sidecarPendingStatement, 0, len(self.statements))
	var browserAdmission *browserAdmissionDependency
	for index, statement := range self.statements {
		signed, err := self.sidecar.Sign(statement.purpose, statement.signedType, statement.body, nil)
		if err != nil {
			return nil, err
		}
		if self.presence {
			countersignature, err := self.countersignatureAt(self.evidence, index)
			if err != nil {
				return nil, err
			}
			signed.Webauthn = countersignature
		}
		signedBytes, err := proto.Marshal(signed)
		if err != nil {
			return nil, err
		}
		if statement.forApi {
			self.signed = append(self.signed, signedBytes)
			continue
		}
		signedStatements = append(signedStatements, &sidecarPendingStatement{
			signed:     signedBytes,
			notAfterMs: statement.notAfterMs,
			act:        &sidecarPendingAct{actId: actId, index: uint32(index), stale: statement.stale},
		})
		if self.browserTarget != nil {
			switch statement.signedType {
			case bridge.SignedType_SIGNED_SIDECAR_ADMIT:
				browserAdmission = &browserAdmissionDependency{target: *self.browserTarget,
					digest: bridge.SignedBytesSha256(statement.purpose, statement.signedType, signed.GetBody())}
			case bridge.SignedType_SIGNED_OWNER_CONFIRM, bridge.SignedType_SIGNED_EVS_SHARE:
				if browserAdmission == nil {
					return nil, ErrSidecarActState
				}
				signedStatements[index].act.admission = browserAdmission
			}
		}
		self.signed = append(self.signed, bytes.Clone(signedBytes))
	}
	return signedStatements, nil
}

// Run's second half: keep the removals and statements, then post the removals at api before the log statements, but this
// device's own, which goes after them.
func (self *sidecarAct) file(ctx context.Context, signedStatements []*sidecarPendingStatement) ([]*bridge.AuthPin, error) {
	// on Community, each revocation's removal at api is kept first (identity_remove_api.go)
	removes, err := self.keepRemovesAtApi(signedStatements)
	if err != nil {
		return nil, err
	}
	for _, pending := range signedStatements {
		self.sidecar.holdSignedVeto(pending.signed)
	}
	// every statement is kept before any is posted, so a kill between two posts retries the rest's same bytes
	waits := ctx.Value(sidecarActWaitsKey{}) != nil
	for index, pending := range signedStatements {
		pending.waits = waits
		if err := self.sidecar.keepPendingStatement(pending); err != nil {
			// no removal is left to go to api for a statement this act did not keep
			self.takeBackRemovesAtApi(removes, signedStatements[index:])
			return nil, err
		}
	}
	// the removals at api go at once, ahead of the write queue and whatever the holder's state
	others, own := []*sidecarPendingRemove{}, []*sidecarPendingRemove{}
	for _, remove := range removes {
		if self.sidecar.signsOutThisDevice(remove.signed) {
			own = append(own, remove)
		} else {
			others = append(others, remove)
		}
	}
	self.sidecar.postRemovesAtApi(ctx, others)
	self.stillSignedIn = slices.ContainsFunc(others, (*sidecarPendingRemove).leavesSignedIn)
	pins := make([]*bridge.AuthPin, 0, len(signedStatements))
	for _, pending := range signedStatements {
		pin, err := self.sidecar.postPendingInOrder(ctx, pending)
		if err != nil {
			if errors.Is(err, ErrSidecarActRefused) {
				return pins, err
			}
			// the person is told that it goes again, so it does, whether or not anybody asks
			self.sidecar.retryPendingStatements()
			return pins, fmt.Errorf("%w: %w", ErrSidecarActPending, err)
		}
		// nil for a stale revocation dropped unposted, its Worker having signed a key again
		pins = append(pins, pin)
	}
	self.sidecar.postRemovesAtApi(ctx, own)
	return pins, nil
}

// Each statement's Signed bytes as Run signed them, in act order, whether or not its post landed; nil before Run signed
// them. What a caller that hands a statement on keeps, as forwarding's setup keeps its Delegation's (DESIGN-DETAILS
// 4.2.6's S1). Copies.
func (self *sidecarAct) Signed() [][]byte {
	signed := make([][]byte, 0, len(self.signed))
	for _, signedBytes := range self.signed {
		signed = append(signed, bytes.Clone(signedBytes))
	}
	return signed
}

// A statement's not_after from now: at most §7.9's 7 days.
func (self *SidecarSettings) statementTimeout() time.Duration {
	if self.StatementTimeout <= 0 {
		return time.Duration(configStatementMaxLifetimeMs) * time.Millisecond
	}
	return self.StatementTimeout
}

// The context key of a program that acts as itself, never as the person (a Go app's run, DESIGN-COMPUTE.md §58.6): no
// act is one that a person confirmed under it, whatever its origin says.
type sidecarProgramCallerKey struct{}

// Marks ctx as a program acting as itself.
func withSidecarProgramCaller(ctx context.Context) context.Context {
	return context.WithValue(ctx, sidecarProgramCallerKey{}, true)
}

// Whether a program that acts as itself made the call.
func SidecarProgramCalls(ctx context.Context) bool {
	return ctx.Value(sidecarProgramCallerKey{}) != nil
}
