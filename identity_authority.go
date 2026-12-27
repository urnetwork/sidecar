// SidecarAuthority (CORE-M2-01, C-10): §7.9's verified state as §5's device acts read it. Every M2-M3 task of §5
// reads the log through this one seam, never ConfigState directly, so each starts on sidecartest.FakeAuthority before
// TEAM's ConfigClient lands and then runs on TEAM-M2-10's adapter over ConfigState (config_authority_seam.go), with
// nothing of CORE's replaced. Its methods are C-10's union: what an admission, a device list, consent, a member's
// recovery binding, the presence rule, a signer's live presence keys, a compromise cascade, a loss time's proposed
// position and each applied entry mean are §7.9's and §8.5's single definitions, behind this seam. CORE's acts sign
// and post; they never re-derive a rule (C-01).
//
// A Sidecar holds at most one authority, which its host installs once the network's ConfigClient follows the log
// (InstallAuthority), and every gate in identity_admission.go asks it. With none installed nothing is admitted, so a
// sidecar whose log is not followed yet gets no peer, group, wrap or grant (§5.6).
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"context"
	"crypto/sha256"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One statement as an act built it, before it is signed: what §7.9's presence row judges.
type SidecarStatement struct {
	// Who signs it: this sidecar, by its identity key.
	SignerId Id
	Type     bridge.SignedType
	// The statement's bytes, its StatementHeader included, exactly as they will be signed.
	Body []byte
}

// A statement's §6.9 signed bytes' SHA-256, which an act's tree hashes as its leaf (§7.9's presence row).
func (self *SidecarStatement) digest() [sha256.Size]byte {
	purpose, _ := sidecarIdentitySignedPurpose(self.Type)
	return bridge.SignedBytesSha256(purpose, self.Type, self.Body)
}

// One of §7.9's Recovery windows as an entry moved it (TEAM-M2-05's verdict): the same for every device that applies
// the entry, carrying no alarm, which each device derives from its own application times (CORE-M2-03).
type SidecarRecoveryWindow struct {
	// The AuthorityProposal's 32-byte id.
	ProposalId []byte
	// pending: open from Start; activated: an ApiTick ended it in the proposal's favor; vetoed: a RecoveryVeto
	// closed it; expired: its not_after passed.
	State string
	// p: the entry of the window's newest recovery-key signature, which a late recovery cosign moves.
	Start uint64
	// The member whose recovery key signed it.
	MemberId Id
	// An admission's: the device it admits. Nil for any other authority statement.
	SidecarId *Id
	// Whether a recovery-key signature opened it (§5.6's signers row): every window's, since nothing else opens one
	// (QD-1034).
	RecoverySigned bool
	// activated: the log reversed it since. This device refused the activation, holding a veto, and applies it only now,
	// with the reversal (§7.9's precedence row).
	Reversed bool
}

// The states SidecarRecoveryWindow.State takes.
const (
	SidecarRecoveryWindowPending   = "pending"
	SidecarRecoveryWindowActivated = "activated"
	SidecarRecoveryWindowVetoed    = "vetoed"
	SidecarRecoveryWindowExpired   = "expired"
)

// A member's recovery binding an entry's cascade voided (§7.9's cascade), at which §5.6 alarms and §5.9 re-seals.
type SidecarVoidedBinding struct {
	MemberId Id
	// The voided binding's key hash, MemberRow.recovery_key_sha256's form.
	KeySha256 []byte
	// The sidecar in P that signed it.
	Signer []byte
}

// One statement that took effect at an entry, with every signer it took effect with: a statement on its own entry; a
// proposed statement at the entry of its k-th cosign, with the proposal's and each cosign's signers; a recovery
// window's statement at the ApiTick that activated it (§7.9's proposal, completion and Recovery rows).
type SidecarAuthorityEffect struct {
	Type bridge.SignedType
	// The statement's bytes, its StatementHeader included.
	Body    []byte
	Signers []ConfigSigner
}

// One applied entry, as AddEntryCallback reports it, with its verdict.
type SidecarAuthorityEntry struct {
	// (n, A_n) after the entry.
	Pin *bridge.AuthPin
	// api's time for the entry, ms since the epoch: server-asserted, which no device compares with its own clock
	// (§7.9's time row).
	TimeMs int64
	// bridge.AuthEntryKind's value: BASE, STATEMENT or TICK.
	Kind uint32
	// A STATEMENT's Signed as carried, and its signers as §6.9 reads them. Nil for a BASE or a TICK.
	Signed  *bridge.Signed
	Signers []ConfigSigner
	// Whether the entry applied. A statement or tick every verifier refuses keeps its position and its place in the
	// chain, and the log goes on past it (config_apply.go, FS-102).
	Applied bool
	// Set for an entry past a hold (config_held.go): the authority took the people and devices in Effects from what it
	// answers and nothing else, its Pin stays where the hold is, and it judges the entry itself once this version is
	// updated. So whoever counts entries by position, or answers one with an entry of its own, waits for that.
	PastHold bool
	// What took effect at the entry, in order: what §5.6's alarms read, so a proposal's completion and a window's
	// activation alarm where they take effect, not where they were proposed.
	Effects []*SidecarAuthorityEffect
	// The Recovery windows the entry opened, moved or closed.
	Windows []SidecarRecoveryWindow
	// The recovery bindings the entry's cascade voided.
	VoidedBindings []SidecarVoidedBinding
	// The live admissions after the entry and config_admissions' cap (§7.10), 0 for none.
	AdmissionCount int
	AdmissionCap   int
	// The AdminSet's members after the entry, whose devices admissions_near_cap alarms.
	AdminMemberIds []Id
	// This reader was away past the holder's retention point, so its log starts again at Pin: the entries between never
	// come here, and what they brought is read from the state. Kind is BASE, and Effects, Windows and VoidedBindings are
	// empty.
	Landed bool
}

// Whether the entry admits sidecarId by a recovery this device refused and applies only with its reversal: its person was
// told of the refusal and the device is revoked, so nothing asks about it again (§7.9's precedence row).
func (self *SidecarAuthorityEntry) admitsReversed(sidecarId Id) bool {
	return slices.ContainsFunc(self.Windows, func(window SidecarRecoveryWindow) bool {
		return window.Reversed && window.SidecarId != nil && *window.SidecarId == sidecarId
	})
}

// Called once per applied entry, in log order, and once where the log starts again further on (Landed), on the
// follower's goroutine. It must not block or call back into the authority's writer.
type SidecarAuthorityEntryFunction func(entry *SidecarAuthorityEntry)

// §7.9's state as a device act reads it (C-10). TEAM-M2-10 implements it over ConfigState; sidecartest.FakeAuthority
// fakes it. Safe for concurrent use. A sidecar_id or member_id the state does not hold answers nil, false or empty,
// never an error.
type SidecarAuthority interface {
	// The newest verified (n, A_n): ConfigState.Pin.
	Pin() *bridge.AuthPin
	// The sidecar's admission row, revoked tombstones included: ConfigState.Sidecar. Nil for one no SidecarAdmit
	// names.
	Admission(sidecarId Id) *AclSidecar
	// Every admitted sidecar whose untagged admission names memberId, revoked ones included, in id order: what
	// ConfigState.Member's devices are.
	MemberDevices(memberId Id) []*AclSidecar
	// §8.5's consented(d, M): AclState.ConsentedFor, the one predicate.
	Consented(sidecarId Id, memberId Id) bool
	// The member's recovery binding in effect: ConfigState.CurrentBinding. Nil for none.
	CurrentBinding(memberId Id) *bridge.RecoveryBindingRow
	// Whether §7.9's presence row covers the statement as signed by its signer, so its act needs one presence check
	// by a live key of the signer's: ConfigState.PresenceRequired, from the log, never from a caller.
	PresenceRequired(statement *SidecarStatement) bool
	// The presence keys the sidecar registered that are live at the newest state: ConfigState.LiveKeys.
	LiveKeys(sidecarId Id) []*bridge.KeyRow
	// What a compromise revocation of targetId from sinceN parks and voids, and what stands: ConfigState's cascade
	// closure and CascadePlan, as DeviceRevokePlan's items.
	Cascade(targetId Id, sinceN uint64) ([]DeviceRevokeItem, error)
	// The first entry timed at or after lostAt, and its time, from the retained entries; false when none is. Where they
	// don't reach back to lostAt, a position no later than that entry's, with no time.
	ProposedSince(lostAt time.Time) (n uint64, at time.Time, ok bool)
	// Calls callback with each entry applied from now on; the answer removes it.
	AddEntryCallback(callback SidecarAuthorityEntryFunction) func()
}

// An authority that can follow the log on demand. TEAM-M2-10's adapter implements it over its
// ConfigClient's follow, and a Hello from a peer the state does not name asks it once. An authority
// without it is not caught up.
type SidecarAuthorityCatchUp interface {
	// Applies what api serves now, answering once that is applied or ctx ends. The state that moved is
	// read again through SidecarAuthority, never through this.
	CatchUp(ctx context.Context) error
}

// One of §7.9's IndexerSet designations naming a device that stands: not retired.
type SidecarIndexerDesignation struct {
	// network: every member's searches and mirrors; member: its member's own.
	Scope protocol.IndexerScope
	// IndexerSet.store: the designation holds a Community network's store (owner decision 816; D-TEAM-35), which goes
	// only with the store's move (D-CORE-23).
	Store bool
}

// An authority that also answers §7.9's IndexerSet designations: TEAM's adapter once ConfigState applies them (FS-82).
// Optional: an authority without it stands no device as an indexer.
type SidecarIndexerAuthority interface {
	// The designations naming sidecarId that stand, retired ones left out.
	IndexerDesignations(sidecarId Id) []SidecarIndexerDesignation
}

// What one device's signature is worth on an admission of a new untagged device, as §7.9's SidecarAdmit signers count it
// at the newest state.
type SidecarAdmissionSigning struct {
	// Whether it counts at all. False for a device whose member may not admit this one, and for one no person approves
	// on (§16.6's approval-capable).
	Counts bool
	// How many counted signers the admission needs: 1 for a device of a member outside the AdminSet, which the one
	// signature then admits, and k for an AdminSet member's, whose admission goes as an AuthorityProposal.
	SignaturesNeeded int
}

// A new untagged device's admission waiting for a further signer: an open AuthorityProposal of its SidecarAdmit, either
// an AdminSet member's, short of its k, or one its member's recovery key signed while self_admit is off, which one
// admin's cosign completes. One that waits out Recovery's 72 h window too, as an AdminSet member's own recovery, is one
// as long as it is short of the signatures it takes, and none where the recovery key's is enough.
type SidecarAdmissionProposal struct {
	// §7.9's 32-byte proposal_id, which a cosign names.
	ProposalId []byte
	SidecarId  Id
	MemberId   Id
	// What the proposed SidecarAdmit carries.
	IdentityPublicKey []byte
	Capabilities      uint32
	// The entry that carried it.
	ProposedAt uint64
	// Whether the member's recovery key proposed it, and when the window began that it waits out with its signatures, unix
	// milliseconds, 0 for none.
	RecoverySigned bool
	WindowTimeMs   int64
	// The members whose signatures count so far, one signature each, and how many the admission needs in all.
	CountedMemberIds []Id
	SignaturesNeeded int
}

// An authority that also answers who may admit a new device and what waits for further signers: §7.9's signers row and
// its counted one (ConfigState.AdmissionSigning, ConfigState.AdmissionProposals). Optional: under an authority without
// it a new device's admission is its own member's consented device's alone.
type SidecarAdmissionAuthority interface {
	// What signerId's signature is worth on an admission of sidecarId under memberId.
	AdmissionSigning(signerId Id, sidecarId Id, memberId Id) SidecarAdmissionSigning
	// The admissions that wait for further signers, oldest first.
	AdmissionProposals() []*SidecarAdmissionProposal
}

// An authority that also answers who holds which role and who may let a new person in: §7.9's MemberAdmit row
// (ConfigState.MemberAdmitSigning). Optional: under an authority without it this device lets nobody new in.
type SidecarMemberAuthority interface {
	// The member's role at the newest state, false for one it does not hold.
	MemberRole(memberId Id) (bridge.MemberRole, bool)
	// What signerId's signature is worth on a MemberAdmit that gives memberId role.
	MemberAdmitSigning(signerId Id, memberId Id, role bridge.MemberRole) SidecarAdmissionSigning
}

// The Sidecar's installed authority, under its own lock.
type sidecarAuthorities struct {
	stateLock sync.Mutex
	authority SidecarAuthority
	// raised at each install and removal, for a watcher that follows the newest
	changes uint64
	// closed at the next install or removal, nil until a watcher asks for it
	changed chan struct{}
}

// Makes authority the installed one, nil for none, and wakes who watches.
func (self *sidecarAuthorities) replaceWithLock(authority SidecarAuthority) {
	self.authority = authority
	self.changes += 1
	if self.changed != nil {
		close(self.changed)
		self.changed = nil
	}
}

// Installs authority as the network's verified state, which every admission gate asks, replacing any before; the
// answer removes it, if it is still the installed one. TEAM-M2-10's ConfigClient installs its adapter once it follows
// the log; a test installs sidecartest.FakeAuthority.
func (self *Sidecar) InstallAuthority(authority SidecarAuthority) func() {
	remove := self.setAuthority(authority)
	self.authorityInstalled(authority)
	return remove
}

// Publishes authority to the admission gates. The caller delivers the change notification after its own locks.
func (self *Sidecar) setAuthority(authority SidecarAuthority) func() {
	func() {
		self.authorities.stateLock.Lock()
		defer self.authorities.stateLock.Unlock()
		self.authorities.replaceWithLock(authority)
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			removed := func() bool {
				self.authorities.stateLock.Lock()
				defer self.authorities.stateLock.Unlock()
				if self.authorities.authority != authority {
					return false
				}
				self.authorities.replaceWithLock(nil)
				return true
			}()
			if removed {
				self.authorityInstalled(nil)
			}
		})
	}
}

// The installed authority, nil for none, and what closes once another is installed or this one is removed. A device's
// authority goes and comes with its config follower, which a Community device builds anew once it reaches its store.
func (self *Sidecar) watchAuthority() (SidecarAuthority, <-chan struct{}) {
	self.authorities.stateLock.Lock()
	defer self.authorities.stateLock.Unlock()
	if self.authorities.changed == nil {
		self.authorities.changed = make(chan struct{})
	}
	return self.authorities.authority, self.authorities.changed
}

// The installed authority, nil for none.
func (self *Sidecar) authority() SidecarAuthority {
	self.authorities.stateLock.Lock()
	defer self.authorities.stateLock.Unlock()
	return self.authorities.authority
}
