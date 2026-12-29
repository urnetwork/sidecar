// Code-only recovery (CORE-M2-06; R-CORE-16, D-CORE-5, I-1, I-4, I-16, FS-16; §5.6's genesis row, §7.9's Recovery,
// C-03): a member's new device holding nothing but the member's recovery code, its 12 words typed on /dev/tty or in an
// app's UI, admits itself by the code's key and checks, before it acts at all, that the network that admitted it is the
// one the code was bound in. The order is §5.6's and §7.9's, and this file owns it:
//
//	before    after ur login the device holds an unadmitted client of its member M, the user its token names. It
//	          reads the log (its ConfigClient follows, as every device's does), fetches M's recovery wraps under
//	          recovery:<member_id> (KEYS-M2-24's FetchRecoveryWraps, which keeps them and opens none yet), and signs
//	          one statement by the code's signing key: a plain SidecarAdmit of itself, or an AuthorityProposal of it,
//	          whichever the verified state takes now, by the log's own judge (SidecarStatementJudge), never a table
//	          kept here (C-01): plain outside the AdminSet with self_admit on; a proposal with it off, inside the
//	          AdminSet and in a personal network. A member whose binding a cascade voided has none (QD-1034), so
//	          its old code is refused here as unbound, with nothing signed: one of its devices outside the cascade
//	          binds a fresh code, or an admin admits the new device. It keeps the statement in
//	          keychain.ur's pending records before it posts it, the same bytes until its not_after, and its own record
//	          beside it: the member, the code's key hash, the statement's id and whether it is a proposal, which with
//	          the identity key and sidecar_id that enrollment kept is what §7.9's restart row names. A restart resumes
//	          from it and never files a second admission while the first may still land (identity_recover_end.go)
//	pending   a proposal waits on one admission signer's cosign or on Recovery's 72 h window and its veto, by the kind
//	          the log fixed at its entry. The device polls the log as before; the code is asked for again once the
//	          admission has landed, since no device keeps a code or the keys it derives (§5.9), and RecoverWithCode
//	          erases them before it answers
//	anchor    once admitted, before any wrap, sealed write or further statement: KEYS-M2-24's AnchorRecovery
//	          opens the config group's RK_g, from M's RecoveryWrap against gen/<g>'s C_g, and hands it to this file's
//	          check (checkRecoveryCodeAnchor). Until it passes the device's ReaderKey goes up and it signs
//	          nothing further (RecoveryAwaitingAnchor and Sign's gate below).
//	          The config head the newest verified base names, read under that key and the
//	          ladder below it, must hold the genesis the verified log starts from and records chaining from it to the
//	          entries the log holds (CheckConfigBase's anchor, DESIGN-DETAILS 5.2.4's StartAtBase), and M's binding of
//	          this code on that chain must carry a genesis_sig that verifies, under the signing key the code derives,
//	          over this network and SHA-256 of that genesis. A C_g match alone proves nothing, since gkm sees every C_g
//	          and a forged log can admit any real rotator; genesis_sig is the one input only the code makes. A failed
//	          check raises head_alarm (fork, with that base's AuthPin), keeps the record stopped, and the device acts
//	          no further, now or after a restart; a check that could not run changes nothing
//	after     KEYS-M2-24's RunRecovery: the other RecoveryWraps opened, and what later generations deliver to the
//	          device's own ReaderKey; then the caller offers `ur keychain recovery-rotate`, since the code was typed
//	          into this device
//
// The gate is Sign's (checkRecoveryAnchorSign): while a recovery's anchor has not passed, the identity key signs only
// this device's ReaderKey and its own sign-out, so no component commits, wraps, seals or files ahead of the check
// whatever it asks; once the check failed, only the sign-out.
//
// What a host installs beside the authority: KEYS-M2-24's GkmGroupClient and a reader of the config head under a
// recovery's key (InstallRecovery), and an authority that also judges statements and shows the anchor its log
// (SidecarStatementJudge, SidecarRecoveryLogView, which ConfigAuthority answers below from ConfigLog's own Check and
// kept entries). With any of these missing nothing is signed.
//
// No code, word or private key of the code's is written anywhere, and each is erased once used; testHookSecret sees
// them where keys_recovery.go derives them. On every leg: root Id, no connect type.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The keychain record of the core's namespace keeping a code-only recovery's progress: §5.9's "a pending recovery
// proposal's or admission's id (§7.9)".
const sidecarRecoveryRecordName = "recovery"

// The record's format version.
const sidecarRecoveryRecordVersion = 1

// A moving config tip leaves the anchor undecided. Each attempt snapshots outside the group lock.
const recoveryAnchorAttempts = 3

// A sidecar that a verified SidecarRevoke ended enrolls only as a new sidecar_id, from new state (§5.5).
var ErrSidecarRevoked = errors.New("this sidecar is revoked")

// The proof must be repeated against a newly verified tip.
var errRecoveryAnchorMoved = errors.New("recovery anchor: the verified log moved during the check")

var (
	// The code's binding is not its member's binding in effect: another member's code, a code a rebind retired, or
	// a member the verified log holds no binding of, as after a compromise cascade voided it (QD-1034). Nothing was
	// signed.
	ErrSidecarRecoveryUnbound = errors.New("this recovery code is not the member's recovery code in effect")
	// ErrSidecarRecoveryUnbound where the member has no binding in effect at all: none bound yet, or a compromise
	// cascade voided it, which restores no earlier code (QD-1034). No code recovers the member until one of its
	// devices outside the cascade binds a fresh one; until then an admin admits its new device.
	ErrSidecarRecoveryNoBinding = fmt.Errorf("%w: the member has none, as once a compromise revocation voids it", ErrSidecarRecoveryUnbound)
	// A recovery by another code is under way on this device and may still admit it: finish it with that code, or sign
	// out.
	ErrSidecarRecoveryOtherCode = errors.New("a recovery by another code is under way on this device")
	// The device is admitted by other than its own recovery: it needs no code to join. Where it was given no key of its
	// member's vault, OpenVaultWithCode opens that by the code. recovery-rotate sets a new code.
	ErrSidecarRecoveryAdmitted = errors.New("this device is admitted already, by other than its recovery code")
	// The anchor failed (§7.9's anchor): the network this device was admitted into is not the one the code was bound in,
	// or not as its log says. head_alarm was raised and the device acts no further.
	ErrSidecarRecoveryStopped = errors.New("recovery stopped: the network's config does not chain to the genesis this code signed")
	// What recovery runs on is not installed: the verified log's judge or anchor view, gkm's recovery client or the
	// head reader. Nothing was signed.
	ErrSidecarRecoveryUnavailable = errors.New("recovery cannot run on this host yet")
	// The verified state takes no admission by this code now, neither plainly nor as a proposal. Nothing was posted.
	ErrSidecarRecoveryRefused = errors.New("the log takes no admission of this device by this recovery code now")
	// A recovery's anchor has not passed, or failed: the identity key signs only the ReaderKey and the sign-out.
	ErrSidecarRecoveryUnanchored = errors.New("this device recovers by code and acts only once its recovery anchor passes")
)

// Where a code-only recovery stands.
type SidecarRecoveryPhase string

const (
	// Its admission is filed: a plain one whose post has not landed, or a proposal its cosign or window holds.
	SidecarRecoveryPending SidecarRecoveryPhase = "pending"
	// Admitted, and the anchor has not passed: it waits for the config group's key, or its check could not run.
	SidecarRecoveryAdmitted SidecarRecoveryPhase = "admitted"
	// The anchor passed, and the device acts as any device of its member.
	SidecarRecoveryAnchored SidecarRecoveryPhase = "anchored"
	// The anchor failed, and the device acts no further.
	SidecarRecoveryStopped SidecarRecoveryPhase = "stopped"
)

// Why a pending recovery's admission can no longer take effect. The device isn't in, and the code may be entered again.
type SidecarRecoveryEnd string

const (
	SidecarRecoveryEndNone SidecarRecoveryEnd = ""
	// Another device stopped it (RecoveryVeto).
	SidecarRecoveryVetoed SidecarRecoveryEnd = "vetoed"
	// The member's code, or who administers the network, changed meanwhile.
	SidecarRecoveryVoided SidecarRecoveryEnd = "voided"
	// Its not_after passed first.
	SidecarRecoveryExpired SidecarRecoveryEnd = "expired"
	// It was closed, and the log no longer says how, or no longer holds the admission it gave.
	SidecarRecoveryGone SidecarRecoveryEnd = "gone"
	// It took effect, and the device was removed before the code was entered again. The log never admits a removed
	// identity again: the person signs in on this device as a new one, and enters the code there.
	SidecarRecoveryRemoved SidecarRecoveryEnd = "removed"
)

// What a code-only recovery did, and where it stands: ids and positions, never a key.
type SidecarRecovery struct {
	Phase SidecarRecoveryPhase
	// Pending, and it will never land.
	Ended SidecarRecoveryEnd
	// The member whose code it is.
	MemberId Id
	// The statement this device filed: its plain SidecarAdmit's id, or its AuthorityProposal's proposal_id (§7.9),
	// the id cosigns and vetoes name.
	StatementId []byte
	// Whether it went as an AuthorityProposal, and the kind the log fixed for it, unspecified while the log shows none.
	Proposal     bool
	ProposalKind bridge.ProposalKind
	// Where this call's post landed, nil when it made none or its answer was lost: a lost one goes again with the
	// same bytes (PostPendingStatements).
	Entry *bridge.AuthPin
	// A windowed proposal's earliest activation: 72 h after the entry of its newest recovery-key signature (§7.9's
	// activation row). Zero for one no window holds, which an admission signer's cosign completes, and for an
	// admission that is not a proposal.
	ActivatesAfter time.Time
	// With ActivatesAfter: nobody else has to sign, since it's an Owner's own code, and only an Owner's device or another
	// of this person's can stop it (config_recovery_owner.go).
	Alone bool
	// With ActivatesAfter: the device doesn't get in then as things stand, since an admin or another Owner has to sign too
	// and nobody has (SidecarRecoveryRule.NeedsSignature).
	NeedsSignature bool
	// With NeedsSignature: from when on entering the code again here starts another recovery, which needs nobody else, in
	// the past where that is now (SidecarRecoveryRule.AgainMs). Zero where that wouldn't help.
	Again time.Time
	// What it waits on, for the person, empty for nothing.
	Waiting string
	// Each repo KEYS-M2-24's pass left, once anchored.
	Repos []*GkmRecoveryRepo
	// Anchored: the code was typed into this device, so the caller offers `ur keychain recovery-rotate`.
	OfferRotate bool
}

// What a code-only recovery runs at gkm: KEYS-M2-24's GkmGroupClient, whose functions hold their own order inside
// and refuse before admission and before the anchor (gkm_recovery.go).
type SidecarRecoveryGroups interface {
	FetchRecoveryWraps(ctx context.Context, binding *GkmRecoveryBinding, admitted bool) (int, error)
	AnchorRecovery(ctx context.Context, args *GkmRecoverArgs) error
	RunRecovery(ctx context.Context, args *GkmRecoverArgs) ([]*GkmRecoveryRepo, error)
	RecoveryCodeOpens(bindingKeySha256 []byte) bool
}

var _ SidecarRecoveryGroups = (*GkmGroupClient)(nil)

// Reads the config head a base names under the config group's key a recovery opened, which nothing has kept yet,
// so the head is read under that key alone and the ladder below it (§7.9's anchor): the config repo's file-mode main
// ref at configVersion, whose chain value C_v is configHeadSha256, on that ref's chain from C_0. Answers the head and
// the key of each generation the ladder reaches from key, nil for one it does not. As ConfigHeadReader:
// ErrConfigHeadUnavailable when it cannot be read now, and any other error a head that is not the one named, or that
// does not open under key, which fails the anchor.
type SidecarRecoveryHeads interface {
	ReadRecoveryHead(ctx context.Context, key *EvsRepoKey, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, func(generation uint64) *EvsRepoKey, error)
}

// What a host installs for code-only recovery (InstallRecovery).
type SidecarRecoveryArgs struct {
	// Only the code admission and its anchor may consult the pre-confirmation log.
	JoiningAuthority func() SidecarAuthority
	Groups           SidecarRecoveryGroups
	Heads            SidecarRecoveryHeads
}

// An authority that also judges a statement as api would at its tip now, keeping nothing: ConfigLog.Check, §7.9's
// statement row. nil takes effect; an error is the verifier's refusal. Optional beside SidecarAuthority: without it a
// code-only recovery signs nothing, since which of §7.9's Recovery rows holds is the verifier's to say.
type SidecarStatementJudge interface {
	JudgeStatement(signedBytes []byte) error
}

// What §7.9's recovery anchor reads of the verified log, a copy.
type SidecarRecoveryLog struct {
	Bindings  map[Id]*bridge.RecoveryBindingRow
	NetworkId Id
	// The genesis's config_repo_id, whose group's key the anchor runs on.
	ConfigRepoId Id
	// A_0 = SHA-256(Signed Genesis) of the genesis the log starts from.
	GenesisChain [sha256.Size]byte
	// The newest verified base, and its (n, A_n).
	Base    *bridge.ProjectionHeader
	BasePin *bridge.AuthPin
	// The verified (n, A_n) through Held, including entries after the base.
	Tip *bridge.AuthPin
	// The first position the log holds an entry at, and that entry's prev_chain, A_{HeldFrom-1}.
	HeldFrom      uint64
	HeldPrevChain [sha256.Size]byte
	// Every entry the log holds, from HeldFrom to its tip, as a head's records carry them.
	Held []ConfigFoldRecord
}

// An authority that also shows the anchor its verified log. Optional beside SidecarAuthority: without it no anchor
// runs, so a code-only recovery signs nothing.
type SidecarRecoveryLogView interface {
	RecoveryLog() (*SidecarRecoveryLog, error)
}

// The statement a recovery filed, and what api answered to its post.
type SidecarRecoveryFiled struct {
	StatementId []byte
	// The entry that carries it, 0 while no answer named one.
	LandedAt uint64
	// Unix ms, 0 where the record was written before it was kept.
	NotAfterMs int64
	// Api refused it as its post went again. An earlier post whose answer was lost may have landed all the same.
	Refused bool
}

// An authority that can tell why the statement a recovery filed can no longer take effect, none while it can or while
// the log isn't read to its end. Optional beside SidecarAuthority: without it a recovery pends.
type SidecarRecoveryEndView interface {
	// By what was read so far, which may be days old: for a page.
	RecoveryEnd(filed *SidecarRecoveryFiled) SidecarRecoveryEnd
	// By a read of the log to its end within this call, before another statement is filed: an error where there was none.
	ReadRecoveryEnd(ctx context.Context, filed *SidecarRecoveryFiled) (SidecarRecoveryEnd, error)
}

// The keychain record: public values only.
type sidecarRecoveryRecord struct {
	Version  int `json:"version"`
	MemberId Id  `json:"member_id"`
	// The code's signing key's hash (§6.9): MemberRow.recovery_key_sha256's form.
	KeySha256   []byte               `json:"key_sha256"`
	StatementId []byte               `json:"statement_id"`
	Proposal    bool                 `json:"proposal,omitempty"`
	Phase       SidecarRecoveryPhase `json:"phase"`
	// The statement's not_after, 0 in a record written before it was kept.
	NotAfterMs int64 `json:"not_after_ms,omitempty"`
	// The log entry api answered the statement's post with, 0 while it answered none.
	LandedAt uint64 `json:"landed_at,omitempty"`
	// Api refused the statement when its post went again (SidecarRecoveryFiled).
	Refused bool `json:"refused,omitempty"`
	// The Signed statement of a recovery filed at a confirmed store another device holds (sidecarRecoveryStore),
	// which goes there again with the same bytes until it lands; empty for one filed at the log in use, whose
	// statement is a pending record.
	StoreSigned []byte `json:"store_signed,omitempty"`
	// The Signed statement of a pending recovery filed at the log in use: what goes again once no pending record holds it,
	// api named no entry of it and the log does not show it (resumeRecovery). Gone once anchored.
	Signed []byte `json:"signed,omitempty"`
}

// The log of a network's store that another device holds and the person confirmed, before it admits this device: where
// a recovery on Community goes while this device still uses its own island (storage_join_recover.go).
type sidecarRecoveryStore interface {
	SidecarAuthority
	SidecarStatementJudge
	// Reads the store's log again.
	CatchUp(ctx context.Context) error
	// Posts the statement to the store's holder; ErrSidecarActRefused where the holder refused it.
	postRecovery(ctx context.Context, signed []byte) (*bridge.AuthPin, error)
}

// Answers the store a recovery goes to, nil for none, and whether this device still uses its own island. Nil on the
// legs that join no store.
var recoveryConfirmedStore func(sidecar *Sidecar, ctx context.Context) (store sidecarRecoveryStore, island bool, err error)

// Takes the words of a store an export brought back that goes into the store in use (storage_restore_merge.go), whose
// recovery is none of this device's in the log it uses; taken is false where no such store waits. The caller holds the
// recovery's flow and erases the keys. Nil on the legs that hold no store.
var recoveryImportedStore func(sidecar *Sidecar, ctx context.Context, identity *SidecarIdentity, keys *RecoveryKeys) (result *SidecarRecovery, taken bool, err error)

// A Sidecar's recovery seams, under their own lock.
type sidecarRecoveries struct {
	// one recovery at a time, held across its requests, so never stateLock
	flowLock sync.Mutex
	// held across a change of the kept record, which a repost makes outside a recovery; taken after flowLock
	recordLock sync.Mutex

	stateLock sync.Mutex
	args      *SidecarRecoveryArgs
}

// A secret no reply carries.
func (self *RecoveryCode) daemonSecret() {}

// A secret no reply carries.
func (self *RecoveryKeys) daemonSecret() {}

// Installs what a code-only recovery runs on beside the authority, replacing any before; the answer removes it, if it
// is still the installed one.
func (self *Sidecar) InstallRecovery(args *SidecarRecoveryArgs) func() {
	func() {
		self.recoveries.stateLock.Lock()
		defer self.recoveries.stateLock.Unlock()
		self.recoveries.args = args
	}()
	self.recoveryOpensChanged()
	var once sync.Once
	return func() {
		once.Do(func() {
			self.recoveries.stateLock.Lock()
			defer self.recoveries.stateLock.Unlock()
			if self.recoveries.args == args {
				self.recoveries.args = nil
			}
		})
	}
}

// The installed seams, nil for none or for one missing a part.
func (self *Sidecar) recoveryArgs() *SidecarRecoveryArgs {
	self.recoveries.stateLock.Lock()
	defer self.recoveries.stateLock.Unlock()
	if self.recoveries.args == nil || self.recoveries.args.Groups == nil || self.recoveries.args.Heads == nil {
		return nil
	}
	return self.recoveries.args
}

// The record in secrets, nil for none.
func loadSidecarRecoveryRecord(secrets SidecarSecrets) (*sidecarRecoveryRecord, error) {
	encoded, err := secrets.Get(sidecarRecoveryRecordName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record := &sidecarRecoveryRecord{}
	if err := json.Unmarshal(encoded, record); err != nil || record.Version != sidecarRecoveryRecordVersion {
		return nil, fmt.Errorf("%w: the recovery record", ErrSidecarStoreFailed)
	}
	switch record.Phase {
	case SidecarRecoveryPending, SidecarRecoveryAnchored, SidecarRecoveryStopped:
	default:
		return nil, fmt.Errorf("%w: the recovery record's phase", ErrSidecarStoreFailed)
	}
	return record, nil
}

// Keeps the record in secrets.
func persistSidecarRecoveryRecord(secrets SidecarSecrets, record *sidecarRecoveryRecord) error {
	record.Version = sidecarRecoveryRecordVersion
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return secrets.Put(sidecarRecoveryRecordName, encoded)
}

// persistSidecarRecoveryRecord, after any change a repost is making.
func (self *Sidecar) keepRecoveryRecord(secrets SidecarSecrets, record *sidecarRecoveryRecord) error {
	self.recoveries.recordLock.Lock()
	defer self.recoveries.recordLock.Unlock()
	return persistSidecarRecoveryRecord(secrets, record)
}

// Deletes the stored recovery record.
func (self *Sidecar) dropRecoveryRecord(secrets SidecarSecrets) error {
	self.recoveries.recordLock.Lock()
	defer self.recoveries.recordLock.Unlock()
	return secrets.Delete(sidecarRecoveryRecordName)
}

// Takes a filing's record back: the ended one it replaced is kept again, so the gate of a device that recovers holds on;
// nil for none.
func (self *Sidecar) undoRecoveryRecord(secrets SidecarSecrets, ended *sidecarRecoveryRecord) error {
	if ended == nil {
		return self.dropRecoveryRecord(secrets)
	}
	return self.keepRecoveryRecord(secrets, ended)
}

// Notes api's answer to a statement's post where it is the one this device's recovery filed: the entry that carries it,
// or 0 for a refusal. Called before the statement leaves the pending records, so a kill between the two posts it again.
func (self *Sidecar) noteRecoveryPosted(statementId string, landedAt uint64) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return
	}
	self.recoveries.recordLock.Lock()
	defer self.recoveries.recordLock.Unlock()
	record, err := loadSidecarRecoveryRecord(secrets)
	if err == nil && record != nil && record.Phase == SidecarRecoveryPending && hex.EncodeToString(record.StatementId) == statementId {
		record.LandedAt, record.Refused = landedAt, landedAt == 0
		err = persistSidecarRecoveryRecord(secrets, record)
	}
	if err != nil {
		// its not_after ends it then
		self.log.Warningf("[identity]what api answered a recovery's admission was not kept: %s", err)
	}
}

// Selects the member named by the stored client token for the signed binding lookup. Team credentials carry an
// explicit member_id. A personal credential's user_id is its implicit member ID.
func sidecarJwtRecoveryMemberId(byJwt string) (Id, bool) {
	parse := parseSidecarJwt(byJwt)
	if !parse.ok {
		return Id{}, false
	}
	claim := "user_id"
	if _, explicitMember := parse.claims["member_id"]; explicitMember {
		claim = "member_id"
	}
	memberId, err := ParseId(parse.stringClaim(claim))
	if err != nil || memberId == (Id{}) {
		return Id{}, false
	}
	return memberId, true
}

// Whether this phone's storage came back from its OS backup without the keys that open it: the phone holds an island whose
// log admits it nowhere, or its recovery there has yet to pass its anchor (§5.6). False while no log is read.
func (self *Sidecar) StorageKeysMissing() bool {
	identity := self.currentIdentity()
	if identity == nil || !self.storagePhone() {
		return false
	}
	if state := self.StorageStatus(); state.Mode != string(StorageModeIsland) || !state.HolderThis {
		return false
	}
	authority := self.authority()
	if recovery := self.recoveryArgs(); authority == nil && recovery != nil && recovery.JoiningAuthority != nil {
		authority = recovery.JoiningAuthority()
	}
	return authority != nil && (authority.Admission(identity.SidecarId) == nil || self.RecoveryAwaitingAnchor())
}

// Whether the recovery code that the followed log binds for this device's member opens what the log's store holds on a new
// device: once the binding's wraps stand in it, which this device writes a moment after the log took the binding, or
// after a try that failed goes again. Before its admission, as on a phone whose island came back from its OS backup, the
// member is the one its client token names, and its binding alone counts: nobody knows of the wraps before the words are
// typed. False while no log is read.
func (self *Sidecar) recoveryCodeOpens() bool {
	identity := self.currentIdentity()
	if identity == nil {
		return false
	}
	authority, recovery := self.authority(), self.recoveryArgs()
	if authority == nil && recovery != nil && recovery.JoiningAuthority != nil {
		authority = recovery.JoiningAuthority()
	}
	if authority == nil {
		return false
	}
	if admission := authority.Admission(identity.SidecarId); admission != nil {
		binding := authority.CurrentBinding(admission.MemberId)
		return binding != nil && recovery != nil && recovery.Groups != nil && recovery.Groups.RecoveryCodeOpens(binding.GetKeySha256())
	}
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return false
	}
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		return false
	}
	memberId, _ := sidecarJwtRecoveryMemberId(byJwt)
	return memberId != (Id{}) && authority.CurrentBinding(memberId) != nil
}

// Sign's gate while this device recovers by code (§7.9's anchor). Before the anchor passes the identity key signs only
// this device's ReaderKey, which upkeep uploads ahead of it, and its own sign-out, which only narrows;
// once the anchor failed, only the sign-out. nil on a device that recovers by no code. A record that does not read
// refuses.
func (self *Sidecar) checkRecoveryAnchorSign(secrets SidecarSecrets, signedType bridge.SignedType, body []byte) error {
	record, err := loadSidecarRecoveryRecord(secrets)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	if record == nil || record.Phase == SidecarRecoveryAnchored {
		return nil
	}
	switch signedType {
	case bridge.SignedType_SIGNED_READER_KEY:
		if record.Phase != SidecarRecoveryStopped {
			return nil
		}
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		revoke := &bridge.SidecarRevoke{}
		identity := self.currentIdentity()
		if proto.Unmarshal(body, revoke) == nil && identity != nil && bytes.Equal(revoke.GetSidecarId(), identity.SidecarId.Bytes()) &&
			revoke.GetReason() == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED {
			return nil
		}
	}
	return fmt.Errorf("%w: type %#x", ErrSidecarRecoveryUnanchored, int32(signedType))
}

// Whether this device recovers by code and its anchor has not passed (§7.9's anchor): what a component asks before it
// wraps, seals or files. Sign refuses those meanwhile whatever a component asks. True for a record that does
// not read, false on a device that recovers by no code.
func (self *Sidecar) RecoveryAwaitingAnchor() bool {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return false
	}
	record, err := loadSidecarRecoveryRecord(secrets)
	if err != nil {
		return true
	}
	return record != nil && record.Phase != SidecarRecoveryAnchored
}

// Where this device's code-only recovery stands, from what it keeps and the verified state, nil for none.
func (self *Sidecar) Recovery() (*SidecarRecovery, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return nil, ErrSidecarNoIdentity
	}
	record, err := loadSidecarRecoveryRecord(secrets)
	if err != nil || record == nil {
		return nil, err
	}
	authority := self.authority()
	if recovery := self.recoveryArgs(); authority == nil && recovery != nil && recovery.JoiningAuthority != nil {
		authority = recovery.JoiningAuthority()
	}
	if authority != nil && record.Phase == SidecarRecoveryPending && len(record.StoreSigned) != 0 && authority.CurrentBinding(record.MemberId) == nil {
		// still the island's own log, which binds no code and says nothing of a recovery filed at a store
		authority = nil
	}
	return self.recoveryResult(record, authority), nil
}

// The result a record and the verified state give.
func (self *Sidecar) recoveryResult(record *sidecarRecoveryRecord, authority SidecarAuthority) *SidecarRecovery {
	result := &SidecarRecovery{
		Phase:       record.Phase,
		MemberId:    record.MemberId,
		StatementId: bytes.Clone(record.StatementId),
		Proposal:    record.Proposal,
	}
	if record.Phase == SidecarRecoveryPending && self.admittedBy(authority) {
		result.Phase = SidecarRecoveryAdmitted
	}
	if result.Phase != SidecarRecoveryPending {
		return result
	}
	if result.Ended = self.recoveryEnd(record, authority); result.Ended != SidecarRecoveryEndNone {
		result.Waiting = self.recoveryEndWhy(record, result.Ended, authority) + ": type the recovery code in effect to ask again"
		if result.Ended == SidecarRecoveryRemoved {
			result.Waiting = "this device was let in and removed since: sign in on it as a new device, then enter the code"
		}
		return result
	}
	result.Waiting = "the admission is filed and not yet landed"
	if !record.Proposal {
		return result
	}
	proposals, ok := authority.(SidecarAuthorityProposals)
	if !ok {
		return result
	}
	row := proposals.PendingProposal(record.StatementId)
	if row == nil {
		return result
	}
	result.ProposalKind = bridge.ProposalKind(row.GetKind())
	switch result.ProposalKind {
	case bridge.ProposalKind_PROPOSAL_KIND_RECOVERY_SCOPED:
		result.Waiting = "the admission waits for one admin's cosign: ur approve on an admin's device"
	case bridge.ProposalKind_PROPOSAL_KIND_AUTHORITY:
		result.ActivatesAfter = sidecarAuthorityWindowEnd(authority, row.GetWindowTimeMs())
		result.Waiting = "the admission waits out the recovery window, in which an admin may veto it, and for its cosigns where the network needs more than one admin"
		rule := sidecarAuthorityRecoveryRule(authority, record.StatementId)
		result.Alone, result.NeedsSignature = rule.Alone, rule.NeedsSignature
		if rule.AgainMs != 0 {
			result.Again = time.UnixMilli(rule.AgainMs)
		}
		switch {
		case rule.StopBy == SidecarStopByOwner && !rule.NeedsSignature:
			result.Waiting = "the admission waits out the recovery window, in which an Owner or another device of yours may veto it. Nobody else has to sign it"
		case rule.StopBy == SidecarStopByOwner:
			result.Waiting = "the admission waits out the recovery window, in which an Owner or another device of yours may veto it, and for an admin's cosign: a later recovery used the same code, or it was contested. Ask an admin to sign it: ur approve"
			if !result.Again.IsZero() {
				result.Waiting += ". Or enter the code again, from " + result.Again.UTC().Format(time.RFC3339) + " on, to start one that nobody else has to sign"
			}
		}
	}
	return result
}

// Why a pending record's admission can no longer take effect, by what authority read so far.
func (self *Sidecar) recoveryEnd(record *sidecarRecoveryRecord, authority SidecarAuthority) SidecarRecoveryEnd {
	if record.Phase != SidecarRecoveryPending {
		return SidecarRecoveryEndNone
	}
	if self.removedBy(authority) {
		return SidecarRecoveryRemoved
	}
	end := SidecarRecoveryEndNone
	if view, ok := authority.(SidecarRecoveryEndView); ok {
		end = view.RecoveryEnd(record.filed())
	}
	if end == SidecarRecoveryEndNone {
		end = recoveryStandingEnd(record, authority)
	}
	// asked last: the log only grows, so an admission that closed the proposal shows here
	if end != SidecarRecoveryEndNone && self.admittedBy(authority) {
		return SidecarRecoveryEndNone
	}
	return end
}

// Whether another statement may be filed in the record's place: it ended by the log as api serves it now, or it waits for
// a signature that another one wouldn't need. What this device read last may be days old, and a request that seems over by
// it may have landed, or let the device in, meanwhile.
// An error where the log could not be read, or where this device was removed.
func (self *Sidecar) recoveryOver(ctx context.Context, record *sidecarRecoveryRecord, authority SidecarAuthority) (bool, error) {
	if self.admittedBy(authority) {
		return false, nil
	}
	if self.recoveryEnd(record, authority) == SidecarRecoveryEndNone {
		if !self.recoveryBetterAgain(record, authority) {
			return false, nil
		}
		recoveryCatchUp(ctx, authority)
		return !self.admittedBy(authority) && self.recoveryBetterAgain(record, authority), nil
	}
	end := SidecarRecoveryEndNone
	var err error
	if view, ok := authority.(SidecarRecoveryEndView); ok {
		end, err = view.ReadRecoveryEnd(ctx, record.filed())
	} else {
		recoveryCatchUp(ctx, authority)
	}
	switch {
	case self.admittedBy(authority):
		return false, nil
	case self.removedBy(authority):
		return false, ErrSidecarRevoked
	case err != nil:
		return false, fmt.Errorf("whether the last request is over is not known: %w", err)
	}
	return end != SidecarRecoveryEndNone || self.recoveryEnd(record, authority) != SidecarRecoveryEndNone, nil
}

// Whether the record's recovery waits for a signature that one begun now by the same code wouldn't need.
func (self *Sidecar) recoveryBetterAgain(record *sidecarRecoveryRecord, authority SidecarAuthority) bool {
	if record.Phase != SidecarRecoveryPending || !record.Proposal {
		return false
	}
	againMs := sidecarAuthorityRecoveryRule(authority, record.StatementId).AgainMs
	return againMs != 0 && againMs <= self.statementTime().UnixMilli()
}

// What is shown of a filed recovery statement.
func (self *sidecarRecoveryRecord) filed() *SidecarRecoveryFiled {
	return &SidecarRecoveryFiled{StatementId: self.StatementId, LandedAt: self.LandedAt, NotAfterMs: self.NotAfterMs, Refused: self.Refused}
}

// Whether authority's log holds this sidecar's admission as revoked.
func (self *Sidecar) removedBy(authority SidecarAuthority) bool {
	identity := self.currentIdentity()
	if authority == nil || identity == nil {
		return false
	}
	admission := admissionForKeyHash(authority, identity.SidecarId)
	return admission != nil && admission.Row.GetRevokedAt() != 0
}

// RecoveryEnd at a state read to the log's end, in which the device isn't admitted. What the log holds decides, and api's
// refusal only where the log holds nothing of the statement.
func configRecoveryEnd(state *ConfigState, filed *SidecarRecoveryFiled, now time.Time) SidecarRecoveryEnd {
	if state == nil || len(filed.StatementId) != sha256.Size {
		return SidecarRecoveryEndNone
	}
	notAfterMs := filed.NotAfterMs
	if proposal := state.proposals[[sha256.Size]byte(filed.StatementId)]; proposal != nil {
		switch {
		case proposal.closed == ConfigProposalVetoed:
			return SidecarRecoveryVetoed
		case proposal.closed == ConfigProposalVoided:
			return SidecarRecoveryVoided
		case proposal.closedAt != 0:
			// it took effect, and the admission is gone since
			return SidecarRecoveryGone
		}
		notAfterMs = proposal.row.GetNotAfterMs()
	} else if filed.LandedAt != 0 && filed.LandedAt <= state.Pin().GetVersion() {
		// a base carries the open proposals alone
		return SidecarRecoveryGone
	} else if filed.Refused {
		return SidecarRecoveryVoided
	}
	if notAfterMs != 0 && notAfterMs < now.UnixMilli() {
		return SidecarRecoveryExpired
	}
	return SidecarRecoveryEndNone
}

// A statement header for a recovery's statement: this network, the verified pin, a fresh nonce and a not_after
// StatementTimeout on, at most §7.9's 7 days.
func (self *Sidecar) recoveryStatementHeader(networkId Id, at *bridge.AuthPin, random io.Reader) (*bridge.StatementHeader, error) {
	nonce := make([]byte, configNonceByteCount)
	if _, err := io.ReadFull(random, nonce); err != nil {
		return nil, fmt.Errorf("no randomness for a nonce: %w", err)
	}
	return &bridge.StatementHeader{
		NetworkId:  networkId.Bytes(),
		At:         &bridge.AuthPin{Version: at.GetVersion(), Chain: bytes.Clone(at.GetChain())},
		Nonce:      nonce,
		NotAfterMs: self.statementNotAfterMs(),
	}, nil
}

// A recovery key's statement as a pending record keeps it: its Signed bytes, its not_after and its id.
func recoveryPendingStatement(signed *bridge.Signed, notAfterMs int64) (*sidecarPendingStatement, []byte, error) {
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, nil, err
	}
	statementId := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType(signed.GetType()), signed.GetBody())
	return &sidecarPendingStatement{signed: signedBytes, notAfterMs: notAfterMs}, statementId[:], nil
}

// The recovery's one statement, signed by the code's key: a plain SidecarAdmit of this device where the verified state
// takes it now, else an AuthorityProposal of it (§7.9's Recovery table), as the log's judge says. Answers the pending
// record, its id and whether it is a proposal; ErrSidecarRecoveryRefused, with both refusals, when the log takes
// neither.
func (self *Sidecar) recoveryStatement(identity *SidecarIdentity, memberId Id, keys *RecoveryKeys, pin *bridge.AuthPin, judge SidecarStatementJudge) (*sidecarPendingStatement, []byte, bool, error) {
	header, err := self.recoveryStatementHeader(identity.NetworkId, pin, rand.Reader)
	if err != nil {
		return nil, nil, false, err
	}
	admitBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SidecarAdmit{
		Header:            header,
		NetworkId:         identity.NetworkId.Bytes(),
		SidecarId:         identity.SidecarId.Bytes(),
		IdentityPublicKey: bytes.Clone(identity.IdentityPublicKey),
		IdentityAlg:       configIdentityAlgDouble,
		MemberId:          memberId.Bytes(),
		Capabilities:      identity.browserCapability(),
	})
	if err != nil {
		return nil, nil, false, err
	}
	plain, err := keys.Sign(memberId, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admitBytes)
	if err != nil {
		return nil, nil, false, err
	}
	pending, statementId, err := recoveryPendingStatement(plain, header.GetNotAfterMs())
	if err != nil {
		return nil, nil, false, err
	}
	plainErr := judge.JudgeStatement(pending.signed)
	if plainErr == nil {
		return pending, statementId, false, nil
	}

	proposalHeader, err := self.recoveryStatementHeader(identity.NetworkId, pin, rand.Reader)
	if err != nil {
		return nil, nil, false, err
	}
	proposalBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.AuthorityProposal{
		Header:        proposalHeader,
		StatementType: uint32(bridge.SignedType_SIGNED_SIDECAR_ADMIT),
		Statement:     admitBytes,
	})
	if err != nil {
		return nil, nil, false, err
	}
	proposal, err := keys.Sign(memberId, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, proposalBytes)
	if err != nil {
		return nil, nil, false, err
	}
	pending, statementId, err = recoveryPendingStatement(proposal, proposalHeader.GetNotAfterMs())
	if err != nil {
		return nil, nil, false, err
	}
	proposalErr := judge.JudgeStatement(pending.signed)
	if proposalErr == nil {
		return pending, statementId, true, nil
	}
	return nil, nil, false, fmt.Errorf("%w: plainly: %w; as a proposal: %w", ErrSidecarRecoveryRefused, plainErr, proposalErr)
}

// Brings the authority up to what api serves now, where it can say, so a plain admission that just landed shows.
func recoveryCatchUp(ctx context.Context, authority SidecarAuthority) {
	if catchUp, ok := authority.(interface {
		CatchUp(ctx context.Context) error
	}); ok {
		catchUp.CatchUp(ctx)
	}
}

// Recovers this device by its member's recovery code, in §5.6's and §7.9's order (see the file header): it files the
// device's admission by the code's key once, again once that one ended without admitting the device (SidecarRecoveryEnd,
// identity_recover_end.go) or waits for a signature that a new one wouldn't need (SidecarRecovery.Again), and on each
// later call, once admitted, runs the anchor and then
// KEYS-M2-24's pass. The code is erased whatever the outcome, and the keys it derives before this answers. origin must
// be the person's confirmation, on /dev/tty or in an app's UI (D-CORE-13); a recovery key's statements carry no
// presence countersignature. Answers where the recovery stands. Refusals: ErrSidecarActMode, ErrSidecarNoIdentity,
// ErrSidecarActNoAuthority, ErrSidecarRecoveryUnavailable, ErrSidecarRecoveryOtherCode, ErrSidecarRecoveryUnbound,
// ErrSidecarRecoveryAdmitted, ErrSidecarRecoveryRefused and ErrSidecarActRefused, each with nothing new signed or kept, a
// wrong code's count apart; ErrSidecarPassLimited once those are too many;
// ErrSidecarRevoked for a device removed since it was let in, and the log's own error where a request that seems over could
// not be looked up, both with the result and nothing filed;
// ErrSidecarRecoveryStopped once the anchor failed; and, from an anchor or a pass that could not run, its error, with
// the result.
func (self *Sidecar) RecoverWithCode(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin) (*SidecarRecovery, error) {
	if code == nil {
		return nil, fmt.Errorf("%w: no recovery code", ErrSidecarApiArgs)
	}
	if origin != SidecarActConfirmed {
		code.Erase()
		return nil, ErrSidecarActMode
	}
	self.recoveries.flowLock.Lock()
	defer self.recoveries.flowLock.Unlock()
	identity := self.currentIdentity()
	secrets := self.currentCoreSecrets()
	if identity == nil || secrets == nil {
		code.Erase()
		return nil, ErrSidecarNoIdentity
	}
	keys, err := code.Keys()
	if err != nil {
		return nil, err
	}
	defer keys.Erase()
	keySha256 := keys.KeySha256()

	if recoveryImportedStore != nil {
		// words typed while an imported store waits for them are for that store alone
		if result, taken, err := recoveryImportedStore(self, ctx, identity, keys); taken {
			return result, err
		}
	}

	record, err := loadSidecarRecoveryRecord(secrets)
	if err != nil {
		return nil, err
	}
	filedAtStore := false
	if recoveryConfirmedStore != nil && (record == nil || record.Phase == SidecarRecoveryPending) {
		store, island, err := recoveryConfirmedStore(self, ctx)
		if err != nil {
			return nil, err
		}
		if store != nil {
			return self.recoverIntoStore(ctx, identity, secrets, keys, record, store)
		}
		filedAtStore = island && record != nil && len(record.StoreSigned) != 0
	}
	authority := self.authority()
	recoveryArgs := self.recoveryArgs()
	if authority == nil && recoveryArgs != nil && recoveryArgs.JoiningAuthority != nil {
		authority = recoveryArgs.JoiningAuthority()
	}
	if filedAtStore && (authority == nil || authority.CurrentBinding(record.MemberId) == nil) {
		// filed at a store this device does not reach now: its own island's log says nothing of it, unless that island
		// is the store itself, which an export brought back here
		if err := self.holdRecoveryCode(secrets, record, keys, nil); err != nil {
			return nil, err
		}
		return self.recoveryResult(record, nil), nil
	}
	// the request that a new one replaces, and why it ended
	var ended *sidecarRecoveryRecord
	why := ""
	replaceEnded := func() error {
		over, err := self.recoveryOver(ctx, record, authority)
		if err != nil {
			return err
		}
		if over {
			// filed anew below, under a fresh code too. The old record stays until api took the new one
			why = self.recoveryEndWhy(record, self.recoveryEnd(record, authority), authority)
			record, ended = nil, record
		}
		return nil
	}
	if record != nil {
		if err := replaceEnded(); err != nil {
			return self.recoveryResult(record, authority), err
		}
	}
	if record != nil {
		if err := self.holdRecoveryCode(secrets, record, keys, authority); err != nil {
			return nil, err
		}
		if record.Phase == SidecarRecoveryStopped {
			return self.recoveryResult(record, authority), ErrSidecarRecoveryStopped
		}
	}
	if authority == nil {
		return nil, ErrSidecarActNoAuthority
	}
	judge, judges := authority.(SidecarStatementJudge)
	view, views := authority.(SidecarRecoveryLogView)
	if recoveryArgs == nil || !judges || !views {
		return nil, ErrSidecarRecoveryUnavailable
	}

	var entry *bridge.AuthPin
	if record != nil && record.Phase == SidecarRecoveryPending {
		// a post a kill or a lost answer left goes again, the same bytes
		if err := self.PostPendingStatements(ctx); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[identity]a recovery's pending statement did not post: %s", err)
		}
		if posted, err := loadSidecarRecoveryRecord(secrets); err == nil && posted != nil {
			// with what api answered
			record = posted
		}
		recoveryCatchUp(ctx, authority)
		if entry, err = self.resumeRecovery(ctx, record, authority); err != nil {
			return nil, err
		}
		// what the posts and the read above found: a refusal, or an end that a lost answer had hidden
		if err := replaceEnded(); err != nil {
			return self.recoveryResult(record, authority), err
		}
	}
	if record == nil {
		record, entry, err = self.fileRecovery(ctx, identity, secrets, keys, authority, judge, recoveryArgs, nil, ended)
		if err != nil {
			return nil, err
		}
	}
	// every answer from here names where this call's post landed, and why it filed again
	resultOf := func() *SidecarRecovery {
		result := self.recoveryResult(record, authority)
		result.Entry = entry
		result.filedAgain(why)
		return result
	}
	if record.Phase == SidecarRecoveryPending && !self.admittedBy(authority) {
		return resultOf(), nil
	}

	gkmBinding := &GkmRecoveryBinding{MemberId: record.MemberId, KeySha256: keySha256}
	if gkmBinding.PrivateKey, err = keys.XwingPrivateKey(); err != nil {
		return nil, err
	}
	anchor := &recoveryAnchor{
		networkId: identity.NetworkId, memberId: record.MemberId, keys: keys, authority: authority, view: view, heads: recoveryArgs.Heads,
	}
	gkmArgs, err := anchor.gkmArgs(gkmBinding)
	if err != nil {
		return resultOf(), err
	}
	if record.Phase != SidecarRecoveryAnchored {
		testHookBarrier("identity.recover.anchor.before", identity.SidecarId.String())
		standing, err := anchor.run(ctx, recoveryArgs.Groups, gkmArgs, func() bool { return self.admittedBy(authority) })
		if err == nil && !standing {
			return resultOf(), nil
		}
		if ctx.Err() != nil && errors.Is(err, errRecoveryAnchorMoved) {
			return resultOf(), ctx.Err()
		}
		testHookBarrier("identity.recover.anchor.after", identity.SidecarId.String())
		switch {
		case err == nil:
			record.Phase = SidecarRecoveryAnchored
			record.Signed = nil
			if err := self.keepRecoveryRecord(secrets, record); err != nil {
				return nil, err
			}
		case errors.Is(err, ErrGkmRecoveryStopped):
			record.Phase = SidecarRecoveryStopped
			if persistErr := self.keepRecoveryRecord(secrets, record); persistErr != nil {
				self.log.Warningf("[identity]a failed recovery anchor was not kept as stopped: %s", persistErr)
			}
			self.log.Errorf("[identity]the recovery anchor failed: the network's config does not chain to the genesis this code signed")
			self.emitEvent(SidecarEvent{Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork, Evidence: [2][]byte{configPinBytes(anchor.log.BasePin), nil}})
			return resultOf(), fmt.Errorf("%w: %w", ErrSidecarRecoveryStopped, err)
		case errors.Is(err, ErrGkmWait):
			result := resultOf()
			result.Waiting = "admitted; waiting for the config group's key"
			return result, nil
		default:
			// the check could not run: nothing is decided
			return resultOf(), err
		}
	}

	repos, err := recoveryArgs.Groups.RunRecovery(ctx, gkmArgs)
	result := resultOf()
	result.Repos = repos
	result.OfferRotate = err == nil
	return result, err
}

// §7.9's anchor over a verified log, as AnchorRecovery and RunRecovery take it.
type recoveryAnchor struct {
	networkId Id
	memberId  Id
	keys      *RecoveryKeys
	// the log's published pin, which moves under the check
	authority interface{ Pin() *bridge.AuthPin }
	view      SidecarRecoveryLogView
	heads     SidecarRecoveryHeads
	// the log as last read, which the check holds the head to
	log *SidecarRecoveryLog
}

// The gkm half's args over the log as it stands now.
func (self *recoveryAnchor) gkmArgs(binding *GkmRecoveryBinding) (*GkmRecoverArgs, error) {
	log, err := self.view.RecoveryLog()
	if err != nil {
		return nil, err
	}
	self.log = log
	return &GkmRecoverArgs{Binding: binding, ConfigRepoId: log.ConfigRepoId, Anchor: self.check}, nil
}

// The check of the config head the newest base names, under the key the member's recovery wrap opened.
func (self *recoveryAnchor) check(ctx context.Context, key *EvsRepoKey) error {
	tip, err := self.log.anchorTip()
	if err != nil {
		return err
	}
	// The follower can be reading this group's key under its follow lock. Only consult its
	// published pin here, before the proof and before accepting either success or a refusal.
	if !proto.Equal(tip, self.authority.Pin()) {
		return errRecoveryAnchorMoved
	}
	proofErr := self.checkHead(ctx, key)
	if !proto.Equal(tip, self.authority.Pin()) {
		return errRecoveryAnchorMoved
	}
	return proofErr
}

// The head read and held to the code (checkRecoveryCodeAnchor).
func (self *recoveryAnchor) checkHead(ctx context.Context, key *EvsRepoKey) error {
	head, keyAt, err := self.heads.ReadRecoveryHead(ctx, key, self.log.Base.GetConfigVersion(), self.log.Base.GetConfigHeadSha256())
	if err != nil {
		if errors.Is(err, ErrConfigHeadUnavailable) || ctx.Err() != nil {
			return err
		}
		return fmt.Errorf("%w: the config head the newest base names is not one this key opens: %w", ErrGkmRecoveryAnchor, err)
	}
	return checkRecoveryCodeAnchor(&recoveryCodeAnchorArgs{
		log:              self.log,
		head:             head,
		keyAt:            keyAt,
		networkId:        self.networkId,
		memberId:         self.memberId,
		signingPublicKey: self.keys.SigningPublicKey(),
		xwingPublicKey:   self.keys.XwingPublicKey(),
	})
}

// Runs the anchor with args, over the log read again each time it moved under the check. False with no error where the
// log no longer admits this device.
func (self *recoveryAnchor) run(ctx context.Context, groups SidecarRecoveryGroups, args *GkmRecoverArgs, admitted func() bool) (bool, error) {
	var err error
	for attempt := range recoveryAnchorAttempts {
		if 0 < attempt {
			log, err := self.view.RecoveryLog()
			if err != nil {
				return false, err
			}
			if !admitted() {
				return false, nil
			}
			self.log, args.ConfigRepoId = log, log.ConfigRepoId
		}
		err = groups.AnchorRecovery(ctx, args)
		if !errors.Is(err, errRecoveryAnchorMoved) || ctx.Err() != nil {
			break
		}
	}
	return true, err
}

// Runs the check with a config group's key this device holds already, over the log read again each time it moved under
// the check.
func (self *recoveryAnchor) runHeld(ctx context.Context, key *EvsRepoKey) error {
	var err error
	for range recoveryAnchorAttempts {
		if self.log, err = self.view.RecoveryLog(); err != nil {
			return err
		}
		if err = self.check(ctx, key); !errors.Is(err, errRecoveryAnchorMoved) || ctx.Err() != nil {
			break
		}
	}
	return err
}

// The before and pending rows at a confirmed store: the statement filed there once, posted again with the same bytes
// while the store's log does not hold it, and where it stands. It goes again whatever code the person typed, since a
// rebind that retired the code it was filed by shows only in the store's answer. The admission joins the store
// (storage_join.go), and the next call anchors there.
func (self *Sidecar) recoverIntoStore(ctx context.Context, identity *SidecarIdentity, secrets SidecarSecrets, keys *RecoveryKeys,
	record *sidecarRecoveryRecord, store sidecarRecoveryStore) (*SidecarRecovery, error) {
	var entry *bridge.AuthPin
	var err error
	// why the recovery filed before ended, empty for one that did not
	why := ""
	readEnd := func() {
		why = self.recoveryEndWhy(record, self.recoveryEnd(record, store), store)
	}
	if record != nil {
		if self.removedBy(store) {
			return self.recoveryResult(record, store), ErrSidecarRevoked
		}
		readEnd()
	}
	if record != nil && why == "" {
		if result := self.recoveryResult(record, store); result.Phase == SidecarRecoveryPending && result.ActivatesAfter.IsZero() &&
			result.ProposalKind == 0 && len(record.StoreSigned) != 0 {
			entry, err = self.postRecoveryAtStore(ctx, record, store)
			if errors.Is(err, ErrSidecarActRefused) {
				// refused at a later post than its first, or past its not_after: nothing of it is filed
				why, err = recoveryEndRefused, nil
			} else if err == nil {
				// a lost answer had hidden how the store's log ended it
				readEnd()
			}
		}
		if err == nil && why == "" {
			err = self.holdRecoveryCode(secrets, record, keys, store)
		}
		if err != nil {
			return nil, err
		}
	}
	if record == nil || why != "" {
		record, entry, err = self.fileRecovery(ctx, identity, secrets, keys, store, store, nil, store, record)
	}
	if err != nil {
		return nil, err
	}
	result := self.recoveryResult(record, store)
	result.Entry = entry
	result.filedAgain(why)
	return result, nil
}

// Posts record's statement to its store and reads the store's log again. A refusal says that nothing was filed, and the
// record is the caller's to replace. A lost answer is no error, the statement going again at the next call.
func (self *Sidecar) postRecoveryAtStore(ctx context.Context, record *sidecarRecoveryRecord, store sidecarRecoveryStore) (*bridge.AuthPin, error) {
	entry, err := store.postRecovery(ctx, record.StoreSigned)
	if errors.Is(err, ErrSidecarActRefused) {
		return nil, err
	}
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[identity]a recovery's admission is signed and its post to the store goes again: %s", err)
		}
		entry = nil
	}
	recoveryCatchUp(ctx, store)
	return entry, nil
}

// The before row: the member, its binding in effect held to the code, the wraps fetched, the statement judged,
// signed, kept with the record and posted. ended is the ended recovery's record this one takes the place of, nil for
// a first; a refusal keeps that one and nothing else. Answers the record and where the post landed, nil
// for a lost answer, which stays pending. With store it files there and leaves the wraps to the anchor, the group
// client reading the island's until the join. secrets keeps the record: the core's, or an imported store's own
// (storage_restore_merge.go).
func (self *Sidecar) fileRecovery(ctx context.Context, identity *SidecarIdentity, secrets SidecarSecrets, keys *RecoveryKeys, authority SidecarAuthority,
	judge SidecarStatementJudge, recoveryArgs *SidecarRecoveryArgs, store sidecarRecoveryStore, ended *sidecarRecoveryRecord) (*sidecarRecoveryRecord, *bridge.AuthPin, error) {
	if self.admittedBy(authority) {
		return nil, nil, ErrSidecarRecoveryAdmitted
	}
	memberId, err := self.recoveryMember(authority, keys)
	if err != nil {
		return nil, nil, err
	}
	keySha256 := keys.KeySha256()
	pin := authority.Pin()
	if pin == nil {
		return nil, nil, ErrSidecarActNoAuthority
	}

	if store == nil {
		// M's wraps while unadmitted, under recovery:<member_id>: kept, and opened only once the device is admitted
		// (KEYS-M2-24's fetch row); a failure here leaves the anchor's own fetch
		privateKey, err := keys.XwingPrivateKey()
		if err != nil {
			return nil, nil, err
		}
		gkmBinding := &GkmRecoveryBinding{MemberId: memberId, PrivateKey: privateKey, KeySha256: keySha256}
		if _, err := recoveryArgs.Groups.FetchRecoveryWraps(ctx, gkmBinding, false); err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[identity]the member's recovery wraps were not fetched before admission: %s", err)
		}
	}

	pending, statementId, proposal, err := self.recoveryStatement(identity, memberId, keys, pin, judge)
	if err != nil {
		return nil, nil, err
	}
	record := &sidecarRecoveryRecord{
		MemberId:    memberId,
		KeySha256:   keySha256,
		StatementId: statementId,
		Proposal:    proposal,
		Phase:       SidecarRecoveryPending,
		NotAfterMs:  pending.notAfterMs,
	}
	// the record and the statement are kept before the post, so a kill resumes on the same bytes
	testHookBarrier("identity.recover.file.before", identity.SidecarId.String())
	if store != nil {
		record.StoreSigned = pending.signed
	} else {
		record.Signed = pending.signed
	}
	if err := self.keepRecoveryRecord(secrets, record); err != nil {
		return nil, nil, err
	}
	if store != nil {
		testHookBarrier("identity.recover.file.after", identity.SidecarId.String())
		entry, err := self.postRecoveryAtStore(ctx, record, store)
		if errors.Is(err, ErrSidecarActRefused) {
			if undoErr := self.undoRecoveryRecord(secrets, ended); undoErr != nil {
				return nil, nil, undoErr
			}
		}
		if err != nil {
			return nil, nil, err
		}
		return record, entry, nil
	}
	if err := self.keepPendingStatement(pending); err != nil {
		self.undoRecoveryRecord(secrets, ended)
		return nil, nil, err
	}
	testHookBarrier("identity.recover.file.after", identity.SidecarId.String())
	entry, err := self.postPendingStatement(ctx, pending)
	if errors.Is(err, ErrSidecarActRefused) {
		// api refused it at the tip: nothing was filed, and the record goes with the statement. One that had ended is kept
		// again, since a server that hid the log may have let this device in by it
		if undoErr := self.undoRecoveryRecord(secrets, ended); undoErr != nil {
			return nil, nil, undoErr
		}
		return nil, nil, err
	}
	if err != nil {
		// the answer was lost: the statement stays pending, and its post goes again with the same bytes
		if self.log.V(1).Enabled() {
			self.log.Infof("[identity]a recovery's admission is signed and its post goes again: %s", err)
		}
		entry = nil
	}
	record.LandedAt = entry.GetVersion()
	recoveryCatchUp(ctx, authority)
	return record, entry, nil
}

// The member of this device's client token, whose binding in effect at authority is keys'. A wrong code counts as a try.
func (self *Sidecar) recoveryMember(authority SidecarAuthority, keys *RecoveryKeys) (Id, error) {
	secrets := self.currentCoreSecrets()
	if secrets == nil {
		return Id{}, ErrSidecarNoIdentity
	}
	byJwt, err := loadSidecarByJwt(secrets)
	if err != nil {
		return Id{}, err
	}
	memberId, ok := sidecarJwtRecoveryMemberId(byJwt)
	if !ok {
		return Id{}, fmt.Errorf("%w: the client token names no member", ErrSidecarRecoveryUnbound)
	}
	// the binding in effect: none once a cascade voided the member's, which restores no earlier code (QD-1034)
	binding := authority.CurrentBinding(memberId)
	if binding == nil {
		return Id{}, ErrSidecarRecoveryNoBinding
	}
	if err := self.instance.checkRecoveryCode(keys.KeySha256(), binding.GetKeySha256(), ErrSidecarRecoveryUnbound); err != nil {
		return Id{}, err
	}
	return memberId, nil
}

// What §7.9's recovery anchor checks.
type recoveryCodeAnchorArgs struct {
	log *SidecarRecoveryLog
	// the head the newest base names, read under the config group's key the recovery opened
	head *ConfigHead
	// the key of each generation the ladder reaches from that key, nil for one it does not
	keyAt     func(generation uint64) *EvsRepoKey
	networkId Id
	memberId  Id
	// the 1,984-byte signing public key the code derives
	signingPublicKey []byte
	xwingPublicKey   []byte
}

// The config keys a recovery's ladder reaches, as a binding's sealed body opens under them.
type recoveryAnchorKeys struct {
	keyAt func(generation uint64) *EvsRepoKey
}

// A binding's body is only opened here, never sealed.
func (self *recoveryAnchorKeys) CurrentConfigKey(ctx context.Context) (*EvsRepoKey, error) {
	return nil, fmt.Errorf("%w: a recovery anchor seals nothing", ErrGkmKeyMissing)
}

// The key of a generation the ladder reaches, nil for one it does not.
func (self *recoveryAnchorKeys) ConfigKeyAt(generation uint64) *EvsRepoKey {
	if self.keyAt == nil {
		return nil
	}
	return self.keyAt(generation)
}

// The binding a record carries, as a RecoveryBind or RecoveryRebind of memberId to keySha256, on its own or as the
// statement of an AuthorityProposal, as an AdminSet member's binding goes where k > 1 (§7.9's several row): its type
// and statement bytes, false for any other record.
func recoveryBindingOfRecord(kind uint32, body []byte, memberId Id, keySha256 []byte) (bridge.SignedType, []byte, bool) {
	if kind != bridge.AuthEntryKindStatement {
		return 0, nil, false
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(body, signed) != nil {
		return 0, nil, false
	}
	signedType := bridge.SignedType(signed.GetType())
	statementBytes := signed.GetBody()
	if signedType == bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL {
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(statementBytes, proposal) != nil {
			return 0, nil, false
		}
		signedType, statementBytes = bridge.SignedType(proposal.GetStatementType()), proposal.GetStatement()
	}
	var boundMemberId []byte
	var boundKeySha256 []byte
	switch signedType {
	case bridge.SignedType_SIGNED_RECOVERY_BIND:
		bind := &protocol.RecoveryBind{}
		if proto.Unmarshal(statementBytes, bind) != nil {
			return 0, nil, false
		}
		boundMemberId, boundKeySha256 = bind.GetMemberId(), bind.GetSigningKeySha256()
	case bridge.SignedType_SIGNED_RECOVERY_REBIND:
		rebind := &protocol.RecoveryRebind{}
		if proto.Unmarshal(statementBytes, rebind) != nil {
			return 0, nil, false
		}
		boundMemberId, boundKeySha256 = rebind.GetMemberId(), rebind.GetSigningKeySha256()
	default:
		return 0, nil, false
	}
	if !bytes.Equal(boundMemberId, memberId.Bytes()) || !bytes.Equal(boundKeySha256, keySha256) {
		return 0, nil, false
	}
	return signedType, statementBytes, true
}

// §7.9's recovery anchor, §5.6's genesis row steps 2 and 3, on the head the config group's key opened. nil when the
// head is the verified log's and the code's binding on its chain carries a genesis_sig, under the code's signing key,
// over this network and SHA-256 of the head's genesis; an error wrapping ErrGkmRecoveryAnchor when either fails, which
// stops recovery for good; any other error when the check could not run.
func checkRecoveryCodeAnchor(args *recoveryCodeAnchorArgs) error {
	failed := func(why string, cause error) error {
		if cause == nil {
			return fmt.Errorf("%w: %s", ErrGkmRecoveryAnchor, why)
		}
		return fmt.Errorf("%w: %s: %w", ErrGkmRecoveryAnchor, why, cause)
	}
	log := args.log
	if log == nil || log.Base == nil || log.BasePin == nil {
		return errors.New("recovery anchor: the verified log stands at no base")
	}
	if args.head == nil {
		return errors.New("recovery anchor: no config head was read")
	}
	if len(args.signingPublicKey) != bridge.SigningPublicKeySize {
		// erased or malformed keys decide nothing about the network
		return fmt.Errorf("recovery anchor: a signing key of %d bytes", len(args.signingPublicKey))
	}
	foldedThrough := log.Base.GetFoldedThrough()
	if foldedThrough+1 < log.HeldFrom {
		// the head's records end before the first entry the log holds, so no chain links them
		return fmt.Errorf("recovery anchor: the log holds no entry at or before %d, where the head's records end", foldedThrough+1)
	}

	// 2 the head is the verified log's: the genesis the log starts from, and records chaining from it to the entries
	// the log holds
	folded := []ConfigFoldRecord{}
	tail := []ConfigFoldRecord{}
	for _, record := range log.Held {
		if record.N <= foldedThrough {
			folded = append(folded, record)
		} else {
			tail = append(tail, record)
		}
	}
	check := &ConfigHeadCheck{
		Header:         log.Base,
		Folded:         folded,
		FoldedKnown:    true,
		GenesisChain:   log.GenesisChain,
		FoldedFrom:     log.HeldFrom,
		FirstPrevChain: log.HeldPrevChain,
	}
	if _, err := CheckConfigBase(args.head, check, nil); errors.Is(err, ErrConfigHeadUnavailable) {
		// a head file kept on disk that did not read (owner decision 815): the check did not run
		return fmt.Errorf("recovery anchor: %w", err)
	} else if err != nil {
		return failed("the config head is not the verified log's", err)
	}
	genesis, signedGenesis := args.head.Genesis()
	if !bytes.Equal(genesis.GetNetworkId(), args.networkId.Bytes()) {
		return failed("the genesis is another network's", nil)
	}
	genesisSha256 := sha256.Sum256(signedGenesis)

	// 3 the code's binding on that chain, the newest record of it, and its genesis_sig over that genesis: the head's
	// records through foldedThrough, which the check held its folds to, walked a fold at a time, each fold let go
	// before the next (owner decision 815), then the log's tail
	keySha256 := RecoveryKeySha256(args.signingPublicKey)
	binding := log.Bindings[args.memberId]
	member := &bridge.MemberRow{MemberId: args.memberId.Bytes(), RecoveryKeySha256: keySha256, Bindings: []*bridge.RecoveryBindingRow{binding}}
	recovery := newConfigRecoveryWalk([]*bridge.MemberRow{member})
	err := args.head.eachRecord(func(record *protocol.ConfigRecord) bool {
		recovery.add(record)
		return true
	})
	if errors.Is(err, ErrConfigHeadUnavailable) {
		return fmt.Errorf("recovery anchor: %w", err)
	} else if err != nil {
		return failed("the config head's records", err)
	}
	if binding == nil || !bytes.Equal(binding.GetKeySha256(), keySha256) {
		return failed("the code is no longer the member's current binding", nil)
	}
	for _, r := range tail {
		recovery.add(&protocol.ConfigRecord{N: r.N, Kind: r.Kind, Body: r.Body})
	}
	statement := recovery.bodies()[args.memberId]
	if statement == nil {
		return failed("the effective binding is missing from the verified chain", nil)
	}
	_, _, body, err := openRecoveryBindBody(statement.kind, statement.body, &recoveryAnchorKeys{keyAt: args.keyAt}, args.networkId, nil)
	switch {
	case errors.Is(err, ErrConfigSealGenerationMissing):
		return fmt.Errorf("recovery anchor: %w", err)
	case err != nil:
		return failed("the binding's sealed body does not open to this code's keys", err)
	}
	if len(args.xwingPublicKey) != 0 && !bytes.Equal(body.GetXwingPublicKey(), args.xwingPublicKey) {
		return failed("the binding names another X-Wing public key", nil)
	}
	if !bytes.Equal(body.GetSigningPublicKey(), args.signingPublicKey) {
		return failed("the binding's body names another signing key", nil)
	}
	if err := VerifyRecoveryGenesisSig(args.signingPublicKey, args.networkId, genesisSha256[:], body.GetGenesisSig()); err != nil {
		return failed("the binding's genesis_sig does not sign this genesis", err)
	}
	return nil
}

// The verifier's judgment of a statement at its tip now, keeping nothing (SidecarStatementJudge).
func (self *ConfigAuthority) JudgeStatement(signedBytes []byte) error {
	self.client.followLock.Lock()
	defer self.client.followLock.Unlock()
	log := self.client.configLog.Load()
	if log == nil {
		return ErrConfigClientClosed
	}
	return configJudgeStatement(log, signedBytes, self.statementTime())
}

// A recovery candidate is signed against the sequencer's clock and judged locally before posting.
func (self *ConfigAuthority) statementTime() time.Time {
	if self.client.args != nil {
		if source, ok := self.client.args.Projection.(interface{ statementTime() time.Time }); ok {
			return source.statementTime()
		}
	}
	return self.client.clock.Now()
}

// What §7.9's recovery anchor reads of the verified log (SidecarRecoveryLogView).
func (self *ConfigAuthority) RecoveryLog() (*SidecarRecoveryLog, error) {
	self.client.followLock.Lock()
	defer self.client.followLock.Unlock()
	log := self.client.configLog.Load()
	if log == nil {
		return nil, ErrConfigClientClosed
	}
	return configRecoveryLog(log)
}

// ConfigLog.Check of a statement sequenced now, or at the log's newest time when now is behind it: its refusal, nil
// for one that takes effect.
func configJudgeStatement(log *ConfigLog, signedBytes []byte, now time.Time) error {
	timeMs := max(now.UnixMilli(), log.State().TimeMs())
	return log.Check(signedBytes, timeMs).Refusal
}

// The anchor's view of a log: its genesis, newest base and every entry it keeps, as records. For the log's applying
// goroutine, or under the lock that serializes it, as Retained is.
func configRecoveryLog(log *ConfigLog) (*SidecarRecoveryLog, error) {
	state := log.State()
	if state.base == nil {
		return nil, errors.New("recovery anchor: the log stands at no base")
	}
	if len(log.kept) == 0 {
		return nil, errors.New("recovery anchor: the log keeps no entry")
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return nil, fmt.Errorf("recovery anchor: the genesis's config_repo_id: %w", err)
	}
	held, ok := log.foldedRecords(log.keptFrom, state.n)
	if !ok {
		return nil, errors.New("recovery anchor: the log does not keep every entry from its retention point")
	}
	prevChain := log.kept[0].entry.GetPrevChain()
	if len(prevChain) != sha256.Size {
		return nil, errors.New("recovery anchor: the first kept entry's prev_chain")
	}
	bindings := map[Id]*bridge.RecoveryBindingRow{}
	for _, memberId := range state.MemberIds() {
		if binding := state.CurrentBinding(memberId); binding != nil {
			bindings[memberId] = proto.Clone(binding).(*bridge.RecoveryBindingRow)
		}
	}
	return &SidecarRecoveryLog{
		Bindings:      bindings,
		NetworkId:     log.networkId,
		ConfigRepoId:  configRepoId,
		GenesisChain:  bridge.GenesisChain(log.signedGenesis),
		Base:          proto.Clone(state.base.header).(*bridge.ProjectionHeader),
		BasePin:       &bridge.AuthPin{Version: state.base.n, Chain: bytes.Clone(state.base.chain[:])},
		Tip:           state.Pin(),
		HeldFrom:      log.keptFrom,
		HeldPrevChain: [sha256.Size]byte(prevChain),
		Held:          held,
	}, nil
}

// Returns the tip copied under the follower lock. Hosts supplying only retained records can
// recover the same pin from the first entry's previous chain and the complete retained suffix.
func (self *SidecarRecoveryLog) anchorTip() (*bridge.AuthPin, error) {
	if self.Tip != nil {
		return self.Tip, nil
	}
	if len(self.Held) == 0 {
		return nil, errors.New("recovery anchor: no retained entries for the verified tip")
	}
	chain := self.HeldPrevChain
	for _, r := range self.Held {
		next, err := bridge.AuthChainDigest(r.N, chain[:], r.Kind, r.TimeMs, r.Body)
		if err != nil {
			return nil, err
		}
		chain = next
	}
	return &bridge.AuthPin{Version: self.Held[len(self.Held)-1].N, Chain: chain[:]}, nil
}
