//go:build !ios_extension && !sidecar_http

// QD-1759, §§7.10 and 24.7. The journal's append and spool are deliberately
// asynchronous. The session's claim instead uses the same vault's encrypted
// main ref and a direct path CAS. A queued write cannot grant a lease.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	ErrSessionClaimUnavailable = errors.New("session claim unavailable")
	ErrSessionClaimHeld        = errors.New("session already held")

	// The device that holds the store gave no answer, so it neither confirmed the claim nor refused it. It grants
	// nothing to a harness that asks for a claim, and takes nothing from one that has it (harness_session_lease.go).
	errSessionClaimStoreAway = fmt.Errorf("%w: the store's holder is away", ErrSessionClaimUnavailable)
	// The member has no vault, and this device files none without their yes, as ur daemon's.
	errSessionClaimNoVault = fmt.Errorf("%w: you have no vault yet, where your sessions are kept. Run ur harness at a terminal, which asks to make it", ErrSessionClaimUnavailable)
	// A store that no other device holds gave no answer in time, as on a device too busy to send the request, or the
	// vault's other writers overtook the read of it. A lease asks it again, and its term is not extended.
	errSessionClaimUnanswered = fmt.Errorf("%w: the store gave no answer", ErrSessionClaimUnavailable)
	// The store answered, but the vault's other writers overtook each read or plan: asked again at once, it can answer.
	errSessionClaimOvertaken = fmt.Errorf("%w that others had not overtaken", errSessionClaimUnanswered)
	// The network's store is read-only until it is paid for, whichever device writes, so no device can take a session
	// either. A lease outlives it as it does an absent holder, since local models run in every state of the balance.
	errSessionClaimStoreReadOnly = fmt.Errorf("%w: your storage is read-only until it is paid for", ErrSessionClaimUnavailable)
	// The store gave no answer to a start's read or write of the agent's card (DESIGN-COMPUTE 7.5), so nothing began.
	errSessionStartUnanswered = fmt.Errorf("%w: the store gave no answer, and an agent starts only once it does. Try again then", ErrSessionClaimUnavailable)
	// The session's claim is of another version than the write was made for. Whose that is only a read tells.
	errSessionClaimMoved = fmt.Errorf("%w: it was written since it was read", ErrSessionClaimUnavailable)
)

// The holder's verified device identity. A claimant may show this error to
// the person, but must not log it or give it to a model.
type SessionClaimHeldError struct {
	Holder Id
}

// Names the current holder in a private refusal.
func (self *SessionClaimHeldError) Error() string {
	return fmt.Sprintf("%s by device:%s", ErrSessionClaimHeld, self.Holder)
}

// Preserves the typed refusal through ordinary error handling.
func (self *SessionClaimHeldError) Unwrap() error {
	return ErrSessionClaimHeld
}

// A claim that could not be read or written, with why. The text doesn't name the cause: it can end up with a model.
type sessionClaimError struct {
	// One of the errors above that says what became of the claim, nil for ErrSessionClaimUnavailable.
	kind  error
	cause error
}

// The kind's own text, which leaves the cause out.
func (self *sessionClaimError) Error() string {
	return cmp.Or(self.kind, ErrSessionClaimUnavailable).Error()
}

// Matches ErrSessionClaimUnavailable and the kind.
func (self *sessionClaimError) Is(target error) bool {
	return target == ErrSessionClaimUnavailable || self.kind != nil && errors.Is(self.kind, target)
}

// The underlying cause.
func (self *sessionClaimError) Unwrap() error {
	return self.cause
}

// Why an agent did not start whose registration failed with err. The person reads that their store gave no answer, not
// which request it was, and whoever starts agents by itself asks again as for a claim. A holder that is away says so
// itself (EvsHolderOfflineError), and a refusal is the store's answer.
func sessionStartFailure(err error) error {
	if _, offline := EvsHolderOfflineOf(err); offline || !StoreUnanswered(err) {
		return err
	}
	return &sessionClaimError{kind: errSessionStartUnanswered, cause: err}
}

// The signed push identifies the holder independently of these sealed bytes.
// A release is another version of exactly the same claim, marked free. It
// never deletes a successor or resets a path version.
type sessionClaim struct {
	Format         int   `json:"format"`
	RunId          Id    `json:"run"`
	Holder         Id    `json:"holder"`
	LeaseId        Id    `json:"lease"`
	DurationMillis int64 `json:"duration_ms"`
	Released       bool  `json:"released"`
}

// One owner-only file per fixed session id on the main ref.
func sessionClaimPath(runId Id) string {
	return "session-claims/" + runId.String()
}

// One file per device, written as it begins to wait for a session that another claim holds. That the store took it is all
// it says, and nothing reads it.
const sessionTakerDirectory = "session-claims/takers"

// What a taker's file holds: the device that wrote it.
type sessionTaker struct {
	Format int `json:"format"`
	Device Id  `json:"device"`
}

// A current enrollment and one store selection. In particular, an island
// change or a new enrollment in the same network invalidates observations.
type sessionClaimVault struct {
	repo       *EvsRepo
	device     Id
	enrollment *Id
	swapped    <-chan struct{}
	admitted   func(write bool) bool
	// Closed as this device next loses or regains its link to the device that holds the store. Nil, as its answer is,
	// where no other device holds it.
	holderMoved func() <-chan struct{}
	// Only a verified external session uses the attached namespace. The
	// binding is rechecked independently of this vault's own authority.
	attached func(context.Context) bool
	// The runs that the store was told nothing of: a claim is the first word of one (record_untold.go).
	untold *recordUntoldRuns
}

// Never let an adapter collide with a native run having the same 16 bytes.
func (self *sessionClaimVault) path(runId Id) string {
	if self.attached != nil {
		return "session-claims/attached/" + runId.String()
	}
	return sessionClaimPath(runId)
}

// Only the current device can name its session vault and store.
func (self *Sidecar) sessionClaimVault() (*sessionClaimVault, error) {
	enrollment := self.recordEnrollment()
	record, err := self.Record()
	if enrollment == nil || err != nil {
		return nil, ErrSessionClaimUnavailable
	}
	reader := record.SessionReader()
	vaultId, err := reader.VaultId()
	client := self.EvsClient()
	if err != nil || vaultId == (Id{}) || client == nil || client.NetworkId() != *enrollment {
		return nil, ErrSessionClaimUnavailable
	}
	device := record.writer.sidecarId
	vault := &sessionClaimVault{
		repo: client.Repo(vaultId), device: device, enrollment: enrollment,
		swapped: client.http.endpointSwapped(), holderMoved: client.holderChanged, untold: record.writer.untold,
		admitted: func(write bool) bool {
			if self.recordEnrollment() != enrollment || self.EvsClient() != client {
				return false
			}
			current, err := reader.VaultId()
			if err != nil || current != vaultId {
				return false
			}
			auth := record.writer.auth()
			return !recordIsTeamLog(auth, vaultId) && auth.Reads(vaultId, device) &&
				(!write || recordVaultWriter(auth, vaultId, device))
		},
	}
	if !vault.current(false) {
		return nil, ErrSessionClaimUnavailable
	}
	return vault, nil
}

// Whether the network revoked deviceId, by the last state that this device verified.
func (self *Sidecar) isDeviceRevoked(deviceId Id) bool {
	state, err := self.configState()
	if err != nil || state == nil {
		return false
	}
	device := state.Sidecar(deviceId)
	return device != nil && device.Row.GetRevokedAt() != 0
}

// The same, for a run under this lease.
func (self *harnessSessionLease) isRevoked(deviceId Id) bool {
	return self != nil && self.claims.isRevoked != nil && self.claims.isRevoked(deviceId)
}

// Makes this device's member's vault for the first session they start, where no device of theirs has one: §11.12's first
// device with something to write, as a browser that is the first device of an island of its own. The session's claim is
// written there before the run's first entry, so the record's push loop, which makes a vault for an entry that waits,
// would never be asked. A vault that is being made, by this device's keeper or by another device, is waited for until
// it is finished and this device has its key, both within a bound. A refusal where this device files none by itself
// (record_vault.go), as a daemon nobody confirmed anything to.
func (self *Sidecar) makeSessionVault(ctx context.Context) error {
	record, err := self.Record()
	if err != nil {
		return err
	}
	if _, err := record.SessionReader().VaultId(); errors.Is(err, errRecordNoVault) {
		return self.fileMemberVault(ctx)
	} else if err != nil {
		return err
	}
	if err := self.awaitVaultFinished(ctx); err != nil {
		return err
	}
	if waits, err := self.awaitMemberVaultKey(ctx); err != nil || !waits {
		return err
	}
	return ErrEvsFirstKeyWaits
}

// Revalidates the original writer or reader and its store selection.
func (self *sessionClaimVault) current(write bool) bool {
	select {
	case <-self.swapped:
		return false
	default:
	}
	if self.repo.Client().args.Identity == nil {
		return false
	}
	identity := self.repo.Client().args.Identity()
	return identity != nil && identity.SidecarId == self.device && self.device != (Id{}) &&
		identity.NetworkId == self.repo.Client().NetworkId() && self.admitted(write)
}

// The next change of the link to the store's holder.
func (self *sessionClaimVault) moved() <-chan struct{} {
	if self.holderMoved == nil {
		return nil
	}
	return self.holderMoved()
}

// What a read or a write that failed with err says of the claim. Any answer counts, a refusal too, but one that the
// vault's other writers overtook each time says nothing of the claim, whichever device holds the store, and neither does
// a 429, which refuses nothing: the store, or the balancer before it, is busy and is asked again later. Nor does a
// request that never went, since api gave no token for it now, or gkm no key. Another device's silence can last, so a
// lease outlives it. A store URnetwork hosts and one this device holds are answerable at once, so their silence is asked
// again within the lease's term and never past it. So is another device's where the time ended after it had answered a
// part of the read or the write, as where others overtook its first tries: it is not away.
func (self *sessionClaimVault) failure(ctx context.Context, endpoint *evsHttpEndpoint, err error) error {
	return &sessionClaimError{kind: self.failureKind(ctx, endpoint, err), cause: cmp.Or(err, ctx.Err())}
}

// See failure.
func (self *sessionClaimVault) failureKind(ctx context.Context, endpoint *evsHttpEndpoint, err error) error {
	if evsWriteOvertaken(err) || evsReadOvertaken(err) {
		return errSessionClaimOvertaken
	}
	if ctx.Err() == nil && !harnessStoreAway(err) {
		if StoreUnanswered(err) {
			return errSessionClaimUnanswered
		}
		// this can end a run, which would else close with no word in the log of why
		self.repo.Client().log.Warningf("[harness]the store refused a session's claim: %v", err)
		return ErrSessionClaimUnavailable
	}
	if _, ok := self.repo.Client().cacheHolderOf(endpoint); ok && (ctx.Err() == nil || !evsQueueEndpointAnswered(ctx)) {
		return errSessionClaimStoreAway
	}
	return errSessionClaimUnanswered
}

// Reads one fresh verified version. Unknown fields, duplicate fields and
// noncanonical encodings are refused rather than treating the file as absent.
func (self *sessionClaimVault) read(ctx context.Context, runId Id, settings *HarnessSettings) (*sessionClaim, uint64, error) {
	claim, version, _, err := self.readWithBreak(ctx, runId, settings)
	return claim, version, err
}

// read, and for how long at least the store has taken this network's writes without a break, 0 where it did not say
// (EvsReadArgs.takesWritesMs).
func (self *sessionClaimVault) readWithBreak(ctx context.Context, runId Id, settings *HarnessSettings) (*sessionClaim, uint64, uint64, error) {
	ctx, endpoint := self.repo.Client().http.withQueueEndpoint(ctx)
	if runId == (Id{}) || !self.current(false) || settings.SessionClaimByteCount <= 0 {
		return nil, 0, 0, ErrSessionClaimUnavailable
	}
	buffer := &approvalNoticeBuffer{limit: settings.SessionClaimByteCount}
	var takesWritesMs uint64
	info, err := self.repo.ReadHead(ctx, &EvsReadArgs{
		Path: self.path(runId), Fresh: true, NoWait: true, MaxByteCount: int64(settings.SessionClaimByteCount), takesWritesMs: &takesWritesMs,
	}, buffer)
	if !self.current(false) {
		return nil, 0, 0, ErrSessionClaimUnavailable
	}
	if ctx.Err() == nil && errors.Is(err, ErrEvsPathAbsent) {
		return nil, 0, takesWritesMs, nil
	}
	if ctx.Err() != nil || err != nil {
		return nil, 0, 0, self.failure(ctx, endpoint, err)
	}
	if info != nil && info.Offline != nil {
		// this device's copy, which can't say who holds the session now
		return nil, 0, 0, &sessionClaimError{kind: errSessionClaimStoreAway, cause: ErrStorageHolderOffline}
	}
	var claim sessionClaim
	if info == nil || info.Version == 0 || info.IgnoredAbove != 0 || info.RuleState != "" || info.Drop != nil || len(buffer.data) > settings.SessionClaimByteCount ||
		json.Unmarshal(buffer.data, &claim) != nil || claim.Format != 1 || claim.RunId != runId ||
		claim.Holder == (Id{}) || claim.Holder != info.SignerSidecarId || claim.LeaseId == (Id{}) ||
		claim.DurationMillis <= 0 || claim.DurationMillis > settings.SessionClaimMaxDuration.Milliseconds() {
		return nil, 0, 0, ErrSessionClaimUnavailable
	}
	canonical, err := json.Marshal(&claim)
	if err != nil || !bytes.Equal(canonical, buffer.data) {
		return nil, 0, 0, ErrSessionClaimUnavailable
	}
	return &claim, info.Version, takesWritesMs, nil
}

// What a claim's write that ended with err says, where refusal is the store's answer to it and the read before it said
// takesWritesMs. A store that is read-only until the network pays keeps each push that it refuses for that, and once it
// keeps as many as it may it has every push of the vault wait and says no more why (EVS_REFUSAL_WAIT). The read says it
// still.
func (self *sessionClaimVault) unpaid(takesWritesMs uint64, refusal error, err error) error {
	if err == nil || takesWritesMs != 1 || !evsHasPushesWait(refusal) || !self.current(true) {
		return err
	}
	return &sessionClaimError{kind: errSessionClaimStoreReadOnly, cause: refusal}
}

// Whether the store refused a push only for those it refused before, of which it keeps no more for now.
func evsHasPushesWait(refusal error) bool {
	return IsEvsRefusal(refusal, protocol.EvsRefusalCode_EVS_REFUSAL_WAIT)
}

// Each attempt and each response belong to the selected store. A later
// enrollment, a write refusal, and an ambiguous result grant no rights.
func (self *sessionClaimVault) write(ctx context.Context, claim sessionClaim, version uint64, settings *HarnessSettings) (uint64, error) {
	data, err := json.Marshal(&claim)
	if err != nil || len(data) > settings.SessionClaimByteCount || !self.current(true) || claim.Holder != self.device {
		return 0, ErrSessionClaimUnavailable
	}
	attached := claim.Released || self.attached == nil || self.attached(ctx)
	if ctx.Err() != nil {
		// the time ended before the store was asked, so nothing refused the claim
		return 0, errSessionClaimUnanswered
	}
	if !attached {
		return 0, ErrSessionClaimUnavailable
	}
	if err := self.untold.tell(claim.RunId); err != nil {
		return 0, &sessionClaimError{cause: err}
	}
	return self.put(ctx, self.path(claim.RunId), data, &version)
}

// Shows that the store takes this device's writes now, with one that changes nothing of any claim. It is of a claim's own
// kind and size, so a store that would refuse a claim refuses it too.
func (self *sessionClaimVault) showWritable(ctx context.Context) error {
	data, err := json.Marshal(&sessionTaker{Format: 1, Device: self.device})
	if err != nil || !self.current(true) || self.attached != nil && !self.attached(ctx) || ctx.Err() != nil {
		return ErrSessionClaimUnavailable
	}
	_, err = self.put(ctx, sessionTakerDirectory+"/"+self.device.String(), data, nil)
	return err
}

// The version that one push of content at path landed at, held to version where one is given, or what the store's answer
// says of a claim.
func (self *sessionClaimVault) put(ctx context.Context, path string, content []byte, version *uint64) (uint64, error) {
	ctx, endpoint := self.repo.Client().http.withQueueEndpoint(ctx)
	result, overtaken, err := self.writePath(ctx, path, content, version)
	if !self.current(true) {
		return 0, ErrSessionClaimUnavailable
	}
	if ctx.Err() == nil && IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT) {
		return 0, &sessionClaimError{kind: errSessionClaimStoreReadOnly, cause: err}
	}
	if ctx.Err() != nil && overtaken {
		// the time ended in a later try, but the store had answered: another device that holds it is not away, and an
		// absent holder's lease would go on past the term in which no other device can take the session
		return 0, &sessionClaimError{kind: errSessionClaimUnanswered, cause: cmp.Or(err, ctx.Err())}
	}
	var conflict *EvsPathConflictError
	if ctx.Err() == nil && errors.As(err, &conflict) && 0 < len(conflict.Paths) {
		return 0, &sessionClaimError{kind: errSessionClaimMoved, cause: err}
	}
	if ctx.Err() != nil || err != nil {
		return 0, self.failure(ctx, endpoint, err)
	}
	if result == nil || len(result.PathVersions) != 1 || result.PathVersions[0] == 0 || version != nil && result.PathVersions[0] <= *version {
		return 0, ErrSessionClaimUnavailable
	}
	return result.PathVersions[0], nil
}

// One push that writes content at path, held to version where one is given. Where many agents work in one vault at once,
// their writes can overtake every plan one write makes: it is made again for as long as ctx lasts, and overtaken says that
// it was.
func (self *sessionClaimVault) writePath(ctx context.Context, path string, content []byte, version *uint64) (result *EvsWritePathsResult, overtaken bool, err error) {
	for {
		result, err = self.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
			Path: path, Content: bytes.NewReader(content), IfVersion: version,
			Options: &EvsWriteOptions{Versioning: EvsVersioningOff},
		}}})
		if !evsWriteOvertaken(err) && !evsReadOvertaken(err) {
			return result, overtaken, err
		}
		overtaken = true
		if ctx.Err() != nil || !self.current(true) {
			return result, overtaken, err
		}
	}
}

// The taker never compares its wall clock to a different device's clock.
// Only successive fresh reads of an unchanged version for a full local term
// can establish expiry. Forgetting an observation merely starts a new wait.
// While the store's holder is away no harness can renew, so the time before
// it came back counts for nothing. Neither can one while the store is
// read-only until the network pays: the term counts from a write of this
// device's own that the store took, and from the end of a read-only period
// that began after it, which the store's answer to the read tells.
type sessionClaimObservation struct {
	attached   bool
	enrollment *Id
	swapped    <-chan struct{}
	moved      <-chan struct{}
	vaultId    Id
	version    uint64
	claim      sessionClaim
	since      time.Time
	// when the store had taken a write of this device's since then, zero while none shows that it takes them
	writable time.Time
	// since when it has taken writes without a break, by its answer to the last read, zero where an older store says nothing
	takesWritesSince time.Time
}

// A single harness shares its observation history with its session views.
type harnessSessionClaims struct {
	open func() (*sessionClaimVault, error)
	// Makes the member's vault where no device of theirs has yet, for the first session they start, and waits for one that
	// is being made. Nil does neither.
	makeVault func(ctx context.Context) error

	clock    Clock
	settings *HarnessSettings
	owner    context.Context // The native Sidecar's lifetime, when installed on one.
	silence  *storeSilence   // Shared with the settings file's reads, nil for none.
	// Whether a device of the person was revoked; nil for a harness that no Sidecar has, which knows of none.
	isRevoked func(deviceId Id) bool

	stateLock    sync.Mutex
	observations map[Id]sessionClaimObservation
	// the last write of a claim, where the store refused it as read-only until the network pays (harness_session_unpaid.go)
	unpaid *sessionClaimUnpaid
	// the last session that this device took and gave back, with the claim that stood there before (harness_session_switch.go)
	givenBack *sessionClaimGivenBack
	pending   map[*harnessSessionLease]bool
	drained   chan struct{}
}

// Count a claim from before its first write through its final release.
// The agent list alone misses both pending starts and agents already
// removed from that list while their release is in flight.
func (self *harnessSessionClaims) begin(lease *harnessSessionLease) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.drained != nil || self.owner != nil && self.owner.Err() != nil {
		return false
	}
	if self.pending == nil {
		self.pending = map[*harnessSessionLease]bool{}
	}
	self.pending[lease] = true
	return true
}

// An unsuccessful attempt or the end of a release retires only its own slot.
func (self *harnessSessionClaims) finish(lease *harnessSessionLease) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pending[lease] {
		delete(self.pending, lease)
		if self.drained != nil && len(self.pending) == 0 {
			close(self.drained)
		}
	}
}

// Seal admission atomically with the count. No work means no wait.
func (self *harnessSessionClaims) seal() <-chan struct{} {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.drained == nil {
		self.drained = make(chan struct{})
		if len(self.pending) == 0 {
			close(self.drained)
		}
	}
	if len(self.pending) == 0 {
		return nil
	}
	return self.drained
}

// A lease can still own its version while new work is refused.
func (self *harnessSessionClaims) stopping() bool {
	if self == nil {
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.drained != nil || self.owner != nil && self.owner.Err() != nil
}

// Has the wait before the session may be taken from its holder begin anew at the next read.
func (self *harnessSessionClaims) forget(runId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.observations, runId)
}

// Reads a fresh claim, remembering only an uninterrupted version.
func (self *harnessSessionClaims) observe(ctx context.Context, vault *sessionClaimVault, runId Id) (Id, uint64, error) {
	holder, read, err := self.observeClaim(ctx, vault, runId)
	return holder, read.version, err
}

// The same with the read itself, which is empty where it failed.
func (self *harnessSessionClaims) observeClaim(ctx context.Context, vault *sessionClaimVault, runId Id) (Id, *sessionClaimRead, error) {
	read, err := self.read(ctx, vault, runId)
	if err != nil {
		return Id{}, &sessionClaimRead{}, err
	}
	return self.heldBy(vault, runId, read), read, nil
}

// One fresh read of a claim, nil for none, and what the store said with it.
type sessionClaimRead struct {
	claim   *sessionClaim
	version uint64
	// The next change of the link to the store's holder, and the time, both from before the read.
	moved <-chan struct{}
	begun time.Time
	// For how long the store has taken writes (sessionClaimVault.readWithBreak).
	takesWritesMs uint64
}

// Reads a claim for heldBy.
func (self *harnessSessionClaims) read(ctx context.Context, vault *sessionClaimVault, runId Id) (*sessionClaimRead, error) {
	read := &sessionClaimRead{moved: vault.moved(), begun: self.clock.Now()}
	var err error
	read.claim, read.version, read.takesWritesMs, err = vault.readWithBreak(ctx, runId, self.settings)
	if err != nil {
		// a store that answered took renewals too, so a read that others overtook leaves the wait as it was
		if !errors.Is(err, errSessionClaimOvertaken) {
			self.forget(runId)
		}
		return nil, err
	}
	self.heard(vault, read.takesWritesMs)
	return read, nil
}

// Who holds a claim just read, zero for nobody: absent, released, or unchanged for its whole term.
func (self *harnessSessionClaims) heldBy(vault *sessionClaimVault, runId Id, read *sessionClaimRead) Id {
	claim, version := read.claim, read.version
	now, writes := self.clock.Now(), vault.current(true)
	var takesWritesSince time.Time
	if read.takesWritesMs != 0 {
		// an elapsed time, so no two clocks are compared. Counted back from after the answer, it is never too early, and
		// one longer than any claim's term says no more than that
		elapsed := min(read.takesWritesMs, uint64(self.settings.SessionClaimMaxDuration.Milliseconds()))
		takesWritesSince = now.Add(-time.Duration(elapsed) * time.Millisecond)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if claim == nil || claim.Released || claim.DurationMillis == sessionClaimBackMillis {
		delete(self.observations, runId)
		return Id{}
	}
	seen, ok := self.observations[runId]
	interrupted := false
	select {
	case <-seen.moved:
		interrupted = true
	default:
	}
	if ok && !interrupted && seen.attached == (vault.attached != nil) && seen.enrollment == vault.enrollment && seen.swapped == vault.swapped && seen.vaultId == vault.repo.RepoId() &&
		seen.version == version && seen.claim == *claim && !now.Before(seen.since) {
		seen.takesWritesSince = takesWritesSince
		if read.takesWritesMs == 1 {
			// the store refuses writes now, or did just now: only another write of this device's shows that it takes them
			seen.writable = time.Time{}
		}
		self.observations[runId] = seen
		since := seen.writable
		if !writes {
			// a device that may not write here can take no session, and only shows who holds this one
			since = seen.since
		}
		// the term has to have passed before the store answered, which says nothing of what it refuses from then on
		if !since.IsZero() && seen.left(since, read.begun) <= 0 {
			return Id{}
		}
	} else if self.settings.SessionClaimObservationCount > 0 {
		if self.observations == nil {
			self.observations = make(map[Id]sessionClaimObservation)
		}
		if !ok && len(self.observations) >= self.settings.SessionClaimObservationCount {
			var oldest Id
			for id, prior := range self.observations {
				if oldest == (Id{}) || prior.since.Before(self.observations[oldest].since) {
					oldest = id
				}
			}
			delete(self.observations, oldest)
		}
		self.observations[runId] = sessionClaimObservation{
			attached: vault.attached != nil, enrollment: vault.enrollment, swapped: vault.swapped, moved: read.moved, vaultId: vault.repo.RepoId(),
			version: version, claim: *claim, since: now, takesWritesSince: takesWritesSince,
		}
	}
	return claim.Holder
}

// How long a device that waits must see the claim unchanged.
func (self *sessionClaimObservation) term() time.Duration {
	return time.Duration(self.claim.DurationMillis) * time.Millisecond
}

// What is left at now of a wait that counts from since, or from the end of the store's last read-only period where that
// is later.
func (self *sessionClaimObservation) left(since time.Time, now time.Time) time.Duration {
	if since.Before(self.takesWritesSince) {
		since = self.takesWritesSince
	}
	return self.term() - now.Sub(since)
}

// Has this device's wait for each of these sessions count from now on, where none counts yet: one small write shows that
// the store takes writes, in which a holder that runs on could renew. A store that was read-only refused the holder's
// renewals, and leaves the run its term from the last of them, so what a device saw before a write of its own landed shows
// no lapse (QD-2094). Later looks at the same claims write nothing.
func (self *harnessSessionClaims) startWaits(ctx context.Context, vault *sessionClaimVault, runIds ...Id) error {
	begin := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return slices.ContainsFunc(runIds, func(runId Id) bool {
			seen, ok := self.observations[runId]
			return ok && seen.writable.IsZero()
		})
	}()
	if !begin || !vault.current(true) {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.settings.SessionClaimTimeout, cancel)
	defer stop()
	err := vault.showWritable(ctx)
	self.wrote(vault, err)
	return err
}

// What a write of this device's to the vault, a claim's too, that ended with err says of every wait there: one that landed
// has those count that did not yet, and one that a read-only store refused has them all begin anew.
func (self *harnessSessionClaims) wrote(vault *sessionClaimVault, err error) {
	readOnly := errors.Is(err, errSessionClaimStoreReadOnly)
	if err != nil && !readOnly {
		return
	}
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.noteUnpaidWithLock(vault, readOnly, now)
	for runId, seen := range self.observations {
		if seen.enrollment != vault.enrollment || seen.swapped != vault.swapped || seen.vaultId != vault.repo.RepoId() {
			continue
		}
		if readOnly {
			seen.writable = time.Time{}
		} else if seen.writable.IsZero() {
			seen.writable = now
		}
		self.observations[runId] = seen
	}
}

// How long until none of these sessions' claims can still be its holder's, by what this device last saw of them. That is
// a term from the first look at a claim, and later where the store was read-only since.
func (self *harnessSessionClaims) waitsLeft(runIds ...Id) time.Duration {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	longest := time.Duration(0)
	for _, runId := range runIds {
		left := self.settings.SessionClaimDuration
		if seen, ok := self.observations[runId]; ok && seen.writable.IsZero() {
			left = seen.term()
		} else if ok {
			left = seen.left(seen.writable, now)
		}
		longest = max(longest, left)
	}
	return longest
}

// Whether this device has seen the session's claim unchanged for its term, whatever the store took meanwhile.
func (self *harnessSessionClaims) sawTerm(runId Id) bool {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	seen, ok := self.observations[runId]
	return ok && now.Sub(seen.since) >= seen.term()
}

// How many of a session list's claims are read at once. Read one after the other, each session of a long list added its
// own wait for the store.
const sessionClaimListReadCount = 8

// T9 and AN-18 get the existing device:<id> identifier, never a lease id
// or an idle writer's name. A view can resolve display text against signed
// device names. A local text search never issues per-match network reads.
func (self *harnessSessionClaims) project(ctx context.Context, sizes *SessionSizes) {
	if self == nil || len(sizes.Runs) == 0 || self.settings.SessionClaimTimeout <= 0 {
		return
	}
	vault, err := self.openCurrent()
	if err != nil || vault.repo.RepoId() != sizes.LogId {
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := self.clock.AfterFunc(self.settings.SessionClaimTimeout, cancel)
	defer stop()
	holders := make([]Id, len(sizes.Runs))
	var next atomic.Int64
	var reads sync.WaitGroup
	for range min(sessionClaimListReadCount, len(sizes.Runs)) {
		reads.Go(func() {
			for i := int(next.Add(1)) - 1; i < len(sizes.Runs) && ctx.Err() == nil; i = int(next.Add(1)) - 1 {
				if holder, _, err := self.observe(ctx, vault, sizes.Runs[i].RunId); err == nil {
					sizes.Runs[i].ClaimKnown, holders[i] = true, holder
				}
			}
		})
	}
	reads.Wait()
	held := []Id{}
	for i, row := range sizes.Runs {
		if holders[i] != (Id{}) {
			row.ClaimedBy = []string{"device:" + holders[i].String()}
			held = append(held, row.RunId)
		}
	}
	// one write for all the rows. Where it fails their holders still show, and a later look tries again
	_ = self.startWaits(ctx, vault, held...)
	if !vault.current(false) {
		for _, row := range sizes.Runs {
			row.ClaimKnown, row.ClaimedBy = false, nil
		}
	}
}

// What refuses a start on a session that holder has. The wait for it counts from here on.
func (self *harnessSessionClaims) refusal(ctx context.Context, vault *sessionClaimVault, runId Id, holder Id) error {
	if err := self.startWaits(ctx, vault, runId); errors.Is(err, errSessionClaimStoreReadOnly) && self.sawTerm(runId) {
		// the claim would be free by now, and its holder can't renew it there either
		self.forget(runId)
		return err
	} else if err != nil && holder == vault.device {
		// this device's own earlier claim, which it asks for again sooner than after a term that has not begun
		return err
	}
	return &SessionClaimHeldError{Holder: holder}
}

// Whether a run's session is free, and whether writerId, another device that wrote it, may have done more than the record says, or do
// more: harnessSessionClaims.available. Nil where no claim is read.
type harnessSessionAvailable func(ctx context.Context, runId Id, writerId Id) (free bool, isAway bool, err error)

// The second alone, true too where it can't be found out.
func (self harnessSessionAvailable) mayAct(ctx context.Context, runId Id, writerId Id) bool {
	if self == nil || writerId == (Id{}) {
		return false
	}
	_, isAway, _ := self(ctx, runId, writerId)
	return isAway
}

// See harnessSessionAvailable.
func (self *Harness) sessionAvailable() harnessSessionAvailable {
	if self.sessionClaims == nil {
		return self.available
	}
	return self.sessionClaims.available
}

// Who holds a run now, zero for nobody, and its claim as it was read. The wait for a session that is held counts from here on.
func (self *harnessSessionClaims) holding(ctx context.Context, vault *sessionClaimVault, runId Id) (Id, *sessionClaim, error) {
	holder, read, err := self.observeClaim(ctx, vault, runId)
	if err == nil && holder != (Id{}) {
		// where it fails the session is held all the same, and the next look tries again
		_ = self.startWaits(ctx, vault, runId)
	}
	return holder, read.claim, err
}

// The device that holds the run now, zero for none, which a refused continue names.
func (self *harnessSessionClaims) holder(ctx context.Context, runId Id) (Id, error) {
	vault, err := self.openCurrent()
	if err != nil {
		return Id{}, err
	}
	holder, _, err := self.holding(ctx, vault, runId)
	return holder, err
}

// A continue's Switch is unavailable when the source is still held or
// cannot be checked. Fork and clone keep their independent rules. isAway:
// see sessionWriterAway. It counts for a fork as well, and for one of a session that is held or can't be checked.
func (self *harnessSessionClaims) available(ctx context.Context, runId Id, writerId Id) (free bool, isAway bool, err error) {
	vault, err := self.openCurrent()
	if err != nil {
		// nor is it known which device this one is
		return false, writerId != (Id{}), err
	}
	holder, claim, err := self.holding(ctx, vault, runId)
	if err != nil || holder != (Id{}) {
		// it isn't known to have given the session up, or it still has it
		return false, writerId != (Id{}) && writerId != vault.device, err
	}
	return true, sessionWriterAway(self.before(claim), writerId, vault.device), nil
}

// Whether the device that wrote a run, another one than deviceId, never gave its session up, by the claim that is free now, nil for a run
// that never had one. It gave the session up only with a release in its own name, which says that the vault has all of the run
// (harnessSessionLease.release). A claim in any other name says that somebody took the session after it, and not how it was left.
func sessionWriterAway(claim *sessionClaim, writerId Id, deviceId Id) bool {
	return claim != nil && writerId != (Id{}) && writerId != deviceId && !(claim.Released && claim.Holder == writerId)
}

// Forget interrupted observations after an unavailable or replaced owner.
func (self *harnessSessionClaims) openCurrent() (*sessionClaimVault, error) {
	vault, err := self.open()
	if err != nil || vault == nil || !vault.current(false) {
		self.stateLock.Lock()
		clear(self.observations)
		self.stateLock.Unlock()
		return nil, ErrSessionClaimUnavailable
	}
	return vault, nil
}
