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
	"sync"
	"time"
)

var (
	ErrSessionClaimUnavailable = errors.New("session claim unavailable")
	ErrSessionClaimHeld        = errors.New("session already held")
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
	cause error
}

// The general refusal's text, which leaves the cause out.
func (self *sessionClaimError) Error() string {
	return ErrSessionClaimUnavailable.Error()
}

// Matches ErrSessionClaimUnavailable.
func (self *sessionClaimError) Is(target error) bool {
	return target == ErrSessionClaimUnavailable
}

// The underlying cause.
func (self *sessionClaimError) Unwrap() error {
	return self.cause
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

// A current enrollment and one store selection. In particular, an island
// change or a new enrollment in the same network invalidates observations.
type sessionClaimVault struct {
	repo       *EvsRepo
	device     Id
	enrollment *Id
	swapped    <-chan struct{}
	admitted   func(write bool) bool
	// Only a verified external session uses the attached namespace. The
	// binding is rechecked independently of this vault's own authority.
	attached func(context.Context) bool
	// Starting or renewing requires full model permission. A current
	// registration by itself can only report a refusal to the sender.
	attachedAdmit func(context.Context) bool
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
		swapped: client.http.endpointSwapped(),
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
				(!write || auth.Writes(vaultId, device) && auth.Consented(vaultId, device))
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

// Reads one fresh verified version. Unknown fields, duplicate fields and
// noncanonical encodings are refused rather than treating the file as absent.
func (self *sessionClaimVault) read(ctx context.Context, runId Id, settings *HarnessSettings) (*sessionClaim, uint64, error) {
	ctx, _ = self.repo.Client().http.withQueueEndpoint(ctx)
	if runId == (Id{}) || !self.current(false) || settings.SessionClaimByteCount <= 0 {
		return nil, 0, ErrSessionClaimUnavailable
	}
	buffer := &approvalNoticeBuffer{limit: settings.SessionClaimByteCount}
	info, err := self.repo.ReadHead(ctx, &EvsReadArgs{Path: self.path(runId), Fresh: true, NoWait: true, MaxByteCount: int64(settings.SessionClaimByteCount)}, buffer)
	if !self.current(false) {
		return nil, 0, ErrSessionClaimUnavailable
	}
	if ctx.Err() != nil {
		return nil, 0, &sessionClaimError{cause: cmp.Or(err, ctx.Err())}
	}
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, &sessionClaimError{cause: err}
	}
	var claim sessionClaim
	if info == nil || info.Version == 0 || info.Offline != nil || info.IgnoredAbove != 0 || info.RuleState != "" || info.Drop != nil || len(buffer.data) > settings.SessionClaimByteCount ||
		json.Unmarshal(buffer.data, &claim) != nil || claim.Format != 1 || claim.RunId != runId ||
		claim.Holder == (Id{}) || claim.Holder != info.SignerSidecarId || claim.LeaseId == (Id{}) ||
		claim.DurationMillis <= 0 || claim.DurationMillis > settings.SessionClaimMaxDuration.Milliseconds() {
		return nil, 0, ErrSessionClaimUnavailable
	}
	canonical, err := json.Marshal(&claim)
	if err != nil || !bytes.Equal(canonical, buffer.data) {
		return nil, 0, ErrSessionClaimUnavailable
	}
	return &claim, info.Version, nil
}

// Each attempt and each response belong to the selected store. A later
// enrollment, a write refusal, and an ambiguous result grant no rights.
func (self *sessionClaimVault) write(ctx context.Context, claim sessionClaim, version uint64, settings *HarnessSettings) (uint64, error) {
	ctx, _ = self.repo.Client().http.withQueueEndpoint(ctx)
	data, err := json.Marshal(&claim)
	if err != nil || len(data) > settings.SessionClaimByteCount || !self.current(true) ||
		claim.Holder != self.device || !claim.Released && self.attached != nil &&
		(self.attachedAdmit == nil || !self.attachedAdmit(ctx)) || ctx.Err() != nil {
		return 0, ErrSessionClaimUnavailable
	}
	versioning := EvsVersioningKeepSetting
	if self.repo.Client().Format2Admitted() {
		versioning = EvsVersioningOff
	}
	result, err := self.repo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
		Path: self.path(claim.RunId), Content: bytes.NewReader(data), IfVersion: &version,
		Options: &EvsWriteOptions{Versioning: versioning},
	}}})
	if err := cmp.Or(err, ctx.Err()); err != nil && self.current(true) {
		return 0, &sessionClaimError{cause: err}
	}
	if err != nil || result == nil || len(result.PathVersions) != 1 || result.PathVersions[0] <= version ||
		ctx.Err() != nil || !self.current(true) {
		return 0, ErrSessionClaimUnavailable
	}
	return result.PathVersions[0], nil
}

// The taker never compares its wall clock to a different device's clock.
// Only successive fresh reads of an unchanged version for a full local term
// can establish expiry. Forgetting an observation merely starts a new wait.
type sessionClaimObservation struct {
	attached   bool
	enrollment *Id
	swapped    <-chan struct{}
	vaultId    Id
	version    uint64
	claim      sessionClaim
	since      time.Time
}

// A single harness shares its observation history with its session views.
type harnessSessionClaims struct {
	open     func() (*sessionClaimVault, error)
	clock    Clock
	settings *HarnessSettings
	owner    context.Context // The native Sidecar's lifetime, when installed on one.
	silence  *storeSilence   // Shared with the settings file's reads, nil for none.
	// Whether a device of the person was revoked; nil for a harness that no Sidecar has, which knows of none.
	isRevoked func(deviceId Id) bool

	stateLock    sync.Mutex
	observations map[Id]sessionClaimObservation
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

// Reads a fresh claim, remembering only an uninterrupted version.
func (self *harnessSessionClaims) observe(ctx context.Context, vault *sessionClaimVault, runId Id) (Id, uint64, error) {
	holder, _, version, err := self.observeClaim(ctx, vault, runId)
	return holder, version, err
}

// The same with the claim as it was read, nil for none.
func (self *harnessSessionClaims) observeClaim(ctx context.Context, vault *sessionClaimVault, runId Id) (Id, *sessionClaim, uint64, error) {
	claim, version, err := vault.read(ctx, runId, self.settings)
	if err != nil {
		self.stateLock.Lock()
		delete(self.observations, runId)
		self.stateLock.Unlock()
		return Id{}, nil, 0, err
	}
	return self.heldBy(vault, runId, claim, version), claim, version, nil
}

// Who holds a claim just read, zero for nobody: absent, released, or unchanged for its whole term.
func (self *harnessSessionClaims) heldBy(vault *sessionClaimVault, runId Id, claim *sessionClaim, version uint64) Id {
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if claim == nil || claim.Released || claim.DurationMillis == sessionClaimBackMillis {
		delete(self.observations, runId)
		return Id{}
	}
	seen, ok := self.observations[runId]
	if ok && seen.attached == (vault.attached != nil) && seen.enrollment == vault.enrollment && seen.swapped == vault.swapped && seen.vaultId == vault.repo.RepoId() &&
		seen.version == version && seen.claim == *claim && !now.Before(seen.since) {
		if now.Sub(seen.since) >= time.Duration(claim.DurationMillis)*time.Millisecond {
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
			attached: vault.attached != nil, enrollment: vault.enrollment, swapped: vault.swapped, vaultId: vault.repo.RepoId(),
			version: version, claim: *claim, since: now,
		}
	}
	return claim.Holder
}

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
	for _, row := range sizes.Runs {
		if ctx.Err() != nil {
			break
		}
		holder, _, err := self.observe(ctx, vault, row.RunId)
		if err == nil {
			row.ClaimKnown = true
			if holder != (Id{}) {
				row.ClaimedBy = []string{"device:" + holder.String()}
			}
		}
	}
	if !vault.current(false) {
		for _, row := range sizes.Runs {
			row.ClaimKnown, row.ClaimedBy = false, nil
		}
	}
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

// A continue's Switch is unavailable when the source is still held or
// cannot be checked. Fork and clone keep their independent rules. isAway:
// see sessionWriterAway. It counts for a fork as well, and for one of a session that is held or can't be checked.
func (self *harnessSessionClaims) available(ctx context.Context, runId Id, writerId Id) (free bool, isAway bool, err error) {
	vault, err := self.openCurrent()
	if err != nil {
		// nor is it known which device this one is
		return false, writerId != (Id{}), err
	}
	holder, claim, _, err := self.observeClaim(ctx, vault, runId)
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
