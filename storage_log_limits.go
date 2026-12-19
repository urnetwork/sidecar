//go:build !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The hosted adapter can charge its Redis counters through this interface.
type ConfigSequencerLimiter interface {
	ChargeStatement(context.Context, Id) error
	ChargeBase(context.Context, Id) error
}

// Orders a sidecar revocation's reasons, so a repeated revocation lands only
// when its reason is stronger: compromise 4, lost and removed 3, unpaired 2,
// reaped 1, any other 0.
func ConfigRevokeReasonStrength(reason bridge.SidecarRevokeReason) int {
	switch reason {
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE:
		return 4
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED:
		return 3
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED:
		return 2
	case bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED:
		return 1
	default:
		return 0
	}
}

// Whether a statement type is outside the append limits (§7.9's append
// limits, revocations exempt): the revocations, a suspension, a bridge
// withdrawal and a recovery veto. Such a statement is checked for repeating a
// revocation the log already holds instead.
func configSequencerExempt(kind bridge.SignedType) bool {
	switch kind {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_MEMBER_REVOKE,
		bridge.SignedType_SIGNED_DELEGATION_REVOKE, bridge.SignedType_SIGNED_KEY_REVOKE,
		bridge.SignedType_SIGNED_GRANT_REVOKE, bridge.SignedType_SIGNED_SUSPEND,
		bridge.SignedType_SIGNED_BRIDGE_WITHDRAW, bridge.SignedType_SIGNED_RECOVERY_VETO:
		return true
	default:
		return false
	}
}

// Whether a revocation's since_n reaches further back than the previous
// one's: set where the previous had none, or lower.
func configRevokeSinceStronger(since, previous uint64) bool {
	return since != 0 && (previous == 0 || since < previous)
}

// Once charged, a retry at another position still rechecks revocations for
// which the conflicting entry may already have ended the subject.
func (self *ConfigSequencer) chargeStatement(ctx context.Context, network *configSequencerNetwork, signedBytes []byte, first bool) (*bridge.AuthPin, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, err
	}
	kind := bridge.SignedType(signed.GetType())
	if !configSequencerExempt(kind) {
		if first && self.hooks.Limiter != nil {
			return nil, self.hooks.Limiter.ChargeStatement(ctx, network.id)
		}
		return nil, nil
	}
	position, err := self.repeatedRevocation(ctx, network, kind, signed.GetBody())
	if err != nil {
		return nil, configSequencerUnavailable(network.log.Pin(), err)
	}
	if position == 0 {
		return nil, nil
	}
	if chain, ok := network.log.State().chainAt(position); ok {
		return &bridge.AuthPin{Version: position, Chain: chain[:]}, nil
	}
	entry, err := self.entry(ctx, network.id, position)
	if err != nil {
		return nil, configSequencerUnavailable(network.log.Pin(), err)
	}
	return entry.pin, nil
}

// Reads the stored entry at position into body when it is a statement of
// kind; false when it is another kind of entry or another type of statement.
func (self *ConfigSequencer) priorRevocation(ctx context.Context, id Id, position uint64, kind bridge.SignedType, body proto.Message) (bool, error) {
	entry, err := self.entry(ctx, id, position)
	if err != nil {
		return false, err
	}
	if entry.value.GetKind() != bridge.AuthEntryKindStatement {
		return false, nil
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(entry.value.GetBody(), signed); err != nil {
		return false, err
	}
	if bridge.SignedType(signed.GetType()) != kind {
		return false, nil
	}
	if err := proto.Unmarshal(signed.GetBody(), body); err != nil {
		return false, err
	}
	return true, nil
}

// The position of the entry that already made this revocation, or 0 when the
// statement adds something. A sidecar revocation adds a stronger reason or an
// earlier since_n, a delegation revocation an earlier since_n, and either
// adds when the store no longer holds the original entry. A key revocation
// repeats while the key's row is revoked and that entry is still held. No
// other type repeats.
func (self *ConfigSequencer) repeatedRevocation(ctx context.Context, network *configSequencerNetwork, kind bridge.SignedType, body []byte) (uint64, error) {
	state := network.log.State()
	switch kind {
	case bridge.SignedType_SIGNED_SIDECAR_REVOKE:
		revoke := &bridge.SidecarRevoke{}
		if err := proto.Unmarshal(body, revoke); err != nil {
			return 0, err
		}
		id, err := IdFromBytes(revoke.GetSidecarId())
		if err != nil {
			return 0, err
		}
		n := state.SidecarRow(id).GetRevokedAt()
		if n == 0 {
			return 0, nil
		}
		previous := &bridge.SidecarRevoke{Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REAPED}
		_, err = self.priorRevocation(ctx, network.id, n, kind, previous)
		if errors.Is(err, ErrBlobNotFound) {
			// Older rows do not carry a reason. A pruned original cannot
			// suppress a stronger, otherwise valid revocation.
			return 0, nil
		}
		if err != nil {
			return 0, err
		}
		if ConfigRevokeReasonStrength(previous.GetReason()) < ConfigRevokeReasonStrength(revoke.GetReason()) ||
			configRevokeSinceStronger(revoke.GetSinceN(), previous.GetSinceN()) {
			return 0, nil
		}
		return n, nil
	case bridge.SignedType_SIGNED_KEY_REVOKE:
		revoke := &protocol.KeyRevoke{}
		if err := proto.Unmarshal(body, revoke); err != nil {
			return 0, err
		}
		n := state.RegisteredKey(revoke.GetKeyId()).GetRevokedAt()
		if _, ok := state.chainAt(n); ok {
			return n, nil
		}
		if n != 0 {
			_, err := self.entry(ctx, network.id, n)
			if !errors.Is(err, ErrBlobNotFound) {
				return n, err
			}
		}
		return 0, nil
	case bridge.SignedType_SIGNED_DELEGATION_REVOKE:
		revoke := &protocol.DelegationRevoke{}
		if err := proto.Unmarshal(body, revoke); err != nil {
			return 0, err
		}
		n := state.Delegation(revoke.GetDelegationId()).GetEndedAt()
		if n == 0 {
			return 0, nil
		}
		previous := &protocol.DelegationRevoke{}
		_, err := self.priorRevocation(ctx, network.id, n, kind, previous)
		if errors.Is(err, ErrBlobNotFound) {
			return 0, nil
		}
		if err != nil || configRevokeSinceStronger(revoke.GetSinceN(), previous.GetSinceN()) {
			return 0, err
		}
		return n, nil
	default:
		return 0, nil
	}
}

// The current quota occupancy. A parked admission still occupies a slot
// until it is revoked or its lifetime expires.
func ConfigAdmissionCount(state *ConfigState, timeMs int64) int64 {
	if state == nil {
		return 0
	}
	count := int64(0)
	for _, row := range state.sidecars {
		if row.GetRevokedAt() == 0 && (row.GetNotAfter() == 0 || timeMs < row.GetNotAfter()) {
			count++
		}
	}
	return count
}

// Whether an accepted statement adds an admission to the count: a
// SidecarAdmit, or an authority proposal or cosign that completes a proposal
// to admit. A completed proposal whose type cannot be read counts as one, so
// the cap fails closed.
func ConfigStatementAdmits(state *ConfigState, signedBytes []byte, verdict ConfigVerdict) bool {
	if !verdict.Accepted() {
		return false
	}
	if verdict.SignedType == bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		return true
	}
	if len(verdict.CompletedProposalId) == 0 {
		return false
	}
	switch verdict.SignedType {
	case bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL:
		signed := &bridge.Signed{}
		proposal := &protocol.AuthorityProposal{}
		if proto.Unmarshal(signedBytes, signed) != nil || proto.Unmarshal(signed.GetBody(), proposal) != nil {
			return true
		}
		return bridge.SignedType(proposal.GetStatementType()) == bridge.SignedType_SIGNED_SIDECAR_ADMIT
	case bridge.SignedType_SIGNED_AUTHORITY_COSIGN:
		return configProposalAdmits(state, verdict.CompletedProposalId)
	default:
		return false
	}
}

// Whether the open proposal with this id admits a sidecar; true when the
// state or the proposal cannot be read.
func configProposalAdmits(state *ConfigState, id []byte) bool {
	if state == nil || len(id) != sha256.Size {
		return true
	}
	proposal := state.proposals[[sha256.Size]byte(id)]
	return proposal == nil || bridge.SignedType(proposal.row.GetStatementType()) == bridge.SignedType_SIGNED_SIDECAR_ADMIT
}

// How many admissions a tick adds: the proposals it activates that admit a
// sidecar.
func ConfigTickAdmissionCount(state *ConfigState, tick *bridge.ApiTick) int64 {
	count := int64(0)
	for _, id := range tick.GetActivatedProposalIds() {
		if configProposalAdmits(state, id) {
			count++
		}
	}
	return count
}

// An append refused at a rate or day limit (§7.9's append limits): 429 with
// the wait.
type ConfigSequencerLimitError struct {
	RetryAfterMs uint32
}

// The 429 line with the wait in milliseconds.
func (self *ConfigSequencerLimitError) Error() string {
	return fmt.Sprintf("429 config log append limit reached, retry in %d ms", self.RetryAfterMs)
}

// The wait in whole seconds, rounded up, for Retry-After.
func (self *ConfigSequencerLimitError) RetryAfterSeconds() int {
	return int((int64(self.RetryAfterMs) + int64(time.Second/time.Millisecond) - 1) / int64(time.Second/time.Millisecond))
}

// An append refused at a counted limit, config_admissions: 429 with the quota
// refusal as its body.
type ConfigSequencerQuotaError struct {
	Refusal *QuotaRefusal
}

// The 429 line naming the limit.
func (self *ConfigSequencerQuotaError) Error() string {
	return fmt.Sprintf("429 %s limit reached", self.Refusal.LimitKey)
}

const (
	ConfigStatementsPerMinuteLimit = "config_statements_per_min"
	ConfigStatementsBurstLimit     = "config_statements_burst"
	ConfigStatementsPerDayLimit    = "config_statements_per_day"
	ConfigBasesPerMinuteLimit      = "config_bases_per_min"
	ConfigBasesPerDayLimit         = "config_bases_per_day"
	ConfigAdmissionsLimit          = "config_admissions"
)

// The in-memory limiter's clock, its rate and day windows, and how many
// networks it counts at once. A nil clock or a non-positive number takes its
// default.
type ConfigSequencerMemoryLimitSettings struct {
	Clock        Clock
	RateWindow   time.Duration
	DayWindow    time.Duration
	NetworkCount int
}

// The defaults: the real clock, a one-minute rate window, a 24 h day window,
// and the sequencer's NetworkCount.
func DefaultConfigSequencerMemoryLimitSettings() *ConfigSequencerMemoryLimitSettings {
	return &ConfigSequencerMemoryLimitSettings{
		Clock: RealClock{}, RateWindow: time.Minute, DayWindow: 24 * time.Hour,
		NetworkCount: DefaultConfigSequencerSettings().NetworkCount,
	}
}

// A holder's append limits, counted in memory (§7.9's limits on Community): a
// GCRA rate and a day count for statements and for bases, and the admissions
// cap, each read from the network's QuotaLimits and refused only while those
// are enforced on the free tier. It is the sequencer's Limiter, and its
// CheckStatement and CheckTick are the hooks of those names.
type ConfigSequencerMemoryLimiter struct {
	limits    func(context.Context, Id) (*QuotaLimits, error)
	settings  ConfigSequencerMemoryLimitSettings
	stateLock sync.Mutex
	networks  map[Id]*configSequencerRateState
}

// One network's counters: the day they count, and a bucket each for
// statements and for bases.
type configSequencerRateState struct {
	day        time.Time
	statements configSequencerBucket
	bases      configSequencerBucket
}

// A GCRA bucket: when its next append is due, and the day's count.
type configSequencerBucket struct {
	next  time.Time
	count int64
}

// A limiter that reads each network's limits through limits. A nil limits
// function limits nothing, and nil settings are the defaults.
func NewConfigSequencerMemoryLimiter(limits func(context.Context, Id) (*QuotaLimits, error), settings *ConfigSequencerMemoryLimitSettings) *ConfigSequencerMemoryLimiter {
	defaults := DefaultConfigSequencerMemoryLimitSettings()
	if settings == nil {
		settings = defaults
	}
	resolved := *settings
	if resolved.Clock == nil {
		resolved.Clock = defaults.Clock
	}
	if resolved.RateWindow <= 0 {
		resolved.RateWindow = defaults.RateWindow
	}
	if resolved.DayWindow <= 0 {
		resolved.DayWindow = defaults.DayWindow
	}
	if resolved.NetworkCount <= 0 {
		resolved.NetworkCount = defaults.NetworkCount
	}
	return &ConfigSequencerMemoryLimiter{
		limits: limits, settings: resolved, networks: make(map[Id]*configSequencerRateState),
	}
}

// The limits to apply to a network, nil when none apply: no source, limits
// not enforced, or a tier other than free. A failed read is unavailable,
// never an allow.
func (self *ConfigSequencerMemoryLimiter) effective(ctx context.Context, id Id) (*QuotaLimits, error) {
	if self.limits == nil {
		return nil, nil
	}
	limits, err := self.limits(ctx, id)
	if err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	if limits == nil || !limits.Enforced || storageLimitsStoreTier(limits) != storageTierCommunity {
		return nil, nil
	}
	return limits, nil
}

// Charges one statement against the network's per-minute, burst and per-day
// limits.
func (self *ConfigSequencerMemoryLimiter) ChargeStatement(ctx context.Context, id Id) error {
	return self.charge(ctx, id, false)
}

// Charges one base against the network's per-minute and per-day limits, with
// no burst.
func (self *ConfigSequencerMemoryLimiter) ChargeBase(ctx context.Context, id Id) error {
	return self.charge(ctx, id, true)
}

// The GCRA step and the day count for a statement or a base. A limit of -1 is
// none, and a rate of 0 or less admits nothing. A refusal is a
// ConfigSequencerLimitError with the wait and charges nothing. At
// NetworkCount, a new network's counters replace those of networks idle since
// an earlier day, and with none to replace the charge is unavailable.
func (self *ConfigSequencerMemoryLimiter) charge(ctx context.Context, id Id, base bool) error {
	limits, err := self.effective(ctx, id)
	if err != nil || limits == nil {
		return err
	}
	minute, burst, day := limits.Limits[ConfigStatementsPerMinuteLimit], limits.Limits[ConfigStatementsBurstLimit], limits.Limits[ConfigStatementsPerDayLimit]
	if base {
		minute, burst, day = limits.Limits[ConfigBasesPerMinuteLimit], 1, limits.Limits[ConfigBasesPerDayLimit]
	}

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.settings.Clock.Now()
	start := now.UTC().Truncate(self.settings.DayWindow)
	rates := self.networks[id]
	if rates == nil {
		if self.settings.NetworkCount <= len(self.networks) {
			for other, rate := range self.networks {
				if start.After(rate.day) && !now.Before(rate.statements.next) && !now.Before(rate.bases.next) {
					delete(self.networks, other)
				}
			}
		}
		if self.settings.NetworkCount <= len(self.networks) {
			return configSequencerUnavailable(nil, errors.New("config append limit counters are full"))
		}
		rates = &configSequencerRateState{day: start}
		self.networks[id] = rates
	}
	if start.After(rates.day) {
		rates.day = start
		rates.statements.count = 0
		rates.bases.count = 0
	}
	bucket := &rates.statements
	if base {
		bucket = &rates.bases
	}
	wait := time.Duration(0)
	next := bucket.next
	if minute == -1 {
		next = time.Time{}
	} else if minute <= 0 {
		wait = self.settings.RateWindow
	} else {
		interval := max(self.settings.RateWindow/time.Duration(minute), time.Microsecond)
		tolerance := time.Duration(min(max(burst-1, 0), math.MaxInt64/int64(interval))) * interval
		if now.After(next) {
			next = now
		}
		wait = next.Sub(now) - tolerance
		next = next.Add(interval)
	}
	if day != -1 && day <= bucket.count {
		wait = max(wait, rates.day.Add(self.settings.DayWindow).Sub(now))
	}
	if 0 < wait {
		ms := wait / time.Millisecond
		if wait%time.Millisecond != 0 {
			ms++
		}
		return &ConfigSequencerLimitError{RetryAfterMs: uint32(min(int64(ms), math.MaxUint32))}
	}
	bucket.next = next
	if bucket.count < math.MaxInt64 {
		bucket.count++
	}
	return nil
}

// The CheckStatement hook: refuses a statement that would admit a sidecar
// past config_admissions.
func (self *ConfigSequencerMemoryLimiter) CheckStatement(ctx context.Context, id Id, state *ConfigState, body []byte, verdict ConfigVerdict, timeMs int64) error {
	if !ConfigStatementAdmits(state, body, verdict) {
		return nil
	}
	return self.checkAdmissions(ctx, id, state, timeMs, 1)
}

// The CheckTick hook: refuses a tick whose activated proposals would admit
// past config_admissions.
func (self *ConfigSequencerMemoryLimiter) CheckTick(ctx context.Context, id Id, state *ConfigState, tick *bridge.ApiTick, timeMs int64) error {
	return self.checkAdmissions(ctx, id, state, timeMs, ConfigTickAdmissionCount(state, tick))
}

// Refuses added admissions that do not fit under config_admissions beside
// those the state counts now; -1 is no cap.
func (self *ConfigSequencerMemoryLimiter) checkAdmissions(ctx context.Context, id Id, state *ConfigState, timeMs int64, added int64) error {
	if added == 0 {
		return nil
	}
	limits, err := self.effective(ctx, id)
	if err != nil || limits == nil {
		return err
	}
	used := ConfigAdmissionCount(state, timeMs)
	limit := limits.Limits[ConfigAdmissionsLimit]
	if limit == -1 || added <= limit-used {
		return nil
	}
	return &ConfigSequencerQuotaError{Refusal: &QuotaRefusal{
		LimitKey: ConfigAdmissionsLimit, Limit: limit, Used: used + added - 1,
	}}
}
