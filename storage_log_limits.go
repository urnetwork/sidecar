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

func configProposalAdmits(state *ConfigState, id []byte) bool {
	if state == nil || len(id) != sha256.Size {
		return true
	}
	proposal := state.proposals[[sha256.Size]byte(id)]
	return proposal == nil || bridge.SignedType(proposal.row.GetStatementType()) == bridge.SignedType_SIGNED_SIDECAR_ADMIT
}

func ConfigTickAdmissionCount(state *ConfigState, tick *bridge.ApiTick) int64 {
	count := int64(0)
	for _, id := range tick.GetActivatedProposalIds() {
		if configProposalAdmits(state, id) {
			count++
		}
	}
	return count
}

type ConfigSequencerLimitError struct {
	RetryAfterMs uint32
}

func (self *ConfigSequencerLimitError) Error() string {
	return fmt.Sprintf("429 config log append limit reached, retry in %d ms", self.RetryAfterMs)
}

func (self *ConfigSequencerLimitError) RetryAfterSeconds() int {
	return int((int64(self.RetryAfterMs) + int64(time.Second/time.Millisecond) - 1) / int64(time.Second/time.Millisecond))
}

type ConfigSequencerQuotaError struct {
	Refusal *QuotaRefusal
}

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

type ConfigSequencerMemoryLimitSettings struct {
	Clock        Clock
	RateWindow   time.Duration
	DayWindow    time.Duration
	NetworkCount int
}

func DefaultConfigSequencerMemoryLimitSettings() *ConfigSequencerMemoryLimitSettings {
	return &ConfigSequencerMemoryLimitSettings{
		Clock: RealClock{}, RateWindow: time.Minute, DayWindow: 24 * time.Hour,
		NetworkCount: DefaultConfigSequencerSettings().NetworkCount,
	}
}

type ConfigSequencerMemoryLimiter struct {
	limits    func(context.Context, Id) (*QuotaLimits, error)
	settings  ConfigSequencerMemoryLimitSettings
	stateLock sync.Mutex
	networks  map[Id]*configSequencerRateState
}

type configSequencerRateState struct {
	day        time.Time
	statements configSequencerBucket
	bases      configSequencerBucket
}

type configSequencerBucket struct {
	next  time.Time
	count int64
}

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

func (self *ConfigSequencerMemoryLimiter) effective(ctx context.Context, id Id) (*QuotaLimits, error) {
	if self.limits == nil {
		return nil, nil
	}
	limits, err := self.limits(ctx, id)
	if err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	if limits == nil || !limits.Enforced || limits.Tier != "free" {
		return nil, nil
	}
	return limits, nil
}

func (self *ConfigSequencerMemoryLimiter) ChargeStatement(ctx context.Context, id Id) error {
	return self.charge(ctx, id, false)
}

func (self *ConfigSequencerMemoryLimiter) ChargeBase(ctx context.Context, id Id) error {
	return self.charge(ctx, id, true)
}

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

func (self *ConfigSequencerMemoryLimiter) CheckStatement(ctx context.Context, id Id, state *ConfigState, body []byte, verdict ConfigVerdict, timeMs int64) error {
	if !ConfigStatementAdmits(state, body, verdict) {
		return nil
	}
	return self.checkAdmissions(ctx, id, state, timeMs, 1)
}

func (self *ConfigSequencerMemoryLimiter) CheckTick(ctx context.Context, id Id, state *ConfigState, tick *bridge.ApiTick, timeMs int64) error {
	return self.checkAdmissions(ctx, id, state, timeMs, ConfigTickAdmissionCount(state, tick))
}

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
