package computeservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar"
)

const (
	gammaBtauthLineCount          = 8
	gammaBtauthSignatureByteCount = 64 // Sr25519 and Ed25519 both return 64 raw bytes.
)

// GammaBtauthBinding associates one provider's public hotkey and rate settings with its signing backend.
type GammaBtauthBinding struct {
	PublicKey     GammaAccountId
	Scheme        string
	MaxSignatures int
	RateWindow    time.Duration
	// Sign signs the canonical btauth/1 bytes with this binding's key and scheme. It returns a caller-owned raw
	// signature and is safe for concurrent use.
	Sign func(context.Context, []byte) ([]byte, error)
}

type GammaHotkeySignerArgs struct {
	TreasuryConfig *GammaTreasuryConfig
	// Policy returns the newest verified policy, as ComputeEngineDeps.Policy does. Each version has one immutable
	// snapshot.
	Policy   func() *sidecar.ComputePolicy
	Bindings map[ComputeProviderId]GammaBtauthBinding
	Clock    sidecar.Clock
	// NonceMaxSkew matches the broker's DirectNonceMaxSkew.
	NonceMaxSkew        time.Duration
	MessageMaxByteCount int
}

// GammaSignerRefusal is a bounded diagnostic class safe for counting or reporting.
type GammaSignerRefusal uint8

const (
	GammaSignerInvalidSetup GammaSignerRefusal = iota + 1
	GammaSignerUnknownProvider
	GammaSignerInvalidMessage
	GammaSignerPolicyRefused
	GammaSignerNonceRefused
	GammaSignerRateLimited
	GammaSignerCanceled
	GammaSignerBackendFailed
	gammaSignerRefusalCount
)

func (self GammaSignerRefusal) Error() string {
	switch self {
	case GammaSignerInvalidSetup:
		return "gamma signer setup refused"
	case GammaSignerUnknownProvider:
		return "gamma signer has no binding for the provider"
	case GammaSignerInvalidMessage:
		return "gamma signer refused the btauth/1 message"
	case GammaSignerPolicyRefused:
		return "gamma signer refused the policy binding"
	case GammaSignerNonceRefused:
		return "gamma signer refused the nonce window"
	case GammaSignerRateLimited:
		return "gamma signer rate cap reached"
	case GammaSignerCanceled:
		return "gamma signing canceled"
	case GammaSignerBackendFailed:
		return "gamma signing backend failed"
	default:
		return "gamma signing refused"
	}
}

// GammaHotkeySigner implements the broker's btauth/1 seam (GAMMA-M12-03, QD-1636). The backend owns K_P.
// The broker owns admission and nonce replay protection. The signer checks the exact policy-pinned method,
// target and receiver before passing a canonical message to the backend. Safe for concurrent use.
type GammaHotkeySigner struct {
	policy              func() *sidecar.ComputePolicy
	clock               sidecar.Clock
	nonceMaxSkew        time.Duration
	messageMaxByteCount int
	providers           map[ComputeProviderId]*gammaBtauthProvider
	refusals            [gammaSignerRefusalCount]atomic.Uint64
}

var _ ComputeHotkeySigner = (*GammaHotkeySigner)(nil)

type gammaBtauthProvider struct {
	binding GammaBtauthBinding
	netuid  uint32
	sender  string

	lock        sync.Mutex
	attempts    []time.Time
	nextAttempt int
	lastAttempt time.Time
}

// NewGammaHotkeySigner binds each backend to K_P in compute_gamma.yml. The direct providers support Sr25519 and
// Ed25519, with one explicit positive signing cap per provider. A provider with no binding cannot sign.
func NewGammaHotkeySigner(args GammaHotkeySignerArgs) (*GammaHotkeySigner, error) {
	if args.TreasuryConfig == nil || args.Policy == nil || args.Clock == nil ||
		args.NonceMaxSkew <= 0 || args.MessageMaxByteCount <= 0 {
		return nil, GammaSignerInvalidSetup
	}
	signer := &GammaHotkeySigner{
		policy:              args.Policy,
		clock:               args.Clock,
		nonceMaxSkew:        args.NonceMaxSkew,
		messageMaxByteCount: args.MessageMaxByteCount,
		providers:           make(map[ComputeProviderId]*gammaBtauthProvider, len(args.Bindings)),
	}
	for id, binding := range args.Bindings {
		kind, known := ComputeProviderKindOf(id)
		triple, err := args.TreasuryConfig.Triple(id)
		if !known || kind != ComputeProviderKindInference || err != nil || triple.ApiKeyHotkey != binding.PublicKey ||
			(binding.Scheme != ComputeBtauthSchemeSr25519 && binding.Scheme != ComputeBtauthSchemeEd25519) ||
			binding.Sign == nil || binding.MaxSignatures <= 0 || binding.RateWindow <= 0 {
			return nil, GammaSignerInvalidSetup
		}
		signer.providers[id] = &gammaBtauthProvider{
			binding: binding,
			netuid:  triple.Netuid,
			sender:  binding.PublicKey.Ss58(),
		}
	}
	return signer, nil
}

// Hotkey returns a copy of the public metadata. Settlement may need it after the policy changes.
func (self *GammaHotkeySigner) Hotkey(provider ComputeProviderId) (*ComputeHotkey, error) {
	binding := self.provider(provider)
	if binding == nil {
		return nil, self.refuse(GammaSignerUnknownProvider)
	}
	return &ComputeHotkey{
		Ss58:      binding.sender,
		PublicKey: bytes.Clone(binding.binding.PublicKey[:]),
		Scheme:    binding.binding.Scheme,
	}, nil
}

// SignBtauth checks the current policy and the canonical eight lines, then reserves one signing attempt.
func (self *GammaHotkeySigner) SignBtauth(ctx context.Context, provider ComputeProviderId, message []byte) ([]byte, error) {
	binding := self.provider(provider)
	if binding == nil {
		return nil, self.refuse(GammaSignerUnknownProvider)
	}
	if ctx == nil || ctx.Err() != nil {
		return nil, self.refuse(GammaSignerCanceled)
	}
	if len(message) > self.messageMaxByteCount {
		return nil, self.refuse(GammaSignerInvalidMessage)
	}
	request, ok := binding.parse(message)
	if !ok {
		return nil, self.refuse(GammaSignerInvalidMessage)
	}
	policy := self.policy()
	now := self.clock.Now()
	if policy == nil || policy.Version == 0 || !policy.Current(now) || !binding.allows(policy, provider, request) {
		return nil, self.refuse(GammaSignerPolicyRefused)
	}
	policyVersion := policy.Version
	if !self.nonceCurrent(request.nonce, now) {
		return nil, self.refuse(GammaSignerNonceRefused)
	}
	reservedAt, taken := binding.takeAttempt(self.clock)
	if !taken {
		return nil, self.refuse(GammaSignerRateLimited)
	}
	// The policy may have changed while this request waited for its signing slot.
	current := self.policy()
	startedAt := self.clock.Now()
	if current == nil || current.Version != policyVersion || !current.Current(startedAt) {
		return nil, self.refuse(GammaSignerPolicyRefused)
	}
	if reservedAt.Before(now) || startedAt.Before(reservedAt) || !self.nonceCurrent(request.nonce, startedAt) {
		return nil, self.refuse(GammaSignerNonceRefused)
	}
	if ctx.Err() != nil {
		return nil, self.refuse(GammaSignerCanceled)
	}
	signature, err := binding.binding.Sign(ctx, request.message)
	if ctx.Err() != nil {
		return nil, self.refuse(GammaSignerCanceled)
	}
	if err != nil || len(signature) != gammaBtauthSignatureByteCount {
		return nil, self.refuse(GammaSignerBackendFailed)
	}
	// A backend may take long enough for the policy or nonce to expire while it signs.
	current = self.policy()
	finishedAt := self.clock.Now()
	if current == nil || current.Version != policyVersion || !current.Current(finishedAt) {
		return nil, self.refuse(GammaSignerPolicyRefused)
	}
	if finishedAt.Before(startedAt) || !self.nonceCurrent(request.nonce, finishedAt) {
		return nil, self.refuse(GammaSignerNonceRefused)
	}
	if ctx.Err() != nil {
		return nil, self.refuse(GammaSignerCanceled)
	}
	return bytes.Clone(signature), nil
}

// RefusalCount returns the count for one diagnostic class. The counter has no request or provider labels.
func (self *GammaHotkeySigner) RefusalCount(reason GammaSignerRefusal) uint64 {
	if self == nil || reason == 0 || reason >= gammaSignerRefusalCount {
		return 0
	}
	return self.refusals[reason].Load()
}

func (self *GammaHotkeySigner) refuse(reason GammaSignerRefusal) error {
	if self != nil {
		self.refusals[reason].Add(1)
	}
	return reason
}

func (self *GammaHotkeySigner) provider(id ComputeProviderId) *gammaBtauthProvider {
	if self == nil {
		return nil
	}
	return self.providers[id]
}

func (self *GammaHotkeySigner) nonceCurrent(nonce time.Time, now time.Time) bool {
	skew := nonce.Sub(now)
	return !now.IsZero() && -self.nonceMaxSkew <= skew && skew <= self.nonceMaxSkew
}

type gammaBtauthRequest struct {
	message  []byte
	method   string
	target   string
	receiver string
	nonce    time.Time
}

func (self *gammaBtauthProvider) parse(message []byte) (gammaBtauthRequest, bool) {
	lines := strings.SplitN(string(message), "\n", gammaBtauthLineCount)
	if len(lines) != gammaBtauthLineCount || lines[0] != computeBtauthProtocol ||
		lines[1] != self.binding.Scheme || lines[6] != self.sender || lines[7] == computeBtauthReceiverUnbound {
		return gammaBtauthRequest{}, false
	}
	bodyHash, hashErr := hex.DecodeString(lines[4])
	nonce, nonceErr := strconv.ParseInt(lines[5], 10, 64)
	if hashErr != nil || nonceErr != nil {
		return gammaBtauthRequest{}, false
	}
	canonical, err := computeBtauthMessage(lines[1], lines[2], lines[3], bodyHash, nonce, lines[6], lines[7])
	if err != nil || !bytes.Equal(canonical, message) {
		return gammaBtauthRequest{}, false
	}
	return gammaBtauthRequest{
		message:  canonical,
		method:   lines[2],
		target:   lines[3],
		receiver: lines[7],
		nonce:    time.Unix(0, nonce),
	}, true
}

func (self *gammaBtauthProvider) allows(policy *sidecar.ComputePolicy, provider ComputeProviderId, request gammaBtauthRequest) bool {
	direct := policy.DirectProvider(string(provider))
	if direct == nil || direct.Netuid != self.netuid || direct.ApiHost == "" || direct.ReceiverHotkey != request.receiver {
		return false
	}
	if _, err := ParseGammaAccountId(request.receiver); err != nil {
		return false
	}
	return slices.ContainsFunc(direct.Targets, func(target *sidecar.ComputePolicyDirectTarget) bool {
		return target != nil && target.Method == request.method && target.Path == request.target
	})
}

// takeAttempt reserves a slot in a rolling window. Once full, the oldest slot is the next one to replace.
// Backend failures keep their slot so a retry cannot exceed the attempt cap.
func (self *gammaBtauthProvider) takeAttempt(clock sidecar.Clock) (time.Time, bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	now := clock.Now()
	if now.Before(self.lastAttempt) {
		return time.Time{}, false
	}
	if len(self.attempts) < self.binding.MaxSignatures {
		self.attempts = append(self.attempts, now)
	} else {
		if now.Sub(self.attempts[self.nextAttempt]) < self.binding.RateWindow {
			return time.Time{}, false
		}
		self.attempts[self.nextAttempt] = now
		self.nextAttempt = (self.nextAttempt + 1) % self.binding.MaxSignatures
	}
	self.lastAttempt = now
	return now, true
}
