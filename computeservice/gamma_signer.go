// K_P's signer on the computeservice hosts (DESIGN-COMPUTE §10.5, D-GAMMA-1; QD-1636): what signs a btauth/1 request
// under a provider's spending hotkey, and nothing else. It signs three things:
//
//	a direct call    the broker's authorization of one device's call: a method and target the policy pins (§6.6)
//	a relayed call   what the TEE path sends Chutes for one sealed call (§6.6, §10.4): the instance list of a model the
//	                 policy's Chutes line pins, and the post to that line's invoke route
//	an account read  URnetwork's own question to the provider: engy's usage record of one nonce or body hash, SayGM's
//	                 and Chutes' balance of K_P. A GET of a target built here, with no body. It spends nothing
//
// A direct provider's are to the receiver the newest verified policy pins. The policy gives Chutes no direct line, so
// its receiver is the reviewed service_hotkey of compute_gamma.yml. Each is within NonceMaxSkew of the clock, and calls
// and reads are held to rates of their own, so neither starves the other. SignAccountRead takes the third alone, for the
// route compute_direct_settle asks by.
//
// btauth/1 is the providers' own protocol, and its schemes are classical (Sr25519, Ed25519): §2.6's row for outside
// providers' keys. The key itself is the host's (server/computehost), which gives this only what signs.

package computeservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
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

// GammaSignerSettings bounds what each provider's K_P signs in one process. The rates are generous for honest use and
// bound a broker that is not: what a leaked signature may cost stays the prepaid credit (§10.5).
type GammaSignerSettings struct {
	// The most calls, and apart from them the most account reads, signed for one provider in a RateWindow: 6,000 each. The
	// broker answers capacity past the first, of which one relayed call takes two, its instance list and its invoke.
	// compute_direct_settle asks one call after another, so its reads stay far below the second.
	MaxSignatures int
	MaxReads      int
	RateWindow    time.Duration
	// The longest btauth/1 message: 1 KiB, several times the longest the broker makes.
	MessageMaxByteCount int
}

func DefaultGammaSignerSettings() *GammaSignerSettings {
	return &GammaSignerSettings{
		MaxSignatures:       6_000,
		MaxReads:            6_000,
		RateWindow:          1 * time.Minute,
		MessageMaxByteCount: 1024,
	}
}

// An error for settings no signer may run under: a bound not positive.
func (self *GammaSignerSettings) Validate() error {
	if self == nil || self.MaxSignatures <= 0 || self.MaxReads <= 0 || self.RateWindow <= 0 || self.MessageMaxByteCount <= 0 {
		return errors.New("gamma signer: every bound must be positive")
	}
	return nil
}

// GammaBtauthBinding associates one provider's public hotkey and rate settings with its signing backend.
type GammaBtauthBinding struct {
	PublicKey     GammaAccountId
	Scheme        string
	MaxSignatures int
	// The account reads' own cap, over the same RateWindow.
	MaxReads   int
	RateWindow time.Duration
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
	// compute_gamma.yml's service_hotkey, a relayed call's receiver
	service string

	calls gammaBtauthRate
	reads gammaBtauthRate
}

// One rolling window of signing attempts.
type gammaBtauthRate struct {
	lock        sync.Mutex
	attempts    []time.Time
	nextAttempt int
	lastAttempt time.Time
}

// NewGammaHotkeySigner binds each backend to K_P in compute_gamma.yml. The providers support Sr25519 and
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
			binding.Sign == nil || binding.MaxSignatures <= 0 || binding.MaxReads <= 0 || binding.RateWindow <= 0 {
			return nil, GammaSignerInvalidSetup
		}
		signer.providers[id] = &gammaBtauthProvider{
			binding: binding,
			netuid:  triple.Netuid,
			sender:  binding.PublicKey.Ss58(),
			service: triple.ServiceHotkey.Ss58(),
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
	return self.sign(ctx, provider, message, false)
}

// SignAccountRead signs as SignBtauth does, but an account read alone: a direct or relayed call is refused by policy, so
// what reaches the signer only through this can start no paid call.
func (self *GammaHotkeySigner) SignAccountRead(ctx context.Context, provider ComputeProviderId, message []byte) ([]byte, error) {
	return self.sign(ctx, provider, message, true)
}

func (self *GammaHotkeySigner) sign(ctx context.Context, provider ComputeProviderId, message []byte, onlyRead bool) ([]byte, error) {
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
	read := gammaAccountRead(provider, request, binding.sender)
	policy := self.policy()
	now := self.clock.Now()
	if policy == nil || policy.Version == 0 || !policy.Current(now) || onlyRead && !read || !binding.allows(policy, provider, request, read) {
		return nil, self.refuse(GammaSignerPolicyRefused)
	}
	policyVersion := policy.Version
	if !self.nonceCurrent(request.nonce, now) {
		return nil, self.refuse(GammaSignerNonceRefused)
	}
	rate, maxCount := &binding.calls, binding.binding.MaxSignatures
	if read {
		rate, maxCount = &binding.reads, binding.binding.MaxReads
	}
	reservedAt, taken := rate.takeAttempt(self.clock, maxCount, binding.binding.RateWindow)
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
	message    []byte
	method     string
	target     string
	bodySha256 []byte
	receiver   string
	nonce      time.Time
}

// Whether request is one of the reads provider's adapter signs under sender's account (provider_engy.go,
// provider_saygm.go, chutes_gamma.go): a GET with no body, whose target is exactly the one the adapter would build.
func gammaAccountRead(provider ComputeProviderId, request gammaBtauthRequest, sender string) bool {
	emptySha256 := sha256.Sum256(nil)
	if request.method != http.MethodGet || !bytes.Equal(request.bodySha256, emptySha256[:]) {
		return false
	}
	if provider == ComputeProviderIdChutes {
		// it reads the balance of whoever signs
		return request.target == computeChutesGammaBalancePath
	}
	path, query, found := strings.Cut(request.target, "?")
	if !found {
		return false
	}
	// each query has one member, so the value is what follows its name, and a second member makes no such value
	name, value, _ := strings.Cut(query, "=")
	switch {
	case provider == ComputeProviderIdEngy && path == computeEngyUsagePath && name == computeEngyQueryNonce:
		nonce, err := strconv.ParseInt(value, 10, 64)
		return err == nil && 0 < nonce && strconv.FormatInt(nonce, 10) == value
	case provider == ComputeProviderIdEngy && path == computeEngyUsagePath && name == computeEngyQueryBody:
		bodySha256, err := hex.DecodeString(value)
		return err == nil && len(bodySha256) == sha256.Size && hex.EncodeToString(bodySha256) == value
	case provider == ComputeProviderIdSaygm && path == computeSaygmBalancePath && name == computeSaygmQueryHotkey:
		return value == url.QueryEscape(sender)
	}
	return false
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
		message:    canonical,
		method:     lines[2],
		target:     lines[3],
		bodySha256: bodyHash,
		receiver:   lines[7],
		nonce:      time.Unix(0, nonce),
	}, true
}

// Whether request is one the TEE path sends for a sealed call (broker_chutes.go): a GET, with no body, of the instance
// list of a model line pins, or a POST to line's invoke route, whose body is sealed to the instance and says nothing here.
func gammaRelayedCall(line *sidecar.ComputePolicyProvider, request gammaBtauthRequest) bool {
	emptySha256 := sha256.Sum256(nil)
	return slices.ContainsFunc(line.Models, func(model *sidecar.ComputePolicyModel) bool {
		if model == nil {
			return false
		}
		route, ok := computeTeeRouteOf(line, model.ProviderModelId)
		switch {
		case !ok:
			return false
		case request.method == http.MethodGet:
			return request.target == route.instances.Path && bytes.Equal(request.bodySha256, emptySha256[:])
		default:
			return request.method == http.MethodPost && request.target == route.invoke.Path
		}
	})
}

func (self *gammaBtauthProvider) allows(policy *sidecar.ComputePolicy, provider ComputeProviderId, request gammaBtauthRequest, read bool) bool {
	if provider == ComputeProviderIdChutes {
		if self.netuid != computeChutesNetuid || request.receiver != self.service {
			return false
		}
		// what stands at Chutes is read after the policy drops it too: neither the receiver nor the target is the policy's
		line := policy.Provider(string(provider))
		return read || line != nil && gammaRelayedCall(line, request)
	}
	direct := policy.DirectProvider(string(provider))
	if direct == nil || direct.Netuid != self.netuid || direct.ApiHost == "" || direct.ReceiverHotkey != request.receiver {
		return false
	}
	if _, err := ParseGammaAccountId(request.receiver); err != nil {
		return false
	}
	return read || slices.ContainsFunc(direct.Targets, func(target *sidecar.ComputePolicyDirectTarget) bool {
		return target != nil && target.Method == request.method && target.Path == request.target
	})
}

// takeAttempt reserves a slot in a rolling window of maxCount. Once full, the oldest slot is the next one to replace.
// Backend failures keep their slot so a retry cannot exceed the attempt cap.
func (self *gammaBtauthRate) takeAttempt(clock sidecar.Clock, maxCount int, window time.Duration) (time.Time, bool) {
	self.lock.Lock()
	defer self.lock.Unlock()
	now := clock.Now()
	if now.Before(self.lastAttempt) {
		return time.Time{}, false
	}
	if len(self.attempts) < maxCount {
		self.attempts = append(self.attempts, now)
	} else {
		if now.Sub(self.attempts[self.nextAttempt]) < window {
			return time.Time{}, false
		}
		self.attempts[self.nextAttempt] = now
		self.nextAttempt = (self.nextAttempt + 1) % maxCount
	}
	self.lastAttempt = now
	return now, true
}
