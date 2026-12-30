//go:build !ios_extension && !sidecar_http

// DESIGN-COMPUTE §5.6's pass cache (Q-ATTEST-3; ATTEST-M14-05): a verified pass is kept per provider, instance or VM,
// and key, so a conversation's turns reuse one check:
//
//   - an inference pass for PassLifetime, 10 minutes, or until the instance's key changes, whichever is first: a
//     lookup under another key misses and drops the pass, so a rotated key is noticed at once and a pass is never
//     shared across keys;
//   - an enclave's pass for its provisioning alone (one use, §5.6): taken once, within EnclavePassLifetime, and gone;
//   - a pass found under a policy other than the one it was verified under misses, so a newer policy, a revocation's
//     among them, is applied to the next call, never to a pass kept from before it;
//   - at most PassMaxCount passes, the one verified longest ago going first.
//
// The cache holds no secret: a pass is what the record carries and what the device verified. It reads time only from
// its clock. Safe for concurrent use; no lock is held across a call out.

package sidecar

import (
	"crypto/sha256"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One verified pass (§5.3's "what a pass is"): the result the record carries, and what a caller reads beside it that
// §5.8's result leaves out. Read-only once returned.
type AttestPass struct {
	// Independent evidence, never copied from a model or broker claim.
	custody *inferTeeCustody
	// What the record's model_call and enclave entries carry (§5.8).
	Result *protocol.AttestationResult
	// The binding scheme the evidence was checked under.
	Scheme AttestScheme
	// The chip's identity the CPU verifier read: intel_ppid or amd_chip_id and the id in lowercase hex, which §11.7's
	// keeper rule and §11.10's Where row read (§5.8's result carries none: compute-plan-enc-readings).
	ChipKind string
	ChipId   string
	// The CPU verifier's claims, one of the two.
	Tdx *AttestTdxClaims
	Snp *AttestSnpClaims
	// Each GPU's claims, where the profile names GPUs (ATTEST-M15-01).
	Gpus []*AttestGpuClaims
	// Local diagnostic, populated only on a newly verified pass before
	// publication. No serial leaves with a record.
	GpuSeenOnOtherChip bool
	// SHA-256 of the key bound: the E2E key, H, the exchange hash or the installed SSH keys' hash, by scheme.
	KeySha256 [sha256.Size]byte
	// When it was verified, by the verifier's clock, and when it stops passing.
	VerifiedAt time.Time
	Expires    time.Time
	// Whether it serves one provisioning alone (§5.6): the enclave schemes'.
	OneUse bool
}

// The result, a copy a caller may keep.
func (self *AttestPass) ResultCopy() *protocol.AttestationResult {
	result := proto.Clone(self.Result).(*protocol.AttestationResult)
	// Hardware identifiers stay beside the chip id on this device.
	result.GpuIds = nil
	return result
}

// A pass's place: one per provider and instance or VM.
type attestPassKey struct {
	provider string
	instance string
}

// See the file header.
type AttestPassCache struct {
	settings *AttestSettings
	clock    Clock
	// where the passes saw each GPU, which outlives the pass's place here
	gpus *attestGpuPlaces

	stateLock sync.Mutex
	passes    map[attestPassKey]*AttestPass
}

// A cache over settings (nil: DefaultAttestSettings), reading clock (nil: real time).
func NewAttestPassCache(settings *AttestSettings, clock Clock) *AttestPassCache {
	if settings == nil {
		settings = DefaultAttestSettings()
	}
	return &AttestPassCache{
		settings: settings,
		clock:    clockOrReal(clock),
		gpus:     newAttestGpuPlaces(settings),
		passes:   map[attestPassKey]*AttestPass{},
	}
}

// Keeps pass as the one of its provider and instance, replacing any other, the one with another key included. A pass
// with no instance, or one already expired, is not kept.
func (self *AttestPassCache) Put(pass *AttestPass) {
	self.keep(pass, false)
}

// A new pass from the verifier is still private until insertion. A pass
// from a caller can be shared already, so keep it read-only.
func (self *AttestPassCache) keep(pass *AttestPass, fresh bool) {
	if pass == nil || pass.Result == nil || pass.Result.GetInstanceId() == "" {
		return
	}
	now := self.clock.Now()
	if !clockBeforeEnd(now, pass.Expires) {
		return
	}
	key := attestPassKey{provider: pass.Result.GetProvider(), instance: pass.Result.GetInstanceId()}
	self.gpus.note(pass, now)
	if fresh {
		pass.GpuSeenOnOtherChip = self.gpus.onAnotherChip(pass, now)
	}
	testHookBarrier("attest_pass_cache.keep.before", key.instance)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.passes[key] = pass
		self.pruneWithLock(now)
	}()
	testHookBarrier("attest_pass_cache.keep.after", key.instance)
}

// The pass of provider's instance for the key whose SHA-256 is keySha256 (AttestPass.KeySha256, as the result records
// it), verified under policyVersion and still current: nil where there is none. A pass kept under another key is
// dropped, since the instance's key changed; a one-use pass is taken, so the next lookup misses.
func (self *AttestPassCache) Get(provider string, instanceId string, keySha256 [sha256.Size]byte, policyVersion uint64) *AttestPass {
	now := self.clock.Now()
	testHookBarrier("attest_pass_cache.take.before", instanceId)
	defer testHookBarrier("attest_pass_cache.take.after", instanceId)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	place := attestPassKey{provider: provider, instance: instanceId}
	pass := self.passes[place]
	if pass == nil {
		return nil
	}
	if pass.KeySha256 != keySha256 || !clockBeforeEnd(now, pass.Expires) || pass.Result.GetPolicyVersion() != policyVersion {
		delete(self.passes, place)
		return nil
	}
	if pass.OneUse {
		// the one use: the lock makes the take one lookup's alone
		delete(self.passes, place)
	}
	return pass
}

// Drops every pass of provider's instance, as when its evidence or a call to it refused.
func (self *AttestPassCache) Forget(provider string, instanceId string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.passes, attestPassKey{provider: provider, instance: instanceId})
}

// How many passes are kept now, expired ones not yet pruned included.
func (self *AttestPassCache) Len() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.passes)
}

// Drops expired passes, then the ones verified longest ago while more than PassMaxCount remain. Non-positive keeps
// none.
func (self *AttestPassCache) pruneWithLock(now time.Time) {
	for place, pass := range self.passes {
		if !clockBeforeEnd(now, pass.Expires) {
			delete(self.passes, place)
		}
	}
	for len(self.passes) > max(self.settings.PassMaxCount, 0) {
		var oldestPlace attestPassKey
		var oldest *AttestPass
		for place, pass := range self.passes {
			if oldest == nil || pass.VerifiedAt.Before(oldest.VerifiedAt) {
				oldestPlace, oldest = place, pass
			}
		}
		delete(self.passes, oldestPlace)
	}
}
