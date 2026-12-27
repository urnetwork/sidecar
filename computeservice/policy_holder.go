// The newest signed compute policy as a server process holds it (DESIGN-COMPUTE §5.4): what the broker authorizes by and
// what the price job lists TEE models by. It is the device's own store, gate and fetcher (attest_policy_store.go,
// attest_gate.go, attest_policy_fetch.go) under the key this build pins, so a server takes no policy a device wouldn't
// take and holds no key of its own.
//
//   - No policy rather than an older one. Policy answers nil until a verified policy is held, once its own not_after
//     has passed, and while anything verified, here or in another process, has named a newer version than the one held.
//     It never falls back to the last good one.
//   - Across restarts. The state file and the highest version seen are kept in Redis under {cmpv}, public data that names
//     no network. Every process shares the version, which only rises, so neither a restart nor a source that serves an
//     older policy takes a process back. Where Redis lost both, the newest freshness ticket still names the version
//     required.
//   - Never on a request. One goroutine reads Redis and the sources, at once and then each RefreshInterval; Policy reads
//     memory alone.
//
// Safe for concurrent use.

package computeservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The holder's settings (QD-702).
type ComputePolicyHolderSettings struct {
	// Between two passes over the sources: a new policy, a revoked chip among its lines, reaches every process within it.
	RefreshInterval time.Duration
	// One pass's bound, the sources' and Redis's calls together.
	RefreshTimeout time.Duration
	// Tries at raising the shared version against other processes in one pass.
	VersionTryMaxCount int
}

// The defaults, the only place one is set.
func DefaultComputePolicyHolderSettings() *ComputePolicyHolderSettings {
	return &ComputePolicyHolderSettings{
		RefreshInterval:    5 * time.Minute,
		RefreshTimeout:     2 * time.Minute,
		VersionTryMaxCount: 8,
	}
}

// What a holder is built over.
type ComputePolicyHolderArgs struct {
	// The process's Redis, where {cmpv} lives. Required.
	Redis sidecar.Redis
	// nil: DefaultComputePolicyHolderSettings.
	Settings *ComputePolicyHolderSettings
	// The formats' limits and the sources' urls. nil: sidecar.DefaultAttestSettings.
	Attest *sidecar.AttestSettings
	// nil: this build's, which verifies nothing until a release pins the release key.
	Verifier *sidecar.ComputePolicyVerifier
	// nil: Attest's urls, ur.io's serving path, in an environment of the production or staging kind, and none in any
	// other: a test's process or a developer's calls no server of ours.
	Sources []sidecar.ComputePolicySource
	// The environment this process runs in, whose kind the providers' settings give. Empty: no default source.
	Environment string
	// nil: the wall clock.
	Clock sidecar.Clock
	// nil discards.
	Log sidecar.Logger
}

// See the file header.
type ComputePolicyHolder struct {
	settings *ComputePolicyHolderSettings
	attest   *sidecar.AttestSettings
	redis    sidecar.Redis
	verifier *sidecar.ComputePolicyVerifier
	sources  []sidecar.ComputePolicySource
	clock    sidecar.Clock
	log      sidecar.Logger

	// The pass's own, no other goroutine's.
	store   *sidecar.ComputePolicyStore
	gate    *sidecar.ComputePolicyGate
	fetcher *sidecar.ComputePolicyFetcher
	said    string

	stateLock sync.Mutex
	// The policy the newest pass judged current, nil for none.
	policy *sidecar.ComputePolicy
	// Whether a pass has read the version other processes saw.
	versionRead bool
	version     uint64
}

// A holder over args, which reads nothing until Run.
func NewComputePolicyHolder(args *ComputePolicyHolderArgs) (*ComputePolicyHolder, error) {
	if args == nil || args.Redis == nil {
		return nil, errors.New("compute policy holder: no Redis")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultComputePolicyHolderSettings()
	}
	if settings.RefreshInterval <= 0 || settings.RefreshTimeout <= 0 || settings.VersionTryMaxCount <= 0 {
		return nil, errors.New("compute policy holder: every setting is positive")
	}
	self := &ComputePolicyHolder{
		settings: settings, attest: args.Attest, redis: args.Redis, verifier: args.Verifier, sources: args.Sources,
		clock: args.Clock, log: args.Log,
	}
	if self.attest == nil {
		self.attest = sidecar.DefaultAttestSettings()
	}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	if self.log == nil {
		self.log = sidecar.NewNoopLogger()
	}
	if self.verifier == nil {
		self.verifier = sidecar.NewComputePolicyVerifier(self.attest)
	}
	if self.sources == nil && args.Environment != "" &&
		slices.Contains([]ComputeDeploymentKind{ComputeDeploymentProduction, ComputeDeploymentStaging}, DefaultComputeProviderSettings().EnvironmentKind(args.Environment)) {
		for _, base := range self.attest.FetchBaseUrls {
			source, err := sidecar.NewComputePolicyHttpSource(base, nil, self.attest)
			if err != nil {
				return nil, err
			}
			self.sources = append(self.sources, source)
		}
	}
	return self, nil
}

// The newest verified policy where it may be used now, else nil. Reads memory alone.
func (self *ComputePolicyHolder) Policy() *sidecar.ComputePolicy {
	self.stateLock.Lock()
	policy, versionRead, version := self.policy, self.versionRead, self.version
	self.stateLock.Unlock()
	if policy == nil || !versionRead || policy.Version < version || !policy.Current(self.clock.Now()) {
		return nil
	}
	return policy
}

// Refreshes at once and then each RefreshInterval, until ctx ends.
func (self *ComputePolicyHolder) Run(ctx context.Context) {
	for ctx.Err() == nil {
		self.say(self.Refresh(ctx))
		select {
		case <-ctx.Done():
		case <-self.clock.After(self.settings.RefreshInterval):
		}
	}
}

// One pass: the state kept, what the sources hold, and the version every process shares. What was taken stays taken
// where a source or Redis failed, and the error says what did. Not for concurrent use: Run's, or a test's.
func (self *ComputePolicyHolder) Refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, self.settings.RefreshTimeout)
	defer cancel()
	if self.store == nil {
		if err := self.open(ctx); err != nil {
			return err
		}
	}
	fetchErr := self.fetcher.Fetch(ctx)
	policy, currentErr := self.gate.PolicyCurrent()
	version, versionErr := self.raiseVersion(ctx, self.store.HighestSeen())

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.policy = policy
	if versionErr == nil {
		self.versionRead = true
	}
	self.version = max(self.version, version, self.store.HighestSeen())
	return errors.Join(currentErr, versionErr, fetchErr)
}

// The store over the state kept, its gate and its fetcher. The state is read first: a store that started without it would
// take an older policy for the newest.
func (self *ComputePolicyHolder) open(ctx context.Context) error {
	state, found, err := self.redis.HashGet(ctx, ComputePolicyRedisKey(), computePolicyStateField)
	if err != nil {
		return fmt.Errorf("the compute policy's state did not read: %w", err)
	}
	if !found {
		state = nil
	}
	store, err := sidecar.NewComputePolicyStore(&sidecar.ComputePolicyStoreArgs{
		Store:    &computePolicyRedisStore{holder: self, state: state},
		Verifier: self.verifier,
		Settings: self.attest,
		Clock:    self.clock,
		Log:      self.log,
	})
	if err != nil {
		return err
	}
	gate, err := sidecar.NewComputePolicyGate(&sidecar.ComputePolicyGateArgs{
		Store: store, Verifier: self.verifier, Settings: self.attest, Log: self.log,
	})
	if err != nil {
		return err
	}
	fetcher, err := sidecar.NewComputePolicyFetcher(&sidecar.ComputePolicyFetcherArgs{
		Store: store, Gate: gate, Sources: self.sources, Settings: self.attest, Log: self.log,
	})
	if err != nil {
		return err
	}
	self.store, self.gate, self.fetcher = store, gate, fetcher
	return nil
}

// The highest version any process has seen, raised to seen where it is lower.
func (self *ComputePolicyHolder) raiseVersion(ctx context.Context, seen uint64) (uint64, error) {
	key := ComputePolicyVersionRedisKey()
	for range self.settings.VersionTryMaxCount {
		value, found, err := self.redis.Get(ctx, key)
		if err != nil {
			return 0, fmt.Errorf("the compute policy's version did not read: %w", err)
		}
		held := uint64(0)
		if found {
			if held, err = strconv.ParseUint(string(value), 10, 64); err != nil {
				return 0, errors.New("the compute policy's version is no number")
			}
		}
		if seen <= held {
			return held, nil
		}
		next := []byte(strconv.FormatUint(seen, 10))
		var set bool
		if found {
			set, err = self.redis.CompareAndSet(ctx, key, value, next, 0)
		} else {
			set, err = self.redis.SetIfAbsent(ctx, key, next, 0)
		}
		if err != nil {
			return 0, fmt.Errorf("the compute policy's version did not write: %w", err)
		}
		if set {
			return seen, nil
		}
	}
	return 0, errors.New("the compute policy's version kept changing")
}

// Logs a pass's outcome when it differs from the one before, never one line a pass. The errors name files and versions,
// all public.
func (self *ComputePolicyHolder) say(err error) {
	said := "no compute policy is held"
	if policy := self.Policy(); policy != nil {
		said = fmt.Sprintf("compute policy %d is held", policy.Version)
	}
	if err != nil {
		said += ": " + strings.ReplaceAll(err.Error(), "\n", "; ")
	}
	if said == self.said {
		return
	}
	self.said = said
	if err != nil {
		self.log.Warningf("[attest]%s", said)
		return
	}
	self.log.Infof("[attest]%s", said)
}

// The hash's one field: the store's state file as it wrote it.
const computePolicyStateField = "state"

// The store's one file, in Redis. Another process may write an older one over a newer one, which the shared version then
// keeps every process from using.
type computePolicyRedisStore struct {
	holder *ComputePolicyHolder
	state  []byte
}

var _ sidecar.SidecarStore = (*computePolicyRedisStore)(nil)

func (self *computePolicyRedisStore) Open(name string) (io.ReadCloser, error) {
	if self.state == nil {
		return nil, sidecar.ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(self.state)), nil
}

func (self *computePolicyRedisStore) Create(name string) (sidecar.SidecarStoreWriter, error) {
	return &computePolicyRedisWriter{store: self}, nil
}

func (self *computePolicyRedisStore) Remove(name string) error {
	return sidecar.ErrSidecarStoreFailed
}

func (self *computePolicyRedisStore) List(prefix string) ([]sidecar.SidecarStoreEntry, error) {
	return nil, sidecar.ErrSidecarStoreFailed
}

func (self *computePolicyRedisStore) Directory(name string, class string) (sidecar.SidecarStore, error) {
	return nil, sidecar.ErrSidecarStoreFailed
}

// One write of the state file.
type computePolicyRedisWriter struct {
	store  *computePolicyRedisStore
	buffer bytes.Buffer
}

func (self *computePolicyRedisWriter) Write(data []byte) (int, error) {
	return self.buffer.Write(data)
}

func (self *computePolicyRedisWriter) Commit() error {
	holder := self.store.holder
	ctx, cancel := context.WithTimeout(context.Background(), holder.settings.RefreshTimeout)
	defer cancel()
	state := bytes.Clone(self.buffer.Bytes())
	if err := holder.redis.HashSet(ctx, ComputePolicyRedisKey(), map[string][]byte{computePolicyStateField: state}); err != nil {
		return err
	}
	self.store.state = state
	return nil
}

func (self *computePolicyRedisWriter) Close() error {
	return nil
}
