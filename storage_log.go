//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net/http"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The keyless authorization-log sequencer used by a store holder or api.
type ConfigSequencer struct {
	cluster  BlobCluster
	settings ConfigSequencerSettings
	hooks    ConfigSequencerHooks
	// when its store opened
	openedAt time.Time

	stateLock sync.Mutex
	networks  map[Id]*configSequencerNetwork
	idle      chan struct{}
	// each followed log's tip that the hosted store was seen to have (FollowHosted)
	hostedTips map[Id]*bridge.AuthPin
}

// The sequencer's limits and parts: the attempts at an append and at a
// create-once write, a read page's entries and bytes, a listing page's keys,
// the networks whose verifiers stay cached, an entry's most bytes, the clock,
// and the verifier's rules. A non-positive number, a nil clock or nil rules
// take their defaults.
type ConfigSequencerSettings struct {
	AppendAttemptCount    int
	ImmutableAttemptCount int
	ReadPageCount         int
	ReadPageByteCount     int64
	ListPageCount         int
	NetworkCount          int
	EntryMaxByteCount     int64
	Clock                 Clock
	Verifier              *ConfigLogSettings
	// The look-up a network's verifier asks for a key its rows name by hash
	// that no entry it applied carried (§6.9's keys row; D-TEAM-44): api's,
	// over the network's identity rows, so a verifier loaded from a base's
	// rows once retention took the entries before it finds the keys those
	// entries named. Nil asks nothing past the keys the network's verifiers
	// applied, which the sequencer keeps while it holds the network. Unused
	// where Verifier names a store of its own.
	SigningKeyFetcher func(networkId Id) SigningKeyFetcher
	// A holder persists restores and interrupted adoptions in its store's control
	// files. A hosted writer instead uses its caller's adoption and reseed gates.
	Control ConfigSequencerControl
}

// The defaults: 64 attempts at an append and 2 at a create-once write, read
// pages of 1,024 entries within one rows object's most bytes, listings of 999
// keys, 10,000 cached networks, 16 MiB an entry, the real clock, the default
// verifier rules, and no control files.
func DefaultConfigSequencerSettings() *ConfigSequencerSettings {
	return &ConfigSequencerSettings{
		AppendAttemptCount:    64,
		ImmutableAttemptCount: 2,
		ReadPageCount:         1024,
		ReadPageByteCount:     int64(configRowsMaxByteCount),
		ListPageCount:         999,
		NetworkCount:          10000,
		EntryMaxByteCount:     16 * 1024 * 1024,
		Clock:                 RealClock{},
		Verifier:              DefaultConfigLogSettings(),
	}
}

// A conditional write's settlement for the hosted write budget.
type ConfigSequencerWriteOutcome int

const (
	ConfigSequencerWritten ConfigSequencerWriteOutcome = iota + 1
	ConfigSequencerUnsettled
	ConfigSequencerAlreadyHeld
)

// Hooks run at the network's serialized writer. A hook must not call the
// sequencer again for that network. Borrowed log state and bytes are read-only.
type ConfigSequencerHooks struct {
	PutContext     func(context.Context, Id, string, int64) context.Context
	Wrote          func(context.Context, Id, string, int64, ConfigSequencerWriteOutcome)
	CheckStatement func(context.Context, Id, *ConfigState, []byte, ConfigVerdict, int64) error
	CheckTick      func(context.Context, Id, *ConfigState, *bridge.ApiTick, int64) error
	Limiter        ConfigSequencerLimiter
	Intent         func(context.Context, Id)
	Landed         func(context.Context, Id, *bridge.AuthPin, *ConfigState, []byte)
	// Runs in Landed's place for a run of another store's log written whole, once it is committed: its tip, the state
	// there and the tip's entry.
	Took func(context.Context, Id, *bridge.AuthPin, *ConfigState, []byte)
	// Runs for both a new entry and a retry. A failure leaves the durable entry
	// standing, so the next identical request can publish its answer again.
	Answered func(context.Context, Id, *bridge.AuthPin, *ConfigState, bool) error
	// A zero holder names api's local_store answer. A nonzero holder names a
	// completed handoff and is included in local_store_moved.
	Moved func(Id) (holder Id, moved bool)
	// Asked before a holder's first append since its store opened, of a log its control files don't know to have gone:
	// where the hosted store stands with the log of that Genesis (storage_log_hosted.go). An error refuses nothing, but for
	// ErrConfigHostedNotConnected in the first minute.
	Hosted func(ctx context.Context, id Id, genesisSha256 [sha256.Size]byte) (ConfigHostedLog, error)
	// Judges each try at an entry's create right before it is sent, after every other check of the append, and answers
	// the context it is sent with. An error sends nothing; a *ConfigSequencerError is the append's answer as it is.
	Admit func(context.Context, Id) (context.Context, error)
	// Test fixtures can stop the writer after a durable step and reopen it.
	Barrier func(context.Context, string, Id, uint64) error
	// A test fixture may simulate a sequencer withholding an entry.
	HideRead func(Id, uint64) bool
}

// One network's slot: the gate that serializes its operations, the callers
// holding or awaiting it, and the cached verifier with what applying entries
// noted beside it (the Genesis bytes, each base's pin by its signed header's
// digest, the bases in order, the last tick's time), and the control
// checkpoint last read.
type configSequencerNetwork struct {
	id         Id
	gate       chan struct{}
	users      int
	lastUse    time.Time
	log        *ConfigLog
	genesis    []byte
	basePins   map[[sha256.Size]byte]*bridge.AuthPin
	bases      []configSequencerBase
	lastTick   *time.Time
	checkpoint ConfigSequencerCheckpoint
	// whether the hosted store answered that it doesn't have this log, and when to ask again where it didn't answer
	// (storage_log_hosted.go)
	hostedAsked bool
	hostedAskAt time.Time
	// the keys its rows name by hash that its verifiers applied or the
	// look-up found (D-TEAM-44), kept through clearVerifier while the
	// sequencer holds the network, so a verifier loaded again from a base's
	// rows still finds them; nil until the first load
	signingKeys *SigningKeyStore
}

// One base the cached verifier applied: its pin, its signed header's SHA-256,
// its entry time, the position it folded through and its rows' digest, which
// a repeated base and a retention pass read.
type configSequencerBase struct {
	pin           *bridge.AuthPin
	digest        [sha256.Size]byte
	timeMs        int64
	foldedThrough uint64
	rowsSha256    [sha256.Size]byte
}

// A sequencer over cluster. Settings and hooks are copied, nil settings
// reading as the defaults and nil hooks as none. The verifier's rules are
// copied too, without their bridge body judge, since the sequencer holds no
// key.
func NewConfigSequencer(cluster BlobCluster, settings *ConfigSequencerSettings, hooks *ConfigSequencerHooks) *ConfigSequencer {
	defaults := DefaultConfigSequencerSettings()
	if settings == nil {
		settings = defaults
	}
	resolved := *settings
	if resolved.AppendAttemptCount <= 0 {
		resolved.AppendAttemptCount = defaults.AppendAttemptCount
	}
	if resolved.ImmutableAttemptCount <= 0 {
		resolved.ImmutableAttemptCount = defaults.ImmutableAttemptCount
	}
	if resolved.ReadPageCount <= 0 {
		resolved.ReadPageCount = defaults.ReadPageCount
	}
	if resolved.ReadPageByteCount <= 0 {
		resolved.ReadPageByteCount = defaults.ReadPageByteCount
	}
	if resolved.ListPageCount <= 0 {
		resolved.ListPageCount = defaults.ListPageCount
	}
	if resolved.NetworkCount <= 0 {
		resolved.NetworkCount = defaults.NetworkCount
	}
	if resolved.EntryMaxByteCount <= 0 {
		resolved.EntryMaxByteCount = defaults.EntryMaxByteCount
	}
	if resolved.Clock == nil {
		resolved.Clock = defaults.Clock
	}
	if resolved.Verifier == nil {
		resolved.Verifier = defaults.Verifier
	}
	verifier := *resolved.Verifier
	if verifier.copiedFrom == nil {
		verifier.copiedFrom = resolved.Verifier
	}
	verifier.BridgeBodyJudge = nil
	if verifier.Recovery != nil {
		recovery := *verifier.Recovery
		verifier.Recovery = &recovery
	}
	if verifier.AclPrefix != nil {
		aclPrefix := *verifier.AclPrefix
		verifier.AclPrefix = &aclPrefix
	}
	resolved.Verifier = &verifier
	sequencer := &ConfigSequencer{
		cluster:  cluster,
		settings: resolved,
		networks: map[Id]*configSequencerNetwork{},
		idle:     make(chan struct{}),
	}
	sequencer.openedAt = resolved.Clock.Now()
	if hooks != nil {
		sequencer.hooks = *hooks
	}
	return sequencer
}

// A sequencer over the same store and under the same rules that has read nothing, with no hooks: it reads a half-written
// run that this one's checkpoint waits to finish, and a run it verified is this one's to write.
func (self *ConfigSequencer) Unread() *ConfigSequencer {
	settings := self.settings
	return NewConfigSequencer(self.cluster, &settings, nil)
}

// An active writer or waiter keeps its slot through eviction. Only an idle
// verifier may be replaced, so one network never gets a second lock.
func (self *ConfigSequencer) acquire(ctx context.Context, id Id) (*configSequencerNetwork, error) {
	if self.cluster == nil {
		return nil, ErrBlobClusterUnknown
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		self.stateLock.Lock()
		network := self.networks[id]
		if network == nil && self.settings.NetworkCount <= len(self.networks) {
			var oldest *configSequencerNetwork
			for _, candidate := range self.networks {
				if candidate.users == 0 && (oldest == nil || candidate.lastUse.Before(oldest.lastUse)) {
					oldest = candidate
				}
			}
			if oldest == nil {
				idle := self.idle
				self.stateLock.Unlock()
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-idle:
					continue
				}
			}
			delete(self.networks, oldest.id)
		}
		if network == nil {
			network = &configSequencerNetwork{id: id, gate: make(chan struct{}, 1)}
			network.gate <- struct{}{}
			self.networks[id] = network
		}
		network.users++
		network.lastUse = self.settings.Clock.Now()
		self.stateLock.Unlock()

		select {
		case <-ctx.Done():
			self.release(network, false)
			return nil, ctx.Err()
		case <-network.gate:
			return network, nil
		}
	}
}

// Leaves a network's slot, returning its gate first when held, and wakes the
// acquirers waiting for an idle slot once no caller uses this one.
func (self *ConfigSequencer) release(network *configSequencerNetwork, held bool) {
	if held {
		network.gate <- struct{}{}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	network.users--
	if network.users == 0 {
		close(self.idle)
		self.idle = make(chan struct{})
	}
}

// Drops a network's cached verifier under its gate, so the next operation
// loads it from the store again.
func (self *ConfigSequencer) Forget(ctx context.Context, id Id) error {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	network.clearVerifier()
	return nil
}

// Drops the cached verifier and what was noted beside it. The checkpoint
// stays.
func (self *configSequencerNetwork) clearVerifier() {
	self.log = nil
	self.genesis = nil
	self.basePins = nil
	self.bases = nil
	self.lastTick = nil
}

// After an entry read from the store failed to apply to the cached verifier:
// a malformed or misplaced entry (ErrConfigEntryMalformed: another network's,
// one at another position) leaves the verified state, which the entry did not
// change, for a retry once the store holds the right entry, so a misrouted
// write never costs the verified tip (api's rule before the shared core); a
// fork, missing history or anything else drops the verifier, and the next
// operation reads the store afresh.
func (self *configSequencerNetwork) clearVerifierAfter(err error) {
	if !errors.Is(err, ErrConfigEntryMalformed) {
		self.clearVerifier()
	}
}

// A refusal or an outage as the log's routes answer it: the http status,
// api's code, the tip where one is known, and for local_store_moved the
// holder the store moved to.
type ConfigSequencerError struct {
	Status int
	Code   string
	Tip    *bridge.AuthPin
	Holder Id
	Err    error
}

// The status, code and cause in one line.
func (self *ConfigSequencerError) Error() string {
	return fmt.Sprintf("%d %s: %v", self.Status, self.Code, self.Err)
}

// The cause, for errors.Is and errors.As.
func (self *ConfigSequencerError) Unwrap() error {
	return self.Err
}

// A 503 unavailable around err, with the tip where one is known: the store or
// a hook failed, and the caller may retry.
func configSequencerUnavailable(tip *bridge.AuthPin, err error) error {
	return &ConfigSequencerError{Status: http.StatusServiceUnavailable, Code: "unavailable", Tip: tip, Err: err}
}

// The refusal of a request the log's rules reject: err itself when it already
// carries a status, a limit or a quota; 409 config_tip_moved for a moved tip;
// 503 where a signer's key was not to be had, which refuses nothing;
// 403 feature_unsupported for a base's unknown feature, with no tip before
// the first entry; else 403 config_refused.
func configSequencerRefused(tip *bridge.AuthPin, err error) error {
	var status *ConfigSequencerError
	var limit *ConfigSequencerLimitError
	var quota *ConfigSequencerQuotaError
	if errors.As(err, &status) || errors.As(err, &limit) || errors.As(err, &quota) {
		return err
	}
	if errors.Is(err, ErrConfigTipMoved) {
		return &ConfigSequencerError{Status: http.StatusConflict, Code: "config_tip_moved", Tip: tip, Err: err}
	}
	if errors.Is(err, ErrConfigSignerKeyWaits) {
		// nothing is known of the statement yet: its sender tries again
		return configSequencerUnavailable(tip, err)
	}
	if errors.Is(err, ErrAuthFeatureUnsupported) {
		if tip.GetVersion() == 0 {
			tip = nil
		}
		return &ConfigSequencerError{Status: http.StatusForbidden, Code: "feature_unsupported", Tip: tip, Err: err}
	}
	return &ConfigSequencerError{Status: http.StatusForbidden, Code: "config_refused", Tip: tip, Err: err}
}

// Refuses with 409 once the Moved hook says the network's log is held
// elsewhere: local_store when it names no holder, local_store_moved with the
// holder when it does.
func (self *ConfigSequencer) checkMoved(id Id) error {
	if self.hooks.Moved == nil {
		return nil
	}
	holder, moved := self.hooks.Moved(id)
	if !moved {
		return nil
	}
	code := "local_store"
	if holder != (Id{}) {
		code = "local_store_moved"
	}
	return &ConfigSequencerError{Status: http.StatusConflict, Code: code, Holder: holder}
}

// Reads one object whole, refusing one larger than limit and one whose body
// is shorter or longer than its reported size.
func (self *ConfigSequencer) get(ctx context.Context, key string, limit int64) ([]byte, error) {
	object, err := self.cluster.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	defer object.Body.Close()
	if object.ByteCount < 0 || limit < object.ByteCount {
		return nil, fmt.Errorf("config object %s is %d bytes, limit %d", key, object.ByteCount, limit)
	}
	body := make([]byte, int(object.ByteCount))
	if _, err := io.ReadFull(object.Body, body); err != nil {
		return nil, err
	}
	var extra [1]byte
	if _, err := io.ReadFull(object.Body, extra[:]); !errors.Is(err, io.EOF) {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("config object %s outlasted its reported size", key)
	}
	return body, nil
}

// A base's rows by their SHA-256, held whole and checked against it. Refused
// while an adoption's objects are being written.
func (self *ConfigSequencer) ReadRows(ctx context.Context, networkId Id, digest []byte) ([]byte, error) {
	network, err := self.acquire(ctx, networkId)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.readable(ctx, network); err != nil {
		return nil, err
	}
	return self.readRows(ctx, networkId, digest)
}

// Rows by digest from their content key, refusing a digest of the wrong
// length and bytes that do not hash to it.
func (self *ConfigSequencer) readRows(ctx context.Context, networkId Id, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, errors.New("config rows digest has the wrong length")
	}
	rows, err := self.get(ctx, ConfigRowsKey(networkId, digest), int64(configRowsMaxByteCount))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(rows)
	if !bytes.Equal(sum[:], digest) {
		return nil, errors.New("config rows do not match their key")
	}
	return rows, nil
}

// The verifier's source of a base's rows: the store's, read under ctx.
func (self *ConfigSequencer) rowsSource(ctx context.Context) ConfigRowsOnlySource {
	return func(id Id, digest []byte) ([]byte, error) { return self.readRows(ctx, id, digest) }
}

// One stored entry, parsed: its bytes, the AuthEntry, its pin (n, A_n), and
// for a base its projection header.
type configSequencerEntry struct {
	bytes  []byte
	value  *bridge.AuthEntry
	pin    *bridge.AuthPin
	header *bridge.ProjectionHeader
}

// Parses an entry's bytes for the network and computes its chain digest.
// Refuses position 0, another network's entry, and a base whose header names
// no rows digest, each ErrConfigEntryMalformed, as the verifier's Apply calls
// them.
func parseConfigSequencerEntry(id Id, body []byte) (*configSequencerEntry, error) {
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(body, entry); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigEntryMalformed, err)
	}
	if entry.GetN() == 0 || !bytes.Equal(id.Bytes(), entry.GetNetworkId()) {
		return nil, fmt.Errorf("%w: config entry has the wrong network or position", ErrConfigEntryMalformed)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrConfigEntryMalformed, err)
	}
	parsed := &configSequencerEntry{
		bytes: body,
		value: entry,
		pin:   &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]},
	}
	if entry.GetKind() == bridge.AuthEntryKindBase {
		_, header, err := configParseBase(entry)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrConfigEntryMalformed, err)
		}
		if len(header.GetRowsSha256()) != sha256.Size {
			return nil, fmt.Errorf("%w: config base has no rows digest", ErrConfigEntryMalformed)
		}
		parsed.header = header
	}
	return parsed, nil
}

// Parses the entry stored at position, refusing one that names another
// position as ErrConfigEntryMalformed.
func parseConfigSequencerEntryAt(id Id, body []byte, position uint64) (*configSequencerEntry, error) {
	entry, err := parseConfigSequencerEntry(id, body)
	if err == nil && entry.pin.GetVersion() != position {
		err = fmt.Errorf("%w: entry %d is stored at position %d", ErrConfigEntryMalformed, entry.pin.GetVersion(), position)
	}
	return entry, err
}

// Reads and parses the entry stored at position, refusing one that names
// another position.
func (self *ConfigSequencer) entry(ctx context.Context, id Id, position uint64) (*configSequencerEntry, error) {
	body, err := self.get(ctx, ConfigEntryKey(id, position), self.settings.EntryMaxByteCount)
	if err != nil {
		return nil, err
	}
	return parseConfigSequencerEntryAt(id, body, position)
}

// Visits the position keys in bounded pages. stop may end the walk without
// loading the rest of the network's objects.
func (self *ConfigSequencer) walkPositions(ctx context.Context, id Id, after uint64, stop func(uint64) (bool, error)) error {
	start := ConfigEntryKey(id, after)
	for {
		objects, more, err := self.cluster.List(ctx, ConfigEntryKeyPrefix(id), start, self.settings.ListPageCount)
		if err != nil {
			return err
		}
		for _, object := range objects {
			if object.Key <= start {
				return errors.New("config entry listing did not advance")
			}
			start = object.Key
			if n, ok := ParseConfigEntryKey(id, start); ok && after < n {
				done, err := stop(n)
				if done || err != nil {
					return err
				}
			}
		}
		if !more {
			return nil
		}
		if len(objects) == 0 {
			return errors.New("empty config entry listing with more keys")
		}
	}
}

var ErrConfigSequencerGenesisMissing = errors.New("config entries exist without their signed genesis")

// Notes what an applied entry adds beside the verifier: a base's pin and what
// retention reads of it, a tick's time.
func (self *configSequencerNetwork) remember(entry *configSequencerEntry) {
	if entry.header != nil {
		digest := sha256.Sum256(entry.value.GetBody())
		if self.basePins == nil {
			self.basePins = map[[sha256.Size]byte]*bridge.AuthPin{}
		}
		self.basePins[digest] = entry.pin
		self.bases = append(self.bases, configSequencerBase{
			pin: entry.pin, digest: digest, timeMs: entry.value.GetTimeMs(),
			foldedThrough: entry.header.GetFoldedThrough(),
			rowsSha256:    [sha256.Size]byte(entry.header.GetRowsSha256()),
		})
	}
	if entry.value.GetKind() == bridge.AuthEntryKindTick {
		tickTime := time.UnixMilli(entry.value.GetTimeMs())
		self.lastTick = &tickTime
	}
}

// Applies a stored entry to the cached verifier, which must then stand at the
// entry's pin, and notes it.
func (self *ConfigSequencer) apply(ctx context.Context, network *configSequencerNetwork, entry *configSequencerEntry) error {
	if _, err := network.log.Apply(entry.bytes, self.rowsSource(ctx)); err != nil {
		return err
	}
	if !proto.Equal(network.log.Pin(), entry.pin) {
		return errors.New("stored entry did not advance the config verifier")
	}
	network.remember(entry)
	return nil
}

// The rules a network's verifier runs under: Verifier's, with the network's
// own key store where Verifier names none, made at its first load and kept
// through clearVerifier (signingKeys), so a verifier loaded again from a base's
// rows finds the keys an earlier one applied, and asking the network's
// SigningKeyFetcher at a miss. Called under the network's gate.
func (self *ConfigSequencer) verifierSettings(network *configSequencerNetwork) *ConfigLogSettings {
	if self.settings.Verifier.SigningKeys != nil {
		return self.settings.Verifier
	}
	if network.signingKeys == nil {
		var fetcher SigningKeyFetcher
		if self.settings.SigningKeyFetcher != nil {
			fetcher = self.settings.SigningKeyFetcher(network.id)
		}
		network.signingKeys = newConfigSigningKeyStoreOn(nil, nil, fetcher)
	}
	verifier := *self.settings.Verifier
	verifier.SigningKeys = network.signingKeys
	return &verifier
}

// Loads a cold verifier. From Genesis, and after the first retained base, it
// verifies one entry at a time. A retained anchor uses the existing rows-only
// start rule and need only keep the first base's tail.
func (self *ConfigSequencer) load(ctx context.Context, network *configSequencerNetwork, genesisHint []byte) error {
	if network.log != nil {
		return nil
	}
	genesis, err := self.get(ctx, ConfigEntryKey(network.id, 0), self.settings.EntryMaxByteCount)
	if err != nil && !errors.Is(err, ErrBlobNotFound) {
		return err
	}
	genesisMissing := errors.Is(err, ErrBlobNotFound)
	if genesisMissing {
		first, err := self.entry(ctx, network.id, 1)
		if errors.Is(err, ErrBlobNotFound) {
			if genesisHint == nil {
				return nil
			}
			genesis = genesisHint
		} else if err != nil {
			return err
		} else {
			chain := bridge.GenesisChain(genesisHint)
			if genesisHint == nil || first.header == nil || !bytes.Equal(chain[:], first.value.GetPrevChain()) {
				return ErrConfigSequencerGenesisMissing
			}
			genesis = genesisHint
		}
	}
	verifier := self.verifierSettings(network)
	log, err := NewConfigLogRowsOnly(verifier, genesis)
	if err != nil {
		return err
	}
	if log.State().NetworkId() != network.id {
		// a misrouted rebuild: the run is refused whole, as
		// RestoreConfigLogRowsOnly refuses it for a network-scoped reader
		return &ConfigRunError{Reason: "genesis names another network"}
	}

	var anchor []*configSequencerEntry
	haveStart := false
	network.genesis = bytes.Clone(genesis)
	err = self.walkPositions(ctx, network.id, 0, func(n uint64) (bool, error) {
		entry, err := self.entry(ctx, network.id, n)
		if err != nil {
			return false, err
		}
		if network.log != nil {
			return false, self.apply(ctx, network, entry)
		}
		if !haveStart && n == 1 {
			network.log = log
			return false, self.apply(ctx, network, entry)
		}
		haveStart = true
		anchor = append(anchor, entry)
		if entry.header == nil {
			return false, nil
		}
		retained := &ConfigRetained{SignedGenesis: genesis}
		for _, part := range anchor {
			retained.Entries = append(retained.Entries, part.bytes)
		}
		network.log, err = RestoreConfigLogRowsOnly(verifier, retained, self.rowsSource(ctx), nil)
		if err != nil {
			return false, err
		}
		for _, part := range anchor {
			network.remember(part)
		}
		anchor = nil
		return false, nil
	})
	if err != nil {
		network.clearVerifier()
		return err
	}
	if network.log == nil {
		if haveStart {
			network.clearVerifier()
			return errors.New("stored config run contains no base")
		}
		network.log = log
	}
	return nil
}

// Brings a cached verifier up to every consecutive durable entry this store
// currently holds. A store write remains the linearization point. A malformed
// or misplaced next entry answers its error and keeps the verified state
// (clearVerifierAfter).
func (self *ConfigSequencer) catchUp(ctx context.Context, network *configSequencerNetwork) error {
	if network.log == nil {
		return self.load(ctx, network, nil)
	}
	for network.log.Pin().GetVersion() < math.MaxUint64 {
		n := network.log.Pin().GetVersion() + 1
		entry, err := self.entry(ctx, network.id, n)
		if errors.Is(err, ErrBlobNotFound) {
			return nil
		}
		if err == nil {
			err = self.apply(ctx, network, entry)
		}
		if err != nil {
			network.clearVerifierAfter(err)
			return err
		}
	}
	return nil
}

// Handles a base the verifier refused at the cached tip while its header names
// a position past the next one: its writer read entries that another sequencer
// over this store appended. Where the store holds them they are applied and the
// append judges again (true). Anything else leaves the refusal standing (false).
func (self *ConfigSequencer) followBase(ctx context.Context, network *configSequencerNetwork, signedHeader []byte) (bool, error) {
	tip := network.log.Pin()
	header, err := configBaseHeader(signedHeader)
	if err != nil || header.GetVersion() <= tip.GetVersion()+1 {
		return false, nil
	}
	if err := self.catchUp(ctx, network); err != nil {
		return false, configSequencerUnavailable(tip, err)
	}
	return tip.GetVersion() < network.log.Pin().GetVersion(), nil
}

// Runs visit on the network's verifier, caught up to the store, under the
// network's gate. The log is nil for a network that has none yet and is
// borrowed for the call: visit must not keep it, nor call the sequencer for
// that network.
func (self *ConfigSequencer) WithNetwork(ctx context.Context, id Id, visit func(*ConfigLog) error) error {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return err
	}
	defer self.release(network, true)
	if err := self.readable(ctx, network); err != nil {
		return err
	}
	if err := self.catchUp(ctx, network); err != nil {
		return err
	}
	return visit(network.log)
}

// The network's verified state at its newest stored entry, nil with no error
// before it has a log.
func (self *ConfigSequencer) State(ctx context.Context, id Id) (state *ConfigState, err error) {
	err = self.WithNetwork(ctx, id, func(log *ConfigLog) error {
		if log != nil {
			state = log.State()
		}
		return nil
	})
	return
}

// The whole signing key with keyHash that an entry of the network's log named,
// or the SigningKeyFetcher's, for a caller authorize lets read the log;
// ErrSigningKeyUnknown where neither holds it.
func (self *ConfigSequencer) signingKey(
	ctx context.Context, id Id, keyHash [bridge.SigningKeyHashSize]byte, authorize func(*ConfigState) error,
) ([]byte, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.readable(ctx, network); err != nil {
		return nil, err
	}
	if err := self.catchUp(ctx, network); err != nil {
		return nil, err
	}
	var state *ConfigState
	if network.log != nil {
		state = network.log.State()
	}
	if err := authorize(state); err != nil {
		return nil, err
	}
	if state == nil {
		return nil, ErrSigningKeyUnknown
	}
	return self.verifierSettings(network).SigningKeys.Lookup(ctx, keyHash)
}

// The pin of the last entry the store lists, nil when it lists none: read
// from the store, not from the verifier.
func (self *ConfigSequencer) Tip(ctx context.Context, id Id) (*bridge.AuthPin, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.readable(ctx, network); err != nil {
		return nil, err
	}
	return self.storedTip(ctx, id)
}

// Tip's read, for a caller that holds the network.
func (self *ConfigSequencer) storedTip(ctx context.Context, id Id) (*bridge.AuthPin, error) {
	var last uint64
	if err := self.walkPositions(ctx, id, 0, func(n uint64) (bool, error) {
		last = n
		return false, nil
	}); err != nil || last == 0 {
		return nil, err
	}
	entry, err := self.entry(ctx, id, last)
	if err != nil {
		return nil, err
	}
	return entry.pin, nil
}

// The hosted admission lookup. Holder routes apply the socket peer's
// standing, time and identity-key checks within their serialized operation.
func (self *ConfigSequencer) Admitted(ctx context.Context, id Id, sidecarId Id) (bool, error) {
	state, err := self.State(ctx, id)
	if err != nil || state == nil {
		return false, err
	}
	row := state.SidecarRow(sidecarId)
	return row != nil && row.GetRevokedAt() == 0 && row.GetParkedAt() == 0, nil
}

// One append: the entry's kind and body, base 1's Genesis, and the steps the
// loop runs at each attempt. authorize judges the caller against the current
// state. check verifies the request at the tip, or answers the pin of an
// entry that already holds it. charge counts the request against the limits,
// told whether this is its first attempt, and may answer an earlier entry
// too. before writes what the entry needs in the store ahead of it.
type configSequencerAppend struct {
	kind      uint32
	body      []byte
	genesis   []byte
	authorize func(*ConfigState) error
	check     func(*configSequencerNetwork, int64) (*bridge.AuthPin, error)
	charge    func(*configSequencerNetwork, bool) (*bridge.AuthPin, error)
	before    func() error
}

// Runs the Barrier hook at a named step, when a fixture set one.
func (self *ConfigSequencer) barrier(ctx context.Context, name string, id Id, n uint64) error {
	if self.hooks.Barrier != nil {
		return self.hooks.Barrier(ctx, name, id, n)
	}
	return nil
}

// The one append loop (§7.9's statement, base and tick rows). Under the
// network's gate it loads the verifier, then at each attempt judges the
// caller, verifies the request at the tip, charges it, and creates the entry
// at the next position. An unknown write outcome is settled by reading the
// key back. A position lost to another entry is applied, and the request is
// judged again at the new tip. A request an earlier entry already holds
// answers that entry's pin.
func (self *ConfigSequencer) append(ctx context.Context, id Id, request configSequencerAppend) (*bridge.AuthPin, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	defer self.release(network, true)
	if err := self.checkMoved(id); err != nil {
		return nil, err
	}
	if err := self.checkpointRead(ctx, network); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	if err := network.checkpoint.refusal(); err != nil {
		return nil, err
	}
	if err := self.load(ctx, network, request.genesis); err != nil {
		return nil, configSequencerUnavailable(nil, err)
	}
	if network.log == nil {
		return nil, &ConfigSequencerError{Status: http.StatusForbidden, Code: "config_no_log", Err: errors.New("only base 1 with its genesis starts a log")}
	}
	if request.genesis == nil {
		if err := self.askHosted(ctx, network); err != nil {
			return nil, err
		}
	}
	if request.genesis != nil {
		if !bytes.Equal(request.genesis, network.genesis) {
			return nil, configSequencerRefused(network.log.Pin(), ErrConfigTipMoved)
		}
		// A failed base must never leave its uncommitted Genesis in cache.
		// Even a successful retry can reload the canonical committed bytes.
		defer network.clearVerifier()
	}
	if request.authorize != nil {
		// A holder checks the peer against the current durable state even
		// when the request would return an earlier entry's retry pin.
		if err := self.catchUp(ctx, network); err != nil {
			return nil, configSequencerUnavailable(nil, err)
		}
	}

	charged, intended := false, false
	for range self.settings.AppendAttemptCount {
		tip := network.log.Pin()
		if tip.GetVersion() == math.MaxUint64 {
			return nil, configSequencerUnavailable(tip, errors.New("authorization-log positions exhausted"))
		}
		if request.authorize != nil {
			if err := request.authorize(network.log.State()); err != nil {
				return nil, configSequencerRefused(tip, err)
			}
		}
		timeMs := self.settings.Clock.Now().UnixMilli()
		found, err := request.check(network, timeMs)
		if err != nil {
			if request.kind == bridge.AuthEntryKindStatement && (errors.Is(err, ErrConfigReplay) || errors.Is(err, ErrConfigSigner)) {
				progressed, followErr := self.followStatementPin(ctx, network, request.body, timeMs)
				if followErr != nil {
					return nil, followErr
				}
				if progressed {
					continue
				}
			}
			if request.kind == bridge.AuthEntryKindBase && errors.Is(err, ErrConfigTipMoved) {
				progressed, followErr := self.followBase(ctx, network, request.body)
				if followErr != nil {
					return nil, followErr
				}
				if progressed {
					continue
				}
			}
			return nil, configSequencerRefused(tip, err)
		}
		if found != nil {
			return self.answer(ctx, network, request, found, nil)
		}
		if request.charge != nil {
			existing, err := request.charge(network, !charged)
			charged = true
			if err != nil {
				return nil, err
			} else if existing != nil {
				return self.answer(ctx, network, request, existing, nil)
			}
		}
		n := tip.GetVersion() + 1
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.AuthEntry{
			NetworkId: id.Bytes(), N: n, PrevChain: tip.GetChain(), Kind: request.kind, TimeMs: timeMs, Body: request.body,
		})
		if err != nil {
			return nil, configSequencerUnavailable(tip, err)
		}
		if self.settings.EntryMaxByteCount < int64(len(body)) {
			return nil, configSequencerRefused(tip, errors.New("config entry exceeds the object limit"))
		}
		if request.before != nil {
			if err := request.before(); err != nil {
				return nil, configSequencerUnavailable(tip, err)
			}
		}
		testHookBarrier("config_sequencer.verified", id.String())
		if err := self.barrier(ctx, "verified", id, n); err != nil {
			return nil, configSequencerUnavailable(tip, err)
		}
		if !intended && self.hooks.Intent != nil {
			intended = true
			self.hooks.Intent(ctx, id)
		}
		if err := self.checkMoved(id); err != nil {
			return nil, err
		}
		testHookBarrier("config_sequencer.put.before", id.String())
		if err := self.barrier(ctx, "put.before", id, n); err != nil {
			return nil, configSequencerUnavailable(tip, err)
		}
		key := ConfigEntryKey(id, n)
		held, err := self.create(ctx, id, key, body, false, func() ([]byte, error) {
			return self.get(ctx, key, self.settings.EntryMaxByteCount)
		})
		testHookBarrier("config_sequencer.put.after", id.String())
		barrierErr := self.barrier(ctx, "put.after", id, n)
		if err != nil {
			var refused *ConfigSequencerError
			if errors.As(err, &refused) {
				return nil, err
			}
			return nil, configSequencerUnavailable(tip, err)
		}
		if barrierErr != nil {
			network.clearVerifier()
			return nil, configSequencerUnavailable(tip, barrierErr)
		}
		if held == nil {
			held = body
		}
		entry, err := parseConfigSequencerEntryAt(id, held, n)
		if err == nil {
			err = self.apply(ctx, network, entry)
		}
		if err != nil {
			network.clearVerifierAfter(err)
			return nil, configSequencerUnavailable(tip, err)
		}
		if !bytes.Equal(held, body) {
			continue
		}
		return self.answer(ctx, network, request, entry.pin, held)
	}
	return nil, configSequencerUnavailable(network.log.Pin(), errors.New("too many lost config positions"))
}

// Returns the bytes already present on a collision, or nil for a confirmed
// create. An absent read-back retries the exact same request body.
func (self *ConfigSequencer) create(ctx context.Context, id Id, key string, body []byte, immutable bool, readBack func() ([]byte, error)) ([]byte, error) {
	size := int64(len(body))
	note := func(outcome ConfigSequencerWriteOutcome) {
		if self.hooks.Wrote != nil {
			self.hooks.Wrote(ctx, id, key, size, outcome)
		}
	}
	options := &BlobPutOptions{}
	digest := sha256.Sum256(body)
	options.Sha256 = digest[:]
	attempts := self.settings.AppendAttemptCount
	if immutable {
		attempts = self.settings.ImmutableAttemptCount
	}
	for range attempts {
		putCtx := ctx
		if !immutable && self.hooks.Admit != nil {
			var err error
			if putCtx, err = self.hooks.Admit(ctx, id); err != nil {
				return nil, err
			}
		}
		if self.hooks.PutContext != nil {
			putCtx = self.hooks.PutContext(putCtx, id, key, size)
		}
		_, err := self.cluster.PutIfNoneMatch(putCtx, key, body, options)
		if err == nil {
			note(ConfigSequencerWritten)
			return nil, nil
		}
		var unknown *BlobUnknownError
		precondition := errors.Is(err, ErrBlobPrecondition)
		if !precondition && !errors.As(err, &unknown) {
			return nil, err
		}
		held, readErr := readBack()
		if errors.Is(readErr, ErrBlobNotFound) {
			if immutable && precondition {
				return nil, err
			}
			continue
		}
		if errors.Is(readErr, ErrBlobImmutableMismatch) {
			note(ConfigSequencerAlreadyHeld)
			return nil, readErr
		}
		if readErr != nil {
			if unknown != nil {
				note(ConfigSequencerUnsettled)
			}
			return nil, fmt.Errorf("read config write outcome: %w", readErr)
		}
		if unknown != nil && bytes.Equal(held, body) {
			note(ConfigSequencerWritten)
		} else {
			note(ConfigSequencerAlreadyHeld)
		}
		return held, nil
	}
	return nil, errors.New("config store did not settle the create")
}

// Compares an existing immutable body a block at a time without holding a
// second copy of it, including after a lost create response.
func (self *ConfigSequencer) immutableMatch(ctx context.Context, key string, body []byte) error {
	object, err := self.cluster.Get(ctx, key)
	if err != nil {
		return err
	}
	defer object.Body.Close()
	if object.ByteCount != int64(len(body)) {
		return fmt.Errorf("%w: %s", ErrBlobImmutableMismatch, key)
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(object.Body, object.ByteCount+1))
	if err != nil {
		return err
	}
	digest := sha256.Sum256(body)
	if n != object.ByteCount || !bytes.Equal(hash.Sum(nil), digest[:]) {
		return fmt.Errorf("%w: %s", ErrBlobImmutableMismatch, key)
	}
	return nil
}

// Writes a create-once object: nothing when the store already holds these
// exact bytes, a create when it holds none, and ErrBlobImmutableMismatch when
// it holds others.
func (self *ConfigSequencer) putImmutable(ctx context.Context, id Id, key string, body []byte) error {
	readBack := func() ([]byte, error) {
		return body, self.immutableMatch(ctx, key, body)
	}
	err := self.immutableMatch(ctx, key, body)
	if errors.Is(err, ErrBlobNotFound) {
		_, err = self.create(ctx, id, key, body, true, readBack)
	} else if err == nil && self.hooks.Wrote != nil {
		self.hooks.Wrote(ctx, id, key, int64(len(body)), ConfigSequencerAlreadyHeld)
	}
	return err
}

// Stores the Signed Genesis at position 0, create-once. Nil writes nothing.
func (self *ConfigSequencer) publishGenesis(ctx context.Context, network *configSequencerNetwork, genesis []byte) error {
	if genesis == nil {
		return nil
	}
	return self.putImmutable(ctx, network.id, ConfigEntryKey(network.id, 0), genesis)
}

// Finishes an append that landed or found its entry: publishes base 1's
// Genesis, runs Landed and the appended barrier for a new entry, runs
// Answered with the state at the pin for either, and returns a copy of the
// pin.
func (self *ConfigSequencer) answer(ctx context.Context, network *configSequencerNetwork, request configSequencerAppend, pin *bridge.AuthPin, landed []byte) (*bridge.AuthPin, error) {
	if err := self.publishGenesis(ctx, network, request.genesis); err != nil {
		return nil, configSequencerUnavailable(pin, err)
	}
	if landed != nil {
		if self.hooks.Landed != nil {
			self.hooks.Landed(ctx, network.id, pin, network.log.State(), landed)
		}
		testHookBarrier("config_sequencer.appended", network.id.String())
		if err := self.barrier(ctx, "appended", network.id, pin.GetVersion()); err != nil {
			return nil, configSequencerUnavailable(pin, err)
		}
	}
	if self.hooks.Answered != nil {
		state, err := network.log.StateAt(pin)
		if err != nil {
			return nil, configSequencerUnavailable(pin, err)
		}
		if err := self.hooks.Answered(ctx, network.id, pin, state, request.kind == bridge.AuthEntryKindBase); err != nil {
			return nil, configSequencerUnavailable(pin, err)
		}
	}
	return proto.Clone(pin).(*bridge.AuthPin), nil
}

// Appends one Signed statement (§7.9's statement row) and answers its entry's
// pin: a new entry's, or that of the entry already holding the statement. The
// hosted form, which judges no caller.
func (self *ConfigSequencer) AppendStatement(ctx context.Context, id Id, signed []byte) (*bridge.AuthPin, error) {
	return self.appendStatement(ctx, id, signed, nil)
}

// The statement append with a caller rule, run against the current state at
// each attempt. Its check answers a statement the log already holds, then
// refuses what the verifier refuses, at a holder a statement that needs the
// team tier, and what the CheckStatement hook refuses.
func (self *ConfigSequencer) appendStatement(ctx context.Context, id Id, signed []byte, authorize func(*ConfigState) error) (*bridge.AuthPin, error) {
	return self.append(ctx, id, configSequencerAppend{
		kind: bridge.AuthEntryKindStatement, body: signed, authorize: authorize,
		check: func(network *configSequencerNetwork, timeMs int64) (*bridge.AuthPin, error) {
			verdict := network.log.Check(signed, timeMs)
			if pin, found := network.log.FindStatement(verdict.StatementId); found {
				return pin, nil
			}
			if verdict.Refusal != nil {
				return nil, verdict.Refusal
			}
			if self.settings.Control != nil && AclStatementNeedsTeamTier(signed) {
				return nil, fmt.Errorf("%w: the directory and the team record are the team tier's", ErrConfigRule)
			}
			if self.hooks.CheckStatement != nil {
				return nil, self.hooks.CheckStatement(ctx, id, network.log.State(), signed, verdict, timeMs)
			}
			return nil, nil
		},
		charge: func(network *configSequencerNetwork, first bool) (*bridge.AuthPin, error) {
			return self.chargeStatement(ctx, network, signed, first)
		},
	})
}

// One base to append: its Signed header and rows, base 1's Signed Genesis,
// and the Signed EvsPush of each config version it adds.
type ConfigLogBase struct {
	SignedHeader []byte
	Rows         []byte
	Genesis      []byte
	ConfigPushes [][]byte
}

// Appends a base (§7.9's base row) and answers its entry's pin, the earlier
// entry's for a header the log already holds. Base 1 alone comes with its
// Genesis, stored once the base lands. The hosted form, which judges no
// caller.
func (self *ConfigSequencer) AppendBase(ctx context.Context, id Id, base *ConfigLogBase) (*bridge.AuthPin, error) {
	return self.appendBase(ctx, id, base, nil)
}

// The base append with a caller rule. Before the loop it refuses a missing
// base, a Genesis on any base but 1 or none on base 1, a Genesis naming
// another network, and a base 1 that does not chain onto its Genesis. The
// rows are stored under their digest before the entry is created.
func (self *ConfigSequencer) appendBase(ctx context.Context, id Id, base *ConfigLogBase, authorize func(*ConfigState) error) (*bridge.AuthPin, error) {
	if base == nil {
		return nil, configSequencerRefused(nil, errors.New("missing config base"))
	}
	header, err := configBaseHeader(base.SignedHeader)
	if err != nil {
		return nil, configSequencerRefused(nil, err)
	}
	if (header.GetVersion() == 1) != (base.Genesis != nil) {
		return nil, configSequencerRefused(nil, errors.New("only base 1 comes with its genesis"))
	}
	if base.Genesis != nil {
		genesis, err := configParseGenesis(base.Genesis)
		if err != nil {
			return nil, configSequencerRefused(nil, err)
		}
		if !bytes.Equal(genesis.GetNetworkId(), id.Bytes()) {
			return nil, configSequencerRefused(nil, errors.New("genesis names another network"))
		}
		chain := bridge.GenesisChain(base.Genesis)
		if !bytes.Equal(header.GetPrevChain(), chain[:]) {
			return nil, configSequencerRefused(nil, errors.New("base 1 does not chain onto its genesis"))
		}
	}
	digest := sha256.Sum256(base.SignedHeader)
	return self.append(ctx, id, configSequencerAppend{
		kind: bridge.AuthEntryKindBase, body: base.SignedHeader, genesis: base.Genesis, authorize: authorize,
		check: func(network *configSequencerNetwork, timeMs int64) (*bridge.AuthPin, error) {
			if pin := network.basePins[digest]; pin != nil {
				return pin, nil
			}
			if err := network.log.CheckBase(base.SignedHeader, base.Rows, timeMs); err != nil {
				return nil, err
			}
			return nil, network.log.CheckConfigPushes(base.SignedHeader, base.ConfigPushes)
		},
		charge: func(_ *configSequencerNetwork, first bool) (*bridge.AuthPin, error) {
			if !first || self.hooks.Limiter == nil {
				return nil, nil
			}
			return nil, self.hooks.Limiter.ChargeBase(ctx, id)
		},
		before: func() error {
			sum := sha256.Sum256(base.Rows)
			return self.putImmutable(ctx, id, ConfigRowsKey(id, sum[:]), base.Rows)
		},
	})
}

// A tick refused for coming too soon after the last one: After is when the
// next may land.
type ConfigSequencerTickSpacingError struct {
	After time.Time
}

// Names when the next tick may land.
func (self *ConfigSequencerTickSpacingError) Error() string {
	return fmt.Sprintf("the next tick may land at %v", self.After)
}

// Appends a tick (§7.9's tick row) with no spacing rule.
func (self *ConfigSequencer) AppendTick(ctx context.Context, id Id, tick *bridge.ApiTick) (*bridge.AuthPin, error) {
	return self.AppendTickSpaced(ctx, id, tick, 0)
}

// Appends a tick, refusing one before base 1, one sooner than interval after
// the last tick this sequencer applied (a ConfigSequencerTickSpacingError
// inside the refusal), and what the verifier or the CheckTick hook refuses. A
// non-positive interval sets no spacing.
func (self *ConfigSequencer) AppendTickSpaced(ctx context.Context, id Id, tick *bridge.ApiTick, interval time.Duration) (*bridge.AuthPin, error) {
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(tick)
	if err != nil {
		return nil, err
	}
	return self.append(ctx, id, configSequencerAppend{
		kind: bridge.AuthEntryKindTick, body: body,
		check: func(network *configSequencerNetwork, timeMs int64) (*bridge.AuthPin, error) {
			if network.log.State().Base() == nil {
				return nil, errors.New("no tick before base 1")
			}
			if network.lastTick != nil && 0 < interval {
				next := network.lastTick.Add(interval)
				if timeMs < next.UnixMilli() {
					return nil, &ConfigSequencerTickSpacingError{After: next}
				}
			}
			if err := network.log.CheckTick(tick, timeMs); err != nil {
				return nil, err
			}
			if self.hooks.CheckTick != nil {
				return nil, self.hooks.CheckTick(ctx, id, network.log.State(), tick, timeMs)
			}
			return nil, nil
		},
	})
}

// The page after a position includes the Genesis on a first read and every
// base's rows. Pages never return a tip beyond the entries they contain, or
// beyond the position asked where they contain none.
func (self *ConfigSequencer) Read(ctx context.Context, id Id, after uint64) (*ConfigProjection, error) {
	return self.read(ctx, id, after, true, nil)
}

// The page as Read gives it, without any base's rows.
func (self *ConfigSequencer) ReadEntries(ctx context.Context, id Id, after uint64) (*ConfigProjection, error) {
	return self.read(ctx, id, after, false, nil)
}

// One page, held whole: the Genesis when after is 0, then entries in position
// order until the page's entry or byte limit, a hidden or just-pruned entry,
// or the end. authorize, when set, first judges the caller against the
// caught-up state. A base's rows the store no longer holds are left out. The
// tip is the last entry's; with nothing past after it is the entry there, or,
// where the log ends before it, the store's own newest, as a holder's route
// names them (planRead), so a caller tells a log it holds whole from one that
// lacks what it holds, which was rolled back (§7.9's restore row).
func (self *ConfigSequencer) read(ctx context.Context, id Id, after uint64, withRows bool, authorize func(*ConfigState) error) (*ConfigProjection, error) {
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.readable(ctx, network); err != nil {
		return nil, err
	}
	if authorize != nil {
		if err := self.catchUp(ctx, network); err != nil {
			return nil, err
		}
		var state *ConfigState
		if network.log != nil {
			state = network.log.State()
		}
		if err := authorize(state); err != nil {
			return nil, err
		}
	}
	projection := &ConfigProjection{Entries: [][]byte{}, Rows: [][]byte{}}
	genesis, err := self.get(ctx, ConfigEntryKey(id, 0), self.settings.EntryMaxByteCount)
	hasGenesis := err == nil
	if err != nil && !errors.Is(err, ErrBlobNotFound) {
		return nil, err
	}
	if after == 0 {
		projection.SignedGenesis = genesis
	}
	size := int64(len(projection.SignedGenesis))
	err = self.walkPositions(ctx, id, after, func(n uint64) (bool, error) {
		if !hasGenesis {
			return false, ErrConfigSequencerGenesisMissing
		}
		if self.settings.ReadPageCount <= len(projection.Entries) || (self.hooks.HideRead != nil && self.hooks.HideRead(id, n)) {
			projection.More = true
			return true, nil
		}
		entry, err := self.entry(ctx, id, n)
		if errors.Is(err, ErrBlobNotFound) {
			// A hosted retention pass may remove a key after List.
			projection.More = true
			return true, nil
		}
		if err != nil {
			return false, err
		}
		entrySize := int64(len(entry.bytes))
		if withRows && entry.header != nil {
			entrySize += int64(entry.header.GetRowsByteCount())
		}
		if 0 < len(projection.Entries) && self.settings.ReadPageByteCount-size < entrySize {
			projection.More = true
			return true, nil
		}
		if withRows && entry.header != nil {
			rows, err := self.readRows(ctx, id, entry.header.GetRowsSha256())
			if err == nil {
				projection.Rows = append(projection.Rows, rows)
			} else if !errors.Is(err, ErrBlobNotFound) {
				return false, err
			}
		}
		projection.Entries = append(projection.Entries, entry.bytes)
		projection.Tip = entry.pin
		size += entrySize
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	if after != 0 && len(projection.Entries) == 0 && !projection.More {
		held, err := self.entry(ctx, id, after)
		if err != nil && !errors.Is(err, ErrBlobNotFound) {
			return nil, err
		}
		if err == nil {
			projection.Tip = held.pin
		} else if projection.Tip, err = self.storedTip(ctx, id); err != nil {
			return nil, err
		}
	}
	return projection, nil
}

// The projection header inside a Signed base header, unverified.
func configBaseHeader(signedHeader []byte) (*bridge.ProjectionHeader, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedHeader, signed); err != nil {
		return nil, err
	}
	header := &bridge.ProjectionHeader{}
	if err := proto.Unmarshal(signed.GetBody(), header); err != nil {
		return nil, err
	}
	return header, nil
}

// One page of a streamed read (§11.15): which objects it serves and what each
// must hash to, but none of their bytes. The route streams each object from
// Blobs after the plan, so a page never sits whole in memory.
type configSequencerReadPlan struct {
	genesis *configSequencerPlannedObject
	entries []configSequencerPlannedObject
	rows    []configSequencerPlannedObject
	tip     *bridge.AuthPin
	more    bool
}

// One object of a planned page: its key, the SHA-256 its bytes must have, and
// its size.
type configSequencerPlannedObject struct {
	key       string
	sha256    [sha256.Size]byte
	byteCount int64
}

// Plans the page read would return, holding at most one entry at a time. authorize answers the newest position the
// caller may read, 0 for all: a page ends there, or at the oldest kept entry past it where none up to it is kept.
// Rows are planned by their content key alone and never opened here.
func (self *ConfigSequencer) planRead(ctx context.Context, id Id, after uint64, withRows bool, authorize func(*ConfigState) (uint64, error)) (*configSequencerReadPlan, error) {
	until := uint64(0)
	network, err := self.acquire(ctx, id)
	if err != nil {
		return nil, err
	}
	defer self.release(network, true)
	if err := self.readable(ctx, network); err != nil {
		return nil, err
	}
	if authorize != nil {
		if err := self.catchUp(ctx, network); err != nil {
			return nil, err
		}
		var state *ConfigState
		if network.log != nil {
			state = network.log.State()
		}
		if until, err = authorize(state); err != nil {
			return nil, err
		}
	}
	plan := &configSequencerReadPlan{}
	genesisKey := ConfigEntryKey(id, 0)
	genesis, err := self.get(ctx, genesisKey, self.settings.EntryMaxByteCount)
	hasGenesis := err == nil
	if err != nil && !errors.Is(err, ErrBlobNotFound) {
		return nil, err
	}
	size := int64(0)
	if after == 0 && hasGenesis {
		plan.genesis = &configSequencerPlannedObject{key: genesisKey, sha256: sha256.Sum256(genesis), byteCount: int64(len(genesis))}
		size = int64(len(genesis))
	}
	genesis = nil
	err = self.walkPositions(ctx, id, after, func(n uint64) (bool, error) {
		if !hasGenesis {
			return false, ErrConfigSequencerGenesisMissing
		}
		if until != 0 && until < n && (until <= after || 0 < len(plan.entries)) {
			return true, nil
		}
		if self.settings.ReadPageCount <= len(plan.entries) || (self.hooks.HideRead != nil && self.hooks.HideRead(id, n)) {
			plan.more = true
			return true, nil
		}
		key := ConfigEntryKey(id, n)
		entry, err := self.entry(ctx, id, n)
		if errors.Is(err, ErrBlobNotFound) {
			plan.more = true
			return true, nil
		}
		if err != nil {
			return false, err
		}
		entrySize := int64(len(entry.bytes))
		if withRows && entry.header != nil {
			entrySize += int64(entry.header.GetRowsByteCount())
		}
		if 0 < len(plan.entries) && self.settings.ReadPageByteCount-size < entrySize {
			plan.more = true
			return true, nil
		}
		if withRows && entry.header != nil {
			digest := entry.header.GetRowsSha256()
			rowsKey := ConfigRowsKey(id, digest)
			info, err := self.cluster.Head(ctx, rowsKey)
			if err == nil {
				if info.ByteCount < 0 || int64(configRowsMaxByteCount) < info.ByteCount {
					return false, fmt.Errorf("config object %s is %d bytes, limit %d", rowsKey, info.ByteCount, configRowsMaxByteCount)
				}
				plan.rows = append(plan.rows, configSequencerPlannedObject{key: rowsKey, sha256: [sha256.Size]byte(digest), byteCount: info.ByteCount})
			} else if !errors.Is(err, ErrBlobNotFound) {
				return false, err
			}
		}
		plan.entries = append(plan.entries, configSequencerPlannedObject{key: key, sha256: sha256.Sum256(entry.bytes), byteCount: int64(len(entry.bytes))})
		plan.tip = entry.pin
		size += entrySize
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	// An authenticated holder already at its verified tip can acknowledge it without repeating an entry.
	if authorize != nil && until == 0 && len(plan.entries) == 0 && !plan.more && network.log != nil {
		if pin := network.log.Pin(); pin.GetVersion() != 0 {
			plan.tip = pin
		}
	}
	return plan, nil
}

// Copies one planned object from Blobs to w, through a frame-sized buffer.
// The object must still be the bytes the plan saw: entries and rows are
// create-once, so a change means a damaged store, and the copy fails.
func (self *ConfigSequencer) copyPlanned(ctx context.Context, w io.Writer, object configSequencerPlannedObject) error {
	blob, err := self.cluster.Get(ctx, object.key)
	if err != nil {
		return err
	}
	defer blob.Body.Close()
	if blob.ByteCount != object.byteCount {
		return fmt.Errorf("config object %s changed size during a read", object.key)
	}
	hash := sha256.New()
	copied, err := io.CopyBuffer(io.MultiWriter(w, hash), io.LimitReader(blob.Body, object.byteCount+1), make([]byte, configSequencerCopyByteCount))
	if err != nil {
		return err
	}
	if copied != object.byteCount || !bytes.Equal(hash.Sum(nil), object.sha256[:]) {
		return fmt.Errorf("config object %s does not match its plan", object.key)
	}
	return nil
}

// The copy buffer of a streamed read, one evs frame.
const configSequencerCopyByteCount = 64 * 1024

// Opens a base's rows by their digest as a stream that fails at its end
// unless the bytes hash to the digest. The streaming form of ReadRows, which
// never holds the rows whole.
func (self *ConfigSequencer) OpenRows(ctx context.Context, networkId Id, digest []byte) (io.ReadCloser, int64, error) {
	if len(digest) != sha256.Size {
		return nil, 0, errors.New("config rows digest has the wrong length")
	}
	network, err := self.acquire(ctx, networkId)
	if err != nil {
		return nil, 0, err
	}
	err = self.readable(ctx, network)
	self.release(network, true)
	if err != nil {
		return nil, 0, err
	}
	blob, err := self.cluster.Get(ctx, ConfigRowsKey(networkId, digest))
	if err != nil {
		return nil, 0, err
	}
	if blob.ByteCount < 0 || int64(configRowsMaxByteCount) < blob.ByteCount {
		blob.Body.Close()
		return nil, 0, fmt.Errorf("config rows are %d bytes, limit %d", blob.ByteCount, configRowsMaxByteCount)
	}
	return &configRowsReader{body: blob.Body, left: blob.ByteCount, hash: sha256.New(), digest: bytes.Clone(digest)}, blob.ByteCount, nil
}

// OpenRows' stream: the rows' body, the bytes left of the reported size, the
// running hash, and the digest it must reach.
type configRowsReader struct {
	body   io.ReadCloser
	left   int64
	hash   hash.Hash
	digest []byte
}

// Reads within the reported size, then answers EOF only if the body ends
// there and the bytes hash to the digest. A body that ends early is an
// unexpected EOF.
func (self *configRowsReader) Read(p []byte) (int, error) {
	if self.left <= 0 {
		var extra [1]byte
		if n, err := io.ReadFull(self.body, extra[:]); n != 0 {
			return 0, errors.New("config rows outlasted their reported size")
		} else if !errors.Is(err, io.EOF) {
			return 0, err
		}
		if !bytes.Equal(self.hash.Sum(nil), self.digest) {
			return 0, errors.New("config rows do not match their key")
		}
		return 0, io.EOF
	}
	if self.left < int64(len(p)) {
		p = p[:self.left]
	}
	n, err := self.body.Read(p)
	self.hash.Write(p[:n])
	self.left -= int64(n)
	if errors.Is(err, io.EOF) {
		if 0 < self.left {
			return n, io.ErrUnexpectedEOF
		}
		err = nil
	}
	return n, err
}

// Closes the body.
func (self *configRowsReader) Close() error {
	return self.body.Close()
}
