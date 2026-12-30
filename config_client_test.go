// TEAM-M2-10's ConfigClient on the test network: a full reader following the log through a reader of api's
// projection, every base's config head built from the log and compiled with a test acl compile (C-05), on a clock the
// test moves. Callbacks fire once per entry in order; a restart resumes with no lower pin; a phone keeps 1 MiB and a
// desktop the whole tail; a withheld entry alarms; a lost hint is recovered by the hourly pass; a new device starts at
// a base with a tail and reaches a long-running reader's state; the anchor refuses another genesis, a head missing a
// record and a run that does not link; and a fork alarms and stops.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A clock the test moves: each After fires once the clock passes its deadline.
type testConfigClock struct {
	stateLock sync.Mutex
	now       time.Time
	waiters   []*testConfigClockWaiter
	// one value each time a wait is armed, so a test knows a loop went idle
	armed chan time.Duration
}

type testConfigClockWaiter struct {
	at      time.Time
	channel chan time.Time
}

func newTestConfigClock() *testConfigClock {
	return &testConfigClock{now: time.UnixMilli(testConfigStartMs), armed: make(chan time.Duration, 1024)}
}

func (self *testConfigClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *testConfigClock) After(timeout time.Duration) <-chan time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	channel := make(chan time.Time, 1)
	if timeout <= 0 {
		channel <- self.now
	} else {
		self.waiters = append(self.waiters, &testConfigClockWaiter{at: self.now.Add(timeout), channel: channel})
	}
	select {
	case self.armed <- timeout:
	default:
	}
	return channel
}

func (self *testConfigClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	channel := self.After(timeout)
	stopped := make(chan struct{})
	var once sync.Once
	go func() {
		select {
		case <-channel:
			function()
		case <-stopped:
		}
	}()
	return func() bool {
		stop := false
		once.Do(func() {
			close(stopped)
			stop = true
		})
		return stop
	}
}

// Moves the clock, firing every wait it passes.
func (self *testConfigClock) Advance(by time.Duration) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = self.now.Add(by)
	waiting := []*testConfigClockWaiter{}
	for _, waiter := range self.waiters {
		if waiter.at.After(self.now) {
			waiting = append(waiting, waiter)
			continue
		}
		waiter.channel <- self.now
	}
	self.waiters = waiting
}

// A SidecarStore in memory, every leg's.
type testConfigClientStore struct {
	stateLock sync.Mutex
	files     map[string][]byte
	// how many of the next commits fail, as a full disk does
	failCommitCount int
	// the file that does not open, as while the keychain is locked
	lockedName string
}

func newTestConfigClientStore() *testConfigClientStore {
	return &testConfigClientStore{files: map[string][]byte{}}
}

func (self *testConfigClientStore) Open(name string) (io.ReadCloser, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if name == self.lockedName {
		return nil, ErrSidecarStoreLocked
	}
	data, found := self.files[name]
	if !found {
		return nil, ErrSidecarStoreAbsent
	}
	return io.NopCloser(bytes.NewReader(bytes.Clone(data))), nil
}

func (self *testConfigClientStore) Create(name string) (SidecarStoreWriter, error) {
	return &testConfigClientStoreWriter{store: self, name: name}, nil
}

func (self *testConfigClientStore) Remove(name string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.files, name)
	return nil
}

func (self *testConfigClientStore) List(prefix string) ([]SidecarStoreEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := []SidecarStoreEntry{}
	for name := range self.files {
		if strings.HasPrefix(name, prefix) {
			entries = append(entries, SidecarStoreEntry{Name: name})
		}
	}
	sort.Slice(entries, func(i int, j int) bool { return entries[i].Name < entries[j].Name })
	return entries, nil
}

func (self *testConfigClientStore) Directory(name string, class string) (SidecarStore, error) {
	return self, nil
}

// The saved document, nil for none.
func (self *testConfigClientStore) document(t testing.TB) *configClientDocument {
	t.Helper()
	self.stateLock.Lock()
	data, found := self.files[configClientFileName]
	self.stateLock.Unlock()
	if !found {
		return nil
	}
	document := &configClientDocument{}
	if err := json.Unmarshal(data, document); err != nil {
		t.Fatal(err)
	}
	return document
}

type testConfigClientStoreWriter struct {
	store  *testConfigClientStore
	name   string
	buffer bytes.Buffer
}

func (self *testConfigClientStoreWriter) Write(data []byte) (int, error) {
	return self.buffer.Write(data)
}

func (self *testConfigClientStoreWriter) Commit() error {
	self.store.stateLock.Lock()
	defer self.store.stateLock.Unlock()
	if 0 < self.store.failCommitCount {
		self.store.failCommitCount -= 1
		return errors.New("the test's store refused a commit")
	}
	self.store.files[self.name] = bytes.Clone(self.buffer.Bytes())
	return nil
}

func (self *testConfigClientStoreWriter) Close() error {
	return nil
}

// api's projection over what the test published of the net's log: a page at most, nothing below retainedFrom, as
// retention deleted it, and nothing from withheldFrom on, as a server hiding it.
type testConfigProjection struct {
	stateLock     sync.Mutex
	networkId     Id
	signedGenesis []byte
	entries       [][]byte
	rows          map[[sha256.Size]byte][]byte
	pageCount     int
	retainedFrom  uint64
	withheldFrom  uint64
	// an older holder, which names no tip on a page with no entry
	tipUnnamed bool
	reads      int
}

func newTestConfigProjection(net *testConfigNet) *testConfigProjection {
	self := &testConfigProjection{networkId: net.networkId, signedGenesis: net.signedGenesis, pageCount: 1024, retainedFrom: 1}
	self.publish(net)
	return self
}

// Serves every entry the net sequenced so far.
func (self *testConfigProjection) publish(net *testConfigNet) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.signedGenesis, self.entries = net.signedGenesis, append([][]byte(nil), net.entries...)
	self.rows = map[[sha256.Size]byte][]byte{}
	for rowsSha256, rows := range net.source.rows {
		self.rows[rowsSha256] = rows
	}
}

// Hides the entries from position from on, none for 0.
func (self *testConfigProjection) withhold(from uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.withheldFrom = from
}

// How many reads api answered.
func (self *testConfigProjection) readCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads
}

// The newest position served, 0 for none.
func (self *testConfigProjection) newestWithLock() uint64 {
	newest := uint64(len(self.entries))
	if self.withheldFrom != 0 {
		newest = min(newest, self.withheldFrom-1)
	}
	return newest
}

// The pin of the entry at n, nil for 0.
func (self *testConfigProjection) pinWithLock(n uint64) (*bridge.AuthPin, error) {
	if n == 0 {
		return nil, nil
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(self.entries[n-1], entry); err != nil {
		return nil, err
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil {
		return nil, err
	}
	return &bridge.AuthPin{Version: n, Chain: chain[:]}, nil
}

// Serves nothing from n on, 0 for all of it, as a holder whose log ends at n-1.
func (self *testConfigProjection) endBefore(n uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.withheldFrom = n
}

// Serves all of the log from n on and nothing before it, in one step, as api does once its retention point is n.
func (self *testConfigProjection) retainFrom(n uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.retainedFrom, self.withheldFrom = n, 0
}

func (self *testConfigProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reads += 1
	projection := &ConfigProjection{}
	if after == 0 {
		projection.SignedGenesis = bytes.Clone(self.signedGenesis)
	}
	if newest := self.newestWithLock(); newest <= after {
		// nothing past after: the tip alone, below after where the log ends there, as a holder names it
		tip, err := self.pinWithLock(newest)
		if err != nil {
			return nil, err
		}
		if !self.tipUnnamed {
			projection.Tip = tip
		}
		return projection, nil
	}
	for n := max(after+1, self.retainedFrom); n <= uint64(len(self.entries)); n += 1 {
		if self.withheldFrom != 0 && self.withheldFrom <= n {
			break
		}
		if self.pageCount <= len(projection.Entries) {
			projection.More = true
			break
		}
		entryBytes := self.entries[n-1]
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return nil, err
		}
		projection.Entries = append(projection.Entries, bytes.Clone(entryBytes))
		chain, _ := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		projection.Tip = &bridge.AuthPin{Version: n, Chain: chain[:]}
		if entry.GetKind() == bridge.AuthEntryKindBase {
			if _, header, err := configParseBase(entry); err == nil {
				if rows, found := self.rows[[sha256.Size]byte(header.GetRowsSha256())]; found {
					projection.Rows = append(projection.Rows, bytes.Clone(rows))
				}
			}
		}
	}
	return projection, nil
}

// Each config version's head as the net's writer saved it: the genesis, the head's ServiceSettings signed by the
// owner's device, and a fold for each base that advanced folded_through, its records the log's, bases included.
type testConfigHeadReader struct {
	stateLock sync.Mutex
	net       *testConfigNet
	entries   [][]byte
	settings  map[[sha256.Size]byte]*protocol.ServiceSettings
	// a head to answer for every version instead, as a forger's
	forged *ConfigHead
	// a bridge/block record every head holds, nil for none
	blockRecord []byte
	// the policy of every head folded through policyFrom or later, 0 for none
	policy     []byte
	policyFrom uint64
	// the store is away, so no head reads
	away bool
}

func newTestConfigHeadReader(net *testConfigNet) *testConfigHeadReader {
	self := &testConfigHeadReader{net: net}
	self.publish(net)
	return self
}

func (self *testConfigHeadReader) publish(net *testConfigNet) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries = append([][]byte(nil), net.entries...)
	self.settings = map[[sha256.Size]byte]*protocol.ServiceSettings{}
	for headSha256, settings := range net.source.settings {
		self.settings[headSha256] = settings
	}
}

func (self *testConfigHeadReader) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.away {
		return nil, ErrConfigHeadUnavailable
	}
	if self.forged != nil {
		return self.forged, nil
	}
	foldPoints := []uint64{}
	found := false
	for _, entryBytes := range self.entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return nil, err
		}
		if entry.GetKind() != bridge.AuthEntryKindBase {
			continue
		}
		_, header, err := configParseBase(entry)
		if err != nil {
			return nil, err
		}
		if foldedThrough := header.GetFoldedThrough(); 0 < foldedThrough && (len(foldPoints) == 0 || foldPoints[len(foldPoints)-1] < foldedThrough) {
			foldPoints = append(foldPoints, foldedThrough)
		}
		if header.GetConfigVersion() == configVersion {
			found = true
			break
		}
	}
	if !found {
		return nil, ErrConfigHeadUnavailable
	}
	files := map[string][]byte{ConfigHeadGenesisPath: self.net.signedGenesis}
	if settings := self.settings[[sha256.Size]byte(configHeadSha256)]; settings != nil {
		files[ConfigHeadServiceSettingsPath] = self.net.sign(self.net.owner, bridge.SignedType_SIGNED_SERVICE_SETTINGS, settings)
	}
	if self.blockRecord != nil {
		files[ConfigHeadBridgeBlockPath] = self.blockRecord
	}
	head, err := NewConfigHead(files)
	if err != nil {
		return nil, err
	}
	after := uint64(0)
	for _, point := range foldPoints {
		records := []ConfigFoldRecord{}
		for n := after + 1; n <= point; n += 1 {
			records = append(records, testConfigRecordAt(self.entries, n))
		}
		if head, err = head.WithFold(records, point); err != nil {
			return nil, err
		}
		after = point
	}
	if self.policyFrom != 0 && self.policyFrom <= head.FoldedThrough() {
		return head.WithFile(ConfigHeadPolicyPath, self.policy)
	}
	return head, nil
}

// Has every head folded through from or later hold policy; none for 0.
func (self *testConfigHeadReader) holdPolicy(policy string, from uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.policy, self.policyFrom = []byte(policy), from
}

// The record a head holds for the entry at n.
func testConfigRecordAt(entries [][]byte, n uint64) ConfigFoldRecord {
	entry := &bridge.AuthEntry{}
	_ = proto.Unmarshal(entries[n-1], entry)
	record := ConfigFoldRecord{N: n, TimeMs: entry.GetTimeMs(), Kind: entry.GetKind(), Body: bytes.Clone(entry.GetBody())}
	switch entry.GetKind() {
	case bridge.AuthEntryKindStatement:
		_, id := configEntryStatementId(entry)
		record.Id = id[:]
	case bridge.AuthEntryKindBase:
		if signed, _, err := configParseBase(entry); err == nil {
			id := bridge.SignedBytesSha256(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER, signed.GetBody())
			record.Id = id[:]
		}
	}
	return record
}

// A GkmClient that counts AuthAdvanced and refuses the rest.
type testConfigGkm struct {
	gkmRefusingClient
	stateLock sync.Mutex
	positions []uint64
}

func (self *testConfigGkm) AuthAdvanced(state GkmAuthView) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.positions = append(self.positions, state.Pin().GetVersion())
}

// The world a client test runs in: the net, api's projection and the heads, a store, the clock and what was raised.
type testConfigClientWorld struct {
	t          *testing.T
	net        *testConfigNet
	projection *testConfigProjection
	heads      *testConfigHeadReader
	store      *testConfigClientStore
	clock      *testConfigClock
	gkm        *testConfigGkm

	stateLock sync.Mutex
	events    []SidecarEvent
	forks     []HeadFork
	// what a client's own follower waits for, nothing where nil (testConfigNoFollower)
	beforeWork sidecarWorkWait
}

// Holds a client's own follower until the client is closed, so that a test's CatchUp is its only follow.
func testConfigNoFollower(ctx context.Context) (func(), error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func newTestConfigClientWorld(t *testing.T) *testConfigClientWorld {
	registerTestConfigAclCompiler(t)
	net := newTestConfigNet(t)
	return &testConfigClientWorld{
		t:          t,
		net:        net,
		projection: newTestConfigProjection(net),
		heads:      newTestConfigHeadReader(net),
		store:      newTestConfigClientStore(),
		clock:      newTestConfigClock(),
		gkm:        &testConfigGkm{},
	}
}

// Serves what the net sequenced since the last publish.
func (self *testConfigClientWorld) publish() {
	self.projection.publish(self.net)
	self.heads.publish(self.net)
}

// A client on the world, closed at the test's end.
func (self *testConfigClientWorld) client(settings *ConfigClientSettings) *ConfigClient {
	self.t.Helper()
	return self.clientWith(settings, func(args *ConfigClientArgs) {})
}

// The same with the arguments configure changes.
func (self *testConfigClientWorld) clientWith(settings *ConfigClientSettings, configure func(args *ConfigClientArgs)) *ConfigClient {
	self.t.Helper()
	if settings == nil {
		settings = DefaultConfigClientSettings()
	}
	settings.LogSettings = testConfigLogSettings()
	settings.Log = NewNoopLogger()
	args := &ConfigClientArgs{
		NetworkId:    self.net.networkId,
		GenesisChain: bridge.GenesisChain(self.net.signedGenesis),
		Projection:   self.projection,
		Heads:        self.heads,
		Store:        self.store,
		Gkm:          self.gkm,
		Emit: func(event SidecarEvent) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.events = append(self.events, event)
		},
		ReportFork: func(fork HeadFork) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.forks = append(self.forks, fork)
		},
		Clock:    self.clock,
		Settings: settings,
	}
	configure(args)
	client, err := NewConfigClient(context.Background(), args)
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	return client
}

// Waits for the client to reach the net's tip.
func (self *testConfigClientWorld) caughtUp(client *ConfigClient) *ConfigState {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
	defer cancel()
	state, err := client.WaitFor(ctx, self.net.n)
	if err != nil {
		self.t.Fatalf("waiting for %d: %v", self.net.n, err)
	}
	return state
}

// The head alarms raised so far, by kind.
func (self *testConfigClientWorld) headAlarms(kind SidecarHeadAlarm) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, event := range self.events {
		if event.Kind == SidecarEventHeadAlarm && event.HeadAlarm == kind {
			count += 1
		}
	}
	return count
}

// A client follows the log as a full reader, every base's head checked, and reaches the net's state; each entry after
// it subscribed reaches its callback once, in order, after which KEYS's AuthAdvanced has seen it.
func TestConfigClientFollowsAndCallsBackInOrder(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	member, first := net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	world.publish()
	client := world.client(nil)
	testConfigStatesEqual(t, world.caughtUp(client), net.log.State())

	seen := []uint64{}
	var seenLock sync.Mutex
	remove := client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		seenLock.Lock()
		defer seenLock.Unlock()
		seen = append(seen, entry.Pin.GetVersion())
	})
	second := net.device("m second", member)
	net.admitDevice(first, second, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("another"))
	net.fold(net.owner, net.n, 3)
	world.publish()
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
	state := world.caughtUp(client)
	testConfigStatesEqual(t, state, net.log.State())
	seenLock.Lock()
	if len(seen) != 3 || seen[0] != net.n-2 || seen[1] != net.n-1 || seen[2] != net.n {
		t.Errorf("callbacks saw %v", seen)
	}
	seenLock.Unlock()
	remove()
	world.gkm.stateLock.Lock()
	if positions := world.gkm.positions; len(positions) == 0 || positions[len(positions)-1] != net.n {
		t.Errorf("AuthAdvanced saw %v", positions)
	}
	world.gkm.stateLock.Unlock()
	if row := state.SidecarRow(second.sidecarId); row == nil {
		t.Error("the second device is not admitted at the client")
	}
}

// The entries authlog/ holds now, by position, and the pin it holds.
func (self *testConfigClientStore) keptEntries(t testing.TB) (map[uint64]bool, uint64) {
	t.Helper()
	kept := map[uint64]bool{}
	document := self.document(t)
	if document == nil {
		return kept, 0
	}
	for _, entryBytes := range document.Entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			t.Fatal(err)
		}
		kept[entry.GetN()] = true
	}
	pin := uint64(0)
	if document.Pin != nil {
		pin = document.Pin.N
	}
	return kept, pin
}

// DESIGN-DETAILS 12.2.5's rule, which the bridge's start gate replays from (QD-669): an entry is in the client's
// store before any entry callback runs. A callback that reads authlog/ finds its own entry there and the store's pin
// at or past it, for each entry of a page of several, on a phone's store and a desktop's.
func TestEntriesAreStoredBeforeTheirCallbacks(t *testing.T) {
	for _, retainFullTail := range []bool{false, true} {
		world := newTestConfigClientWorld(t)
		net := world.net
		net.admitMember(net.owner, testConfigId("a"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		world.publish()
		settings := DefaultConfigClientSettings()
		settings.RetainFullTail = retainFullTail
		client := world.client(settings)
		world.caughtUp(client)
		subscribedAt := net.n

		type seenEntry struct {
			n    uint64
			kept bool
			pin  uint64
		}
		seen := []*seenEntry{}
		var seenLock sync.Mutex
		remove := client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
			kept, pin := world.store.keptEntries(t)
			seenLock.Lock()
			defer seenLock.Unlock()
			seen = append(seen, &seenEntry{n: entry.Pin.GetVersion(), kept: kept[entry.Pin.GetVersion()], pin: pin})
		})
		for _, label := range []string{"b", "c", "d"} {
			net.admitMember(net.owner, testConfigId(label), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		}
		world.publish()
		client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
		world.caughtUp(client)
		remove()

		seenLock.Lock()
		if uint64(len(seen)) != net.n-subscribedAt {
			t.Errorf("full tail %t: %d callbacks for %d entries", retainFullTail, len(seen), net.n-subscribedAt)
		}
		for i, entry := range seen {
			if entry.n != subscribedAt+1+uint64(i) {
				t.Errorf("full tail %t: callback %d saw entry %d", retainFullTail, i, entry.n)
			}
			if !entry.kept || entry.pin < entry.n {
				t.Errorf("full tail %t: entry %d's callback ran with the store at pin %d, the entry kept: %t", retainFullTail, entry.n, entry.pin, entry.kept)
			}
		}
		seenLock.Unlock()
		client.Close()
	}
}

// A write to authlog/ that fails holds no callback back, so the running judge hears of every entry, and the follow
// answers the store's error, as does each one after it while the store takes nothing; the next follow then writes the log
// again, with nothing new to apply, and answers nil. The client's own follower runs beside the test's calls, so the store
// refuses every write from before the entry is served until the test lets them through, whichever follow makes them.
func TestConfigClientKeepsTheLogAgainAfterAFailedWrite(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	net.admitMember(net.owner, testConfigId("a"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	if _, pin := world.store.keptEntries(t); pin != net.n {
		t.Fatalf("the store holds pin %d, not %d", pin, net.n)
	}
	keptAt := net.n

	seen := []uint64{}
	var seenLock sync.Mutex
	remove := client.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		seenLock.Lock()
		defer seenLock.Unlock()
		seen = append(seen, entry.Pin.GetVersion())
	})
	defer remove()
	failCommits := func(count int) {
		world.store.stateLock.Lock()
		defer world.store.stateLock.Unlock()
		world.store.failCommitCount = count
	}
	failCommits(math.MaxInt)
	net.admitMember(net.owner, testConfigId("b"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
	defer cancel()
	for i := range 2 {
		if err := client.CatchUp(ctx); err == nil {
			t.Errorf("follow %d, whose store write failed, answered no error", i)
		}
	}
	if got := client.Pin().GetVersion(); got != net.n {
		t.Fatalf("the log stands at %d, not %d", got, net.n)
	}
	seenLock.Lock()
	if len(seen) != int(net.n-keptAt) || seen[len(seen)-1] != net.n {
		t.Errorf("callbacks saw %v", seen)
	}
	seenLock.Unlock()
	if _, pin := world.store.keptEntries(t); pin != keptAt {
		t.Fatalf("the store holds pin %d after a failed write, not %d", pin, keptAt)
	}

	failCommits(0)
	if err := client.CatchUp(ctx); err != nil {
		t.Fatalf("the next follow: %v", err)
	}
	if kept, pin := world.store.keptEntries(t); pin != net.n || !kept[net.n] {
		t.Errorf("the store holds pin %d, entry %d kept: %t", pin, net.n, kept[net.n])
	}
	seenLock.Lock()
	if len(seen) != int(net.n-keptAt) {
		t.Errorf("a write again called back again: %v", seen)
	}
	seenLock.Unlock()
}

// A restart from authlog/ resumes at the same pin with no read, on a desktop that keeps the whole tail; on a phone it
// reads from api, and a run ending below the pin it kept is refused, no state installed.
func TestConfigClientRestartResumesWithNoLowerPin(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	for _, label := range []string{"a", "b", "c"} {
		net.admitMember(net.owner, testConfigId(label), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	net.fold(net.owner, net.n, 2)
	net.admitMember(net.owner, testConfigId("d"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()

	desktop := DefaultConfigClientSettings()
	desktop.RetainFullTail = true
	client := world.client(desktop)
	pin := world.caughtUp(client).Pin()
	client.Close()

	reads := world.projection.readCount()
	world.projection.stateLock.Lock()
	world.projection.withheldFrom = net.n
	world.projection.stateLock.Unlock()
	restarted := world.client(desktop)
	if got := restarted.Pin(); !proto.Equal(got, pin) {
		t.Fatalf("the restart stands at %v, not %v", got, pin)
	}
	if world.projection.readCount() != reads {
		// the follow at start reads, and must not lower the pin
		if got := world.caughtUp(restarted).Pin(); !proto.Equal(got, pin) {
			t.Errorf("after api served less: %v", got)
		}
	}
	restarted.Close()

	// a phone keeps its pin and 1 MiB: a restart reads from api, refusing a run that ends below the pin
	phone := world.client(nil)
	if phone.Pin() != nil && phone.Pin().GetVersion() < pin.GetVersion() {
		t.Fatalf("a phone restarted below its pin: %v", phone.Pin())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := phone.CatchUp(ctx); err == nil && phone.Pin() != nil && phone.Pin().GetVersion() < pin.GetVersion() {
		t.Errorf("the phone landed below its pin: %v", phone.Pin())
	}
}

// A log that went on in another store is kept where a restart there reads it, with no new entry to bring it there: the
// restart stands at the pin this device had, and none lands below it.
func TestConfigClientKeepsItsLogBesideTheStoreItMovedTo(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	for _, label := range []string{"a", "b"} {
		net.admitMember(net.owner, testConfigId(label), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	net.fold(net.owner, net.n, 2)
	net.admitMember(net.owner, testConfigId("c"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	desktop := DefaultConfigClientSettings()
	desktop.RetainFullTail = true
	client := world.client(desktop)
	pin := world.caughtUp(client).Pin()

	before, after := world.store, newTestConfigClientStore()
	client.keepIn(after)
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	client.Close()
	world.projection.stateLock.Lock()
	world.projection.withheldFrom = 1
	world.projection.stateLock.Unlock()
	world.store = after
	restarted := world.client(desktop)
	if got := restarted.Pin(); !proto.Equal(got, pin) {
		t.Fatalf("the restart at the store the log moved to stands at %v, not %v", got, pin)
	}
	restarted.Close()
	// with nothing kept and the heads away it stands nowhere, and says what stopped it
	world.store = newTestConfigClientStore()
	func() {
		world.projection.stateLock.Lock()
		defer world.projection.stateLock.Unlock()
		world.projection.withheldFrom = 0
	}()
	func() {
		world.heads.stateLock.Lock()
		defer world.heads.stateLock.Unlock()
		world.heads.away = true
	}()
	fresh := world.client(desktop)
	if err := fresh.CatchUp(t.Context()); err == nil || fresh.State() != nil || fresh.FollowError() == nil {
		t.Fatalf("a client with nothing kept: %v, then %v", err, fresh.FollowError())
	}
	fresh.Close()
	genesisChain := bridge.GenesisChain(net.signedGenesis)
	if configClientKeepsLogOf(before, genesisChain) || !configClientKeepsLogOf(after, genesisChain) {
		t.Fatal("the log is kept beside the store it left, and not beside the one it moved to alone")
	}
	if configClientKeepsLogOf(after, sha256.Sum256([]byte("another log"))) {
		t.Fatal("a kept log reads as another Genesis's")
	}
}

// A device whose store is away when it starts stands on the log it kept (§7.9's retain row): its log still begins at
// entry 1 after several bases, whose older heads it cannot read and whose oldest rows it no longer keeps, and its
// newest base's head is the one it verified before. The store back, it follows on from there. So does a phone, whose
// holder sleeps while its app is opened again, on the rows its bytes have room for.
func TestConfigClientRestartStandsWithItsStoreAway(t *testing.T) {
	for _, kind := range []struct {
		baseCount int
		phone     bool
	}{{baseCount: 1}, {baseCount: 2}, {baseCount: 3}, {baseCount: 1, phone: true}, {baseCount: 2, phone: true}, {baseCount: 3, phone: true}} {
		baseCount := kind.baseCount
		world := newTestConfigClientWorld(t)
		net := world.net
		for i := range baseCount {
			net.admitMember(net.owner, testConfigId(fmt.Sprintf("before base %d", i)), bridge.MemberRole_MEMBER_ROLE_MEMBER)
			net.fold(net.owner, net.n, uint64(i)+2)
		}
		net.admitMember(net.owner, testConfigId("tail"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		world.publish()
		settings := DefaultConfigClientSettings()
		settings.RetainFullTail = !kind.phone
		client := world.client(settings)
		kept := world.caughtUp(client)
		client.Close()

		away := func(isAway bool) {
			world.heads.stateLock.Lock()
			defer world.heads.stateLock.Unlock()
			world.heads.away = isAway
		}
		away(true)
		restarted := world.client(settings)
		state := restarted.State()
		if state == nil {
			t.Fatalf("%d bases, a phone %t: a device with its store away stands on nothing", baseCount, kind.phone)
		}
		testConfigStatesEqual(t, state, kept)
		away(false)
		net.admitMember(net.owner, testConfigId("after"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
		net.fold(net.owner, net.n, uint64(baseCount)+2)
		world.publish()
		restarted.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
		testConfigStatesEqual(t, world.caughtUp(restarted), net.log.State())
		restarted.Close()
	}
}

// The entries a phone keeps may begin past the statement that admitted a device, whose key the rows then name by hash
// alone (§6.9's keys row; D-TEAM-44): the kept log holds the keys its entries were signed with, so a restart with the
// store away judges that device's statement as before.
func TestConfigClientRestartKeepsTheKeysOfItsEntriesSigners(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	device := net.device("a device admitted below the kept entries", net.ownerMemberId)
	net.admitDevice(net.owner, device, 0)
	net.fold(net.owner, net.n, 2)
	net.mustPost(device, bridge.SignedType_SIGNED_REPO_CREATE, testRowsKeysRepoCreate(net, "its repo"))
	world.publish()

	settings := DefaultConfigClientSettings()
	// room for the newest base and the repo's statement, and not for the admission before them
	settings.RetainedEntryByteCount = -1
	for _, entry := range net.entries[len(net.entries)-3:] {
		settings.RetainedEntryByteCount += len(entry)
	}
	ownKeys := func(args *ConfigClientArgs) {
		logSettings := *args.Settings.LogSettings
		logSettings.SigningKeys = nil
		args.Settings.LogSettings = &logSettings
	}
	client := world.clientWith(settings, ownKeys)
	kept := world.caughtUp(client)
	client.Close()
	document := world.store.document(t)
	if len(document.Entries) != 2 || len(document.Rows) == 0 || !slices.ContainsFunc(document.SigningKeys, func(publicKey []byte) bool {
		return bytes.Equal(publicKey, device.publicKey())
	}) {
		t.Fatalf("the phone kept %d entries, %d rows and %d keys", len(document.Entries), len(document.Rows), len(document.SigningKeys))
	}

	func() {
		world.heads.stateLock.Lock()
		defer world.heads.stateLock.Unlock()
		world.heads.away = true
	}()
	state := world.clientWith(settings, ownKeys).State()
	if state == nil {
		t.Fatal("a phone with its store away stands on nothing")
	}
	if !proto.Equal(state.Pin(), kept.Pin()) || kept.Repo(testConfigId("its repo")) == nil || state.Repo(testConfigId("its repo")) == nil {
		t.Fatalf("the restart stands at %v with the device's repo %v, and before it at %v with %v",
			state.Pin(), state.Repo(testConfigId("its repo")), kept.Pin(), kept.Repo(testConfigId("its repo")))
	}
}

// §7.9's retain row: a phone keeps its newest entries by bytes, never by count (an entry is about 3.6 KB with double
// signatures; owner decision 821), 1 MiB by default, and the rows of its bases that fit in as many, a desktop every entry
// from the retention point and its bases' rows.
func TestConfigClientRetentionBounds(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	for i := range 320 {
		net.admitMember(net.owner, testConfigId("member "+string(rune('a'+i%26))+string(rune('a'+i/26))), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	world.publish()

	desktopSettings := DefaultConfigClientSettings()
	desktopSettings.RetainFullTail = true
	desktop := world.client(desktopSettings)
	world.caughtUp(desktop)
	desktop.Close()
	all := world.store.document(t)
	if len(all.Entries) != int(net.n) || len(all.Rows) != 1 {
		t.Fatalf("a desktop kept %d entries of %d and %d rows", len(all.Entries), net.n, len(all.Rows))
	}
	allByteCount := 0
	for _, entry := range all.Entries {
		allByteCount += len(entry)
	}

	// a budget that cuts the log, set as a setting, and the default, which this log fits whole
	for _, budget := range []int{allByteCount / 3, DefaultConfigClientSettings().RetainedEntryByteCount} {
		world.store = newTestConfigClientStore()
		phoneSettings := DefaultConfigClientSettings()
		phoneSettings.RetainedEntryByteCount = budget
		phone := world.client(phoneSettings)
		world.caughtUp(phone)
		phone.Close()
		document := world.store.document(t)
		byteCount := 0
		for _, entry := range document.Entries {
			byteCount += len(entry)
		}
		kept := len(document.Entries)
		rows := all.Rows
		if budget < len(rows[0]) {
			rows = nil
		}
		if !slices.EqualFunc(document.Rows, rows, bytes.Equal) {
			t.Errorf("budget %d: a phone kept %d rows, want %d of %d bytes", budget, len(document.Rows), len(rows), len(all.Rows[0]))
		}
		// the newest entries, within the budget, and the next older one would pass it
		if kept == 0 || budget < byteCount || !slices.EqualFunc(document.Entries, all.Entries[len(all.Entries)-kept:], bytes.Equal) ||
			(kept < len(all.Entries) && byteCount+len(all.Entries[len(all.Entries)-kept-1]) <= budget) {
			t.Errorf("budget %d: a phone kept %d entries, %d bytes", budget, kept, byteCount)
		}
		if budget < allByteCount && kept == len(all.Entries) || allByteCount <= budget && kept != len(all.Entries) {
			t.Errorf("budget %d of %d: a phone kept %d entries of %d", budget, allByteCount, kept, len(all.Entries))
		}
		if document.Pin == nil || document.Pin.N != net.n {
			t.Errorf("a phone kept pin %v", document.Pin)
		}
	}
}

// A hint naming a position api withholds: the client treats itself as withheld, alarms once, and clears once api
// serves it.
func TestConfigClientTreatsAWithheldEntryAsWithheld(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	client := world.client(nil)
	world.caughtUp(client)
	net.admitMember(net.owner, testConfigId("a"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitMember(net.owner, testConfigId("b"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	world.projection.stateLock.Lock()
	world.projection.withheldFrom = net.n
	world.projection.stateLock.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), testScaled(5*time.Second))
	defer cancel()
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
	if err := client.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if client.WithheldSince().IsZero() || world.headAlarms(SidecarHeadAlarmWithheld) != 1 {
		t.Fatalf("withheld since %v, %d alarms", client.WithheldSince(), world.headAlarms(SidecarHeadAlarmWithheld))
	}
	world.projection.stateLock.Lock()
	world.projection.withheldFrom = 0
	world.projection.stateLock.Unlock()
	if err := client.CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if !client.WithheldSince().IsZero() || client.Pin().GetVersion() != net.n {
		t.Errorf("still withheld at %d", client.Pin().GetVersion())
	}
}

// A lost team hint: the hourly pass reads what api holds.
func TestConfigClientRecoversALostHintHourly(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	client := world.client(nil)
	world.caughtUp(client)
	// the follower armed its hourly wait
	for timeout := range world.clock.armed {
		if timeout == time.Hour {
			break
		}
	}
	net.admitMember(net.owner, testConfigId("unhinted"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	if client.Pin().GetVersion() == net.n {
		t.Fatal("the client moved with no hint and no pass")
	}
	world.clock.Advance(time.Hour)
	testConfigStatesEqual(t, world.caughtUp(client), net.log.State())
}

// DESIGN-DETAILS 5.7: a new device starting where api retains from, at a base with a tail, takes its verdicts and
// reaches the long-running reader's state, and goes on as a reader; its anchor refuses another genesis, a head missing
// a record, and a head another network wrote.
func TestConfigClientStartsAtABaseWithATail(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	member, first := net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	foldPoint := net.n
	second := net.device("m second", member)
	net.admitDevice(first, second, 0)
	net.post(second, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("refused"))
	net.fold(net.owner, foldPoint, 3)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("after"))
	world.publish()
	world.projection.stateLock.Lock()
	world.projection.retainedFrom = net.log.State().RetentionPoint()
	world.projection.stateLock.Unlock()
	if world.projection.retainedFrom <= 1 {
		t.Fatalf("api retains from %d", world.projection.retainedFrom)
	}

	client := world.client(nil)
	state := world.caughtUp(client)
	testConfigStatesEqual(t, state, net.log.State())
	if state.SidecarRow(second.sidecarId) == nil {
		t.Error("the tail's admission did not re-apply")
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, net.memberAdmitStatement("on the new device"))
	world.publish()
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: net.n})
	testConfigStatesEqual(t, world.caughtUp(client), net.log.State())

	// a head missing a record its anchor holds forks the start
	world.store = newTestConfigClientStore()
	head, err := world.heads.ReadConfigHead(context.Background(), 3, testConfigHeadSha256(3))
	if err != nil {
		t.Fatal(err)
	}
	records, err := head.RecordsIn(0, head.FoldedThrough())
	if err != nil {
		t.Fatal(err)
	}
	short := testConfigHead(t, net, testConfigFoldRecords(records[:len(records)-1]))
	world.heads.stateLock.Lock()
	world.heads.forged = short
	world.heads.stateLock.Unlock()
	refused := world.client(nil)
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(5*time.Second))
	defer cancel()
	if err := refused.CatchUp(ctx); !errors.Is(err, ErrConfigFork) {
		t.Errorf("a head missing a record: %v", err)
	}
	if refused.State() != nil {
		t.Error("a refused start installed a state")
	}

	// another genesis than the one this device trusts
	world.heads.stateLock.Lock()
	world.heads.forged = nil
	world.heads.stateLock.Unlock()
	other, err := NewConfigClient(context.Background(), &ConfigClientArgs{
		NetworkId:    net.networkId,
		GenesisChain: sha256.Sum256([]byte("another genesis")),
		Projection:   world.projection,
		Heads:        world.heads,
		Clock:        world.clock,
		Settings:     &ConfigClientSettings{FollowInterval: time.Hour, FollowTimeout: time.Minute, RetryInterval: time.Hour, MaxPagesPerFollow: 4, Log: NewNoopLogger()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.CatchUp(ctx); !errors.Is(err, ErrConfigClientGenesis) {
		t.Errorf("another genesis: %v", err)
	}
}

// Records as a fold takes them.
func testConfigFoldRecords(records []*protocol.ConfigRecord) []ConfigFoldRecord {
	folded := []ConfigFoldRecord{}
	for _, record := range records {
		folded = append(folded, ConfigFoldRecord{Id: record.GetId(), N: record.GetN(), TimeMs: record.GetTimeMs(), Kind: record.GetKind(), Body: record.GetBody()})
	}
	return folded
}

// A second entry at a position the client holds forks it: head_alarm with both pins, the fork reported for
// HeadStopState, and WaitFor answering the fork.
func TestConfigClientForkAlarmsAndStops(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	net.admitMember(net.owner, testConfigId("a"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)

	// another history from the same position: api serves a different entry 2
	forked := newTestConfigNet(t)
	forked.admitMember(forked.owner, testConfigId("other"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	forked.admitMember(forked.owner, testConfigId("next"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.projection.publish(forked)
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(5*time.Second))
	defer cancel()
	client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: forked.n})
	err := client.CatchUp(ctx)
	if !errors.Is(err, ErrConfigRunRefused) && !errors.Is(err, ErrConfigFork) {
		t.Fatalf("a second history: %v", err)
	}
	if world.headAlarms(SidecarHeadAlarmFork) == 0 {
		t.Error("no head_alarm for the fork")
	}
	if client.Pin().GetVersion() != 2 {
		t.Errorf("the client moved to %d on another history", client.Pin().GetVersion())
	}
}

// §6.4's alarms row, each standing fork once: another history's page is refused at every read, and alarmed and said in
// the device's log at the first. The same history again once the log went on is off another pin, and a fork of its own.
func TestConfigClientAlarmsAStandingForkOnce(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	net.admitMember(net.owner, testConfigId("a"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	lines := &testLineLogger{}
	client := world.clientWith(nil, func(args *ConfigClientArgs) { args.Settings.LogSettings.Log = lines })
	world.caughtUp(client)

	forked := newTestConfigNet(t)
	for _, member := range []string{"other", "next", "third"} {
		forked.admitMember(forked.owner, testConfigId(member), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	}
	ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
	defer cancel()
	refused := func(alarmCount int) {
		t.Helper()
		world.projection.publish(forked)
		for range 3 {
			if err := client.CatchUp(ctx); !errors.Is(err, ErrConfigRunRefused) {
				t.Fatalf("another history: %v", err)
			}
		}
		if raised, said := world.headAlarms(SidecarHeadAlarmFork), strings.Count(lines.text(), "run refused at"); raised != alarmCount || said != alarmCount {
			t.Fatalf("%d alarms and %d lines, want %d of each", raised, said, alarmCount)
		}
	}
	refused(1)
	net.admitMember(net.owner, testConfigId("b"), bridge.MemberRole_MEMBER_ROLE_MEMBER)
	world.publish()
	world.caughtUp(client)
	refused(2)
}

// The authority over a client answers from its verified state: admissions, a member's devices, consent, an open
// proposal, the settings, and the first retained entry at or after a loss time.
func TestConfigAuthorityAnswersFromTheState(t *testing.T) {
	world := newTestConfigClientWorld(t)
	team := &testConfigTeam{testConfigNet: world.net}
	net := world.net
	memberB, memberC := testConfigId("admin b"), testConfigId("admin c")
	net.admitMember(net.owner, memberB, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitMember(net.owner, memberC, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	team.adminB = net.device("admin b laptop", memberB)
	team.adminC = net.device("admin c laptop", memberC)
	net.admitDevice(net.owner, team.adminB, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.admitDevice(net.owner, team.adminC, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	lostAt := time.UnixMilli(net.timeMs + 1)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, team.adminSet(0))
	phone := net.device("owner phone", net.ownerMemberId)
	_, proposalId := net.propose(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(phone, nil, false, 0, 0))
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	authority := client.Authority()

	if admission := authority.Admission(team.adminB.sidecarId); admission == nil || admission.MemberId != memberB {
		t.Errorf("admin b's admission: %+v", admission)
	}
	if authority.Admission(phone.sidecarId) != nil {
		t.Error("the proposed phone is admitted")
	}
	if devices := authority.MemberDevices(net.ownerMemberId); len(devices) != 1 || devices[0].Row.GetSidecarId() == nil {
		t.Errorf("the owner's devices: %d", len(devices))
	}
	if !authority.Consented(team.adminB.sidecarId, memberB) || authority.Consented(team.adminB.sidecarId, memberC) {
		t.Error("consent")
	}
	if row := authority.PendingProposal(proposalId); row == nil || row.GetProposedAt() != net.n {
		t.Errorf("the open proposal: %v", row)
	}
	if authority.PendingProposal(make([]byte, sha256.Size)) != nil {
		t.Error("an unknown proposal")
	}
	if settings := authority.Settings(); settings.GetSelfAdmit() != 0 {
		t.Errorf("settings %v", settings)
	}
	if n, at, ok := authority.ProposedSince(lostAt); !ok || n != net.n-1 || at.UnixMilli() < lostAt.UnixMilli() {
		t.Errorf("proposed since: %d %v %v", n, at, ok)
	}
	if !proto.Equal(authority.Pin(), net.log.Pin()) {
		t.Error("the pin")
	}
}

// A head whose key came at an entry the key client was not handed yet: withheld as evs_config_head.go withholds it.
type testConfigPinnedHeads struct {
	next ConfigHeadReader
	gkm  *testConfigGkm
	// the entry the key of every head past readable is pinned to
	pin      uint64
	readable uint64
	// how many reads were withheld
	withheldCount int
}

// Withholds a head that is not readable yet until the key client holds the key at the pin, and counts that.
func (self *testConfigPinnedHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	if self.readable < configVersion && self.gkm.newest() < self.pin {
		self.withheldCount += 1
		return nil, fmt.Errorf("%w: the head's files: %w: pin %d", ErrConfigHeadUnavailable, ErrGkmAuthAhead, self.pin)
	}
	return self.next.ReadConfigHead(ctx, configVersion, configHeadSha256)
}

// The newest position the client was handed, 0 before the first.
func (self *testConfigGkm) newest() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.positions) == 0 {
		return 0
	}
	return self.positions[len(self.positions)-1]
}

// One CatchUp takes a page that holds a removal and the base whose head is sealed under the key the removal brought. One
// whose key is pinned past everything api serves still answers that it waits, having read the head once more for the
// entries the page brought and no more.
func TestConfigClientCatchesUpThroughAKeyItsOwnPageBrought(t *testing.T) {
	for _, c := range []struct {
		name          string
		pinPast       uint64
		withheldCount int
		waits         bool
	}{
		{name: "pinned to the removal", pinPast: 1, withheldCount: 1},
		{name: "pinned past the log", pinPast: 3, withheldCount: 2, waits: true},
	} {
		world := newTestConfigClientWorld(t)
		net := world.net
		member, _ := net.consentedMember("m")
		net.fold(net.owner, net.n, 2)
		world.publish()
		heads := &testConfigPinnedHeads{next: world.heads, gkm: world.gkm, readable: 2, pin: net.n + c.pinPast}
		client := world.clientWith(nil, func(args *ConfigClientArgs) { args.Heads = heads })
		ctx, cancel := context.WithTimeout(context.Background(), testScaled(30*time.Second))
		defer cancel()
		if err := client.CatchUp(ctx); err != nil {
			t.Fatalf("%s: the start: %v", c.name, err)
		}
		held := net.n
		net.mustPost(net.owner, bridge.SignedType_SIGNED_MEMBER_REVOKE, &bridge.MemberRevoke{Header: net.header(), MemberId: member.Bytes()})
		net.fold(net.owner, net.n, 3)
		if net.n != held+2 {
			t.Fatalf("%s: the removal and its base are %d entries", c.name, net.n-held)
		}
		world.publish()

		err := client.CatchUp(ctx)
		if c.waits != errors.Is(err, ErrGkmAuthAhead) || !c.waits && err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := net.n
		if c.waits {
			want = held + 1
		}
		if position := client.State().Pin().GetVersion(); position != want || heads.withheldCount != c.withheldCount {
			t.Fatalf("%s: caught up to %d of %d, the head withheld %d times", c.name, position, want, heads.withheldCount)
		}
	}
}
