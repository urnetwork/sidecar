package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A kept replay as a store gives it back.
func testConfigReplayRead(t *testing.T, saved *configReplaySaved) *configReplaySaved {
	t.Helper()
	file := bytes.Buffer{}
	if err := saved.writeTo(&file); err != nil {
		t.Fatal(err)
	}
	read, err := readConfigReplaySaved(&file)
	if err != nil {
		t.Fatal(err)
	}
	return read
}

// Every replay a start at the newest base keeps, one right after each base inside the records.
func testConfigReplaysKept(t *testing.T, net *testConfigNet) (*testConfigRecordsSource, []*configReplaySaved) {
	t.Helper()
	kept := []*configReplaySaved{}
	source := net.recordsSource()
	source.save = func(saved *configReplaySaved) error {
		kept = append(kept, testConfigReplayRead(t, saved))
		return nil
	}
	if _, err := net.startsAt(source, net.entries); err != nil {
		t.Fatal(err)
	}
	return source, kept
}

// A log folded to its tip, whose newest base says something of a statement the log alone doesn't decide where rested.
func testConfigKeptReplayNet(t *testing.T, seed uint64, cascades bool) *testConfigNet {
	t.Helper()
	net := newTestConfigNet(t)
	if cascades {
		net.generateCascades(seed, 160)
	} else {
		net.generate(seed, 240)
	}
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	return net
}

// Wherever a start is stopped, the one that goes on from what was kept ends as one that ran whole, having applied no
// entry before it again.
func TestAReplayThatGoesOnEndsAsOneThatRanWhole(t *testing.T) {
	for seed := uint64(1); seed <= 6; seed += 1 {
		net := testConfigKeptReplayNet(t, seed, seed%2 == 0)
		whole, kept := testConfigReplaysKept(t, net)
		if len(kept) < 3 {
			t.Fatalf("seed %d: kept %d times", seed, len(kept))
		}
		for _, saved := range kept {
			source := net.recordsSource()
			source.saved = saved
			source.step = func(n uint64) {
				if n <= saved.N && source.records.state.n != 0 {
					t.Fatalf("seed %d: applied up to %d before the entry at %d, kept at %d", seed, source.records.state.n, n, saved.N)
				}
			}
			log, err := net.startsAt(source, net.entries)
			if err != nil {
				t.Fatalf("seed %d from %d: %v", seed, saved.N, err)
			}
			testConfigStatesEqual(t, net.log.State(), log.State())
			testConfigStatesEqual(t, whole.records.state, source.records.state)
			if len(source.decided) != len(whole.decided) {
				t.Errorf("seed %d from %d: noted %d, not %d", seed, saved.N, len(source.decided), len(whole.decided))
			}
		}
	}
}

// A forged base is refused from a kept replay as from the Genesis, and names the same device.
func TestAReplayThatGoesOnRefusesWhatTheLogDoesNotGive(t *testing.T) {
	net := newTestConfigNet(t)
	admin := net.admitAdmin("a")
	memberId, _ := net.consentedMember("m")
	net.generate(5, 200)
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	if net.log.State().Member(memberId) == nil || !net.log.State().IsConfigWriter(admin.sidecarId) {
		t.Skip("the log took one of the two away")
	}
	rows := net.log.State().Rows()
	for _, row := range rows.GetMembers() {
		if bytes.Equal(row.GetMemberId(), memberId.Bytes()) {
			row.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
		}
	}
	net.sequenceUnchecked(net.makeBase(admin, rows, net.n, net.log.State().Base().GetConfigVersion(), net.log.State().threshold))
	kept := []*configReplaySaved{}
	source := net.recordsSource()
	source.save = func(saved *configReplaySaved) error {
		kept = append(kept, testConfigReplayRead(t, saved))
		return nil
	}
	if _, err := net.startsAt(source, net.entries); testConfigRefusedStart(err) == nil {
		t.Fatalf("a start from the Genesis: %v", err)
	}
	if len(kept) == 0 {
		t.Fatal("nothing was kept")
	}
	for _, saved := range kept {
		source := net.recordsSource()
		source.saved = saved
		_, err := net.startsAt(source, net.entries)
		if refused := testConfigRefusedStart(err); refused == nil || refused.BaseSignerId == nil || *refused.BaseSignerId != admin.sidecarId {
			t.Errorf("from %d: %v", saved.N, err)
		}
	}
}

// A start goes on only from what this release judged, for this base where that base decided something, and never past
// what its head folds. Elsewhere it begins at the Genesis.
func TestAKeptReplayStandsOnlyForWhatItWasJudgedFor(t *testing.T) {
	net := testConfigKeptReplayNet(t, 3, false)
	source, kept := testConfigReplaysKept(t, net)
	saved := kept[len(kept)-1]
	begins := func(name string, change func(saved *configReplaySaved), goesOn bool) {
		changed := testConfigReplayRead(t, saved)
		change(changed)
		if replay := newConfigRecordsReplay(net.log, source.records.configRecordsReplayArgs); replay.goOn(changed) != goesOn {
			t.Errorf("%s: goes on: %t", name, !goesOn)
		}
	}
	begins("the same base", func(saved *configReplaySaved) {}, true)
	begins("another base", func(saved *configReplaySaved) { saved.BaseChain[0] ^= 1 }, true)
	begins("another base after one decided", func(saved *configReplaySaved) { saved.BaseChain[0], saved.Rested = saved.BaseChain[0]^1, true }, false)
	begins("the same base after it decided", func(saved *configReplaySaved) { saved.Rested = true }, true)
	begins("another release's rules", func(saved *configReplaySaved) { saved.Version += 1 }, false)
	begins("a release with another feature", func(saved *configReplaySaved) { saved.AuthFeatures ^= 1 }, false)
	begins("past the fold", func(saved *configReplaySaved) { saved.N = net.n + 1 }, false)
	begins("no position", func(saved *configReplaySaved) { saved.N, saved.Outcomes = 0, nil }, false)
	begins("more outcomes than entries", func(saved *configReplaySaved) { saved.Outcomes = make([]byte, saved.N+1) }, false)
}

// What was kept of another log is no refusal of the base: the start is withheld and says why, so that the next begins at
// the Genesis.
func TestAKeptReplayOfAnotherLogIsNoRefusal(t *testing.T) {
	net := testConfigKeptReplayNet(t, 3, false)
	_, kept := testConfigReplaysKept(t, net)
	for name, change := range map[string]func(saved *configReplaySaved){
		"another chain":     func(saved *configReplaySaved) { saved.Chain[0] ^= 1 },
		"no base there":     func(saved *configReplaySaved) { saved.N, saved.Outcomes = saved.N-1, saved.Outcomes[1:] },
		"rows cut short":    func(saved *configReplaySaved) { saved.rows = saved.rows[:len(saved.rows)-1] },
		"a key cut short":   func(saved *configReplaySaved) { saved.keys[0] = saved.keys[0][1:] },
		"a pin of no chain": func(saved *configReplaySaved) { saved.BasePins[0].Chain = nil },
	} {
		saved := testConfigReplayRead(t, kept[len(kept)-1])
		change(saved)
		source := net.recordsSource()
		source.saved = saved
		if _, err := net.startsAt(source, net.entries); !errors.Is(err, ErrConfigHeadUnavailable) || !errors.Is(err, errConfigReplaySaved) || testConfigRefusedStart(err) != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A file that ends early or goes on after its keys gives nothing.
func TestAKeptReplaysFileIsReadWhole(t *testing.T) {
	net := testConfigKeptReplayNet(t, 3, false)
	_, kept := testConfigReplaysKept(t, net)
	file := bytes.Buffer{}
	if err := kept[0].writeTo(&file); err != nil {
		t.Fatal(err)
	}
	whole := file.Bytes()
	line := bytes.IndexByte(whole, '\n')
	for name, data := range map[string][]byte{
		"nothing": nil, "half a line": whole[:line/2], "the line alone": whole[:line+1], "half its rows": whole[:line+1+kept[0].RowsByteCount/2],
		"a key short": whole[:len(whole)-1], "a byte more": append(bytes.Clone(whole), 0),
	} {
		if saved, err := readConfigReplaySaved(bytes.NewReader(data)); err == nil {
			t.Errorf("%s: read %d", name, saved.N)
		}
	}
}

// A statement that only the base decides makes what was kept that base's alone.
func TestAKeptReplayKnowsThatTheBaseDecided(t *testing.T) {
	net := newTestConfigNet(t)
	member, first := net.consentedMember("m")
	net.fold(net.owner, net.n, 2)
	// a person's own device: whether they may add one is a setting, which no record holds
	net.admitDevice(first, net.device("m second", member), 0)
	net.fold(net.owner, net.n, 3)
	net.fold(net.owner, net.n, 4)
	_, kept := testConfigReplaysKept(t, net)
	if len(kept) < 2 || kept[0].Rested || !kept[len(kept)-1].Rested {
		t.Errorf("kept %d", len(kept))
	}
}

// A store that ends a client's start when what it keeps is next written, as an app is stopped.
type testConfigStoppingStore struct {
	*testConfigClientStore
	stop context.CancelFunc
}

func (self *testConfigStoppingStore) Create(name string) (SidecarStoreWriter, error) {
	if name == configReplaySavedFileName && self.stop != nil {
		defer self.stop()
	}
	return self.testConfigClientStore.Create(name)
}

func (self *testConfigStoppingStore) kept(t *testing.T) *configReplaySaved {
	t.Helper()
	reader, err := self.Open(configReplaySavedFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	saved, err := readConfigReplaySaved(reader)
	if err != nil {
		t.Fatal(err)
	}
	return saved
}

// A client whose start is stopped again and again gets a little further each time and holds no state before the end.
// Then what was kept is gone, and a restart replays nothing.
func TestAStoppedClientGoesOnWhereItWas(t *testing.T) {
	world := newTestConfigClientWorld(t)
	net := world.net
	net.generate(1, 480)
	net.fold(net.owner, net.n, net.log.State().Base().GetConfigVersion()+1)
	world.publish()
	world.projection.stateLock.Lock()
	world.projection.retainedFrom = net.log.State().RetentionPoint()
	world.projection.stateLock.Unlock()
	store := &testConfigStoppingStore{testConfigClientStore: world.store}
	newClient := func() *ConfigClient {
		settings := DefaultConfigClientSettings()
		settings.LogSettings, settings.Log, settings.ReplaySaveEntryCount = testConfigLogSettings(), NewNoopLogger(), 100
		client, err := NewConfigClient(t.Context(), &ConfigClientArgs{
			NetworkId: net.networkId, GenesisChain: bridge.GenesisChain(net.signedGenesis), Projection: world.projection, Heads: world.heads,
			Store: store, Clock: world.clock, Settings: settings, beforeWork: testConfigNoFollower,
		})
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	last := uint64(0)
	for range 2 {
		ctx, cancel := context.WithCancel(t.Context())
		store.stop = cancel
		client := newClient()
		if err := client.CatchUp(ctx); err == nil || client.State() != nil {
			t.Fatalf("a stopped start: %v, a state: %t", err, client.State() != nil)
		}
		client.Close()
		saved := store.kept(t)
		if saved == nil || saved.N <= last {
			t.Fatalf("kept %+v after %d", saved, last)
		}
		last = saved.N
	}
	store.stop = nil
	client := newClient()
	if err := client.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	testConfigStatesEqual(t, net.log.State(), client.State())
	if store.kept(t) != nil {
		t.Error("what was kept stayed after the start")
	}
	client.Close()
	again := newClient()
	defer again.Close()
	if err := again.CatchUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	if again.State().Pin().GetVersion() != net.n || again.StartProgress() != nil {
		t.Errorf("a restart stands at %d", again.State().Pin().GetVersion())
	}
}
