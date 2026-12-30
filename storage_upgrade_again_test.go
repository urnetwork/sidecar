//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// api as a log that comes back finds it: its own log by entry, and its answer to the stop.
type testLogReturn struct {
	*testConfigAdopter
	release error
	asked   []*bridge.AuthPin
}

var _ storageLogReturn = (*testLogReturn)(nil)

func (self *testLogReturn) PostConfigRelease(ctx context.Context, tip *bridge.AuthPin) (*bridge.AuthPin, error) {
	self.asked = append(self.asked, tip)
	return tip, self.release
}

// The pin at entry n of a log's entries.
func testLogPin(t testing.TB, entries [][]byte, n int) *bridge.AuthPin {
	t.Helper()
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entries[n-1], entry); err != nil {
		t.Fatal(err)
	}
	chain, err := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
	if err != nil || entry.GetN() != uint64(n) {
		t.Fatalf("entry %d is %d: %v", n, entry.GetN(), err)
	}
	return &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
}

// A hand-back that api did not take with a clear yes is judged by api's own log. This store's log goes on only where
// nothing of the run stands there, and api has no log of the network's or confirms that its own is stopped; and nothing
// else ends the wait but the run standing there.
func TestStorageAgainNeverWritesBesideALogApiTookBack(t *testing.T) {
	net := newStorageJoinTestNet(t, "network that comes back", "owner")
	before := len(net.entries)
	net.createRepo("made at home")
	home := len(net.entries)
	net.createRepo("made at home too")
	run := len(net.entries)
	net.createRepo("made after it came back")
	if before < 1 || home <= before || run <= home || len(net.entries) <= run {
		t.Fatalf("the log has %d, %d, %d and %d entries", before, home, run, len(net.entries))
	}
	entries := net.entries
	genesisSha256 := sha256.Sum256(net.signedGenesis)
	pin := func(n int) *bridge.AuthPin { return testLogPin(t, entries, n) }
	fork := &bridge.AuthEntry{}
	if err := proto.Unmarshal(entries[run-1], fork); err != nil {
		t.Fatal(err)
	}
	fork.TimeMs += 1
	forked, err := proto.Marshal(fork)
	if err != nil {
		t.Fatal(err)
	}
	fallen := &SidecarApiError{Status: http.StatusConflict, Code: storageLogLocalCode}
	refusal := &SidecarApiError{Status: http.StatusForbidden, Code: "config_refused"}
	silent := &SidecarApiError{Status: http.StatusServiceUnavailable, Code: "unavailable"}
	sequences := &SidecarApiError{Status: http.StatusConflict, Code: configLogAdoptedCode}
	holds := func(count int) *testConfigAdopter {
		return &testConfigAdopter{genesis: net.signedGenesis, entries: entries[:count]}
	}
	suffix := &ConfigSequencerMoved{Tip: pin(run), From: pin(before)}
	alone := &ConfigSequencerMoved{Tip: pin(before), From: pin(before)}
	for name, test := range map[string]struct {
		moved   *ConfigSequencerMoved
		answer  error
		api     *testConfigAdopter
		release error
		asks    int
		// the log goes on here, or the run goes again; neither where api has it
		refused, away bool
	}{
		"what followed is not taken":               {moved: suffix, answer: refusal, api: holds(before), asks: 1, refused: true},
		"what followed is not taken by a log on":   {moved: suffix, answer: refusal, api: holds(before), release: sequences, asks: 1, away: true},
		"a part stands there":                      {moved: suffix, answer: refusal, api: holds(home), away: true},
		"all of it stands there":                   {moved: suffix, answer: refusal, api: holds(run)},
		"all of it stands there and api went on":   {moved: suffix, answer: refusal, api: holds(len(entries))},
		"another entry stands there":               {moved: suffix, answer: refusal, api: &testConfigAdopter{genesis: net.signedGenesis, entries: append(entries[:run-1:run-1], forked)}, away: true},
		"another log stands there":                 {moved: suffix, answer: refusal, api: &testConfigAdopter{genesis: []byte("another"), entries: entries[:before]}, away: true},
		"no answer":                                {moved: suffix, answer: silent, api: holds(before), away: true},
		"a lost connection":                        {moved: suffix, answer: errors.New("the connection closed"), api: holds(before), away: true},
		"api's log is not read":                    {moved: suffix, answer: refusal, api: &testConfigAdopter{err: silent}, away: true},
		"the plan fell":                            {moved: suffix, answer: fallen, api: &testConfigAdopter{err: fallen}, refused: true},
		"api keeps no log":                         {moved: suffix, answer: refusal, api: &testConfigAdopter{}, refused: true},
		"the tip alone, and api stops":             {moved: alone, answer: fallen, api: holds(before), asks: 1, refused: true},
		"the tip alone, and api sequences":         {moved: alone, answer: refusal, api: holds(before), release: sequences, asks: 1, away: true},
		"the tip alone, and no answer to the stop": {moved: alone, answer: refusal, api: holds(before), release: silent, asks: 1, away: true},
		"the tip alone, and api went on":           {moved: alone, answer: fallen, api: holds(home)},
	} {
		api := &testLogReturn{testConfigAdopter: test.api, release: test.release}
		refused, err := settleConfigHandBack(t.Context(), api, genesisSha256[:], test.moved, test.answer)
		if refused != test.refused || errors.Is(err, ErrStorageMoveAway) != test.away || (err != nil) != test.away || len(api.asked) != test.asks {
			t.Errorf("%s: refused %t, %v, after %d stops asked", name, refused, err, len(api.asked))
		}
		for _, asked := range api.asked {
			if !equalConfigAdoptionPin(asked, test.moved.From) {
				t.Errorf("%s: api was asked to stop at %v", name, asked)
			}
		}
	}
}

// Which log goes on from the tip that api released it at.
func TestStorageHomeKnowsTheLogThatWentOn(t *testing.T) {
	net := newStorageJoinTestNet(t, "network of a released log", "owner")
	released := net.log.State()
	net.createRepo("made at home")
	state := net.log.State()
	tip := released.Pin()
	other := &bridge.AuthPin{Version: tip.GetVersion(), Chain: bytes.Repeat([]byte{7}, 32)}
	if !configLogWentOnFrom(state, tip) || !configLogWentOnFrom(released, tip) {
		t.Error("the store that took the log does not go on")
	}
	if configLogWentOnFrom(released, state.Pin()) {
		t.Error("a store from before the log came home goes on")
	}
	if configLogWentOnFrom(state, other) {
		t.Error("another log's store goes on")
	}
}

// The way up of a log that went home waits while the plan keeps the storage on the network's own devices. Our servers go on
// calling the store the network's own after the person paid again, until they have the log: the move doesn't wait for that,
// and hears of the payment at its next try.
func TestStorageAgainGoesOnOnceThePlanIsPaid(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	device := newTestStorageSidecar(t, instance, NewId())
	rule, asked, down := QuotaStorageRuleLocalStore, 0, false
	device.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{answer: func(request *http.Request, _ []byte) (*http.Response, error) {
		if request.URL.Path != "/sidecar/limits" {
			t.Errorf("asked %s", request.URL.Path)
		}
		asked++
		if down {
			return nil, errors.New("no connection")
		}
		return syntheticResponse(request, http.StatusOK, `{"tier":"pro","limits":{"storage":0},"storage_hosted":false,"storage_rule":"`+rule+`"}`, nil), nil
	}})
	engine := device.StorageMigrations()
	if engine == nil {
		t.Fatal("the migration engine did not open")
	}
	migration := testStorageMove(StorageMoveStageLog)
	migration.Upgrade = &SidecarMigrationToHosted{}
	run := &storageUpgradeRun{mover: &storageTeamMover{sidecar: device}, engine: engine, migration: migration}
	require := func(want error, waits bool, asks int, what string) {
		t.Helper()
		asked = 0
		if err := run.waitForPlan(t.Context()); !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Fatalf("%s: %v", what, err)
		}
		kept, err := engine.Get(migration.MigrationId)
		if err == nil && kept.Upgrade.WaitsForPlan != waits || err != nil && waits {
			t.Fatalf("%s: the kept move waits: %+v %v", what, kept, err)
		}
		if asked != asks {
			t.Fatalf("%s: our servers were asked %d times", what, asked)
		}
	}
	down = true
	if err := run.waitForPlan(t.Context()); !errors.Is(err, ErrStorageMoveAway) {
		t.Fatalf("nothing is known: %v", err)
	}
	down = false
	require(ErrStorageMoveUnpaid, true, 1, "a plan that keeps the storage at home")
	rule = QuotaStorageRuleReleased
	require(nil, false, 1, "paid since the last answer")
	require(nil, false, 0, "paid")
	if state := device.StorageStatus(); state.Mode == string(StorageModeHosted) {
		t.Fatalf("the store is our servers' before they have the log: %+v", state)
	}
}
