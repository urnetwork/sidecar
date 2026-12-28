// The Forwarder's transient compile on the root's fakes (BRIDGE-M8-05; DESIGN-DETAILS 4.2.4, 4.2.5): the admission
// rule's two refusals and their alarms, a kill at each step, the head a base names, and a store trimmed to what a
// compile restoring at the base before the newest needs.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A compile whose estimate is past the cap never runs: compile_over_budget is raised once, nothing is pending beyond
// the anchor, and no timer tries it again.
func TestACompileOverBudgetIsRefusedAndAlarmsOnce(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.settings.CompileMemoryMaxByteCount = 1
	forwarder := world.forwarder()
	status := forwarder.Status()
	if status.Admission != ForwarderCompileOverBudget || status.CompileRefusedCount != 1 || status.CompileCount != 0 || status.Decision.State != BridgeSinkPending {
		t.Fatalf("status %+v", status)
	}
	if !testForwarderAlarmStands(status, ForwarderAlarmCompileOverBudget) || world.stateCount() != 0 {
		t.Fatalf("no alarm, or a state: %v", world.events.list())
	}
	world.advance(forwarder, world.settings.CompileRetryMaxInterval)
	world.net.consentedMember("one more entry")
	world.hint(forwarder)
	if status := forwarder.Status(); status.CompileRefusedCount != 2 || world.stateCount() != 0 {
		t.Fatalf("a later entry's compile: %+v", status)
	}
	if count := world.count(func(event string) bool { return event == "alarm "+ForwarderAlarmCompileOverBudget }); count != 1 {
		t.Errorf("compile_over_budget raised %d times", count)
	}
}

// A compile the heap ceiling defers keeps the state as it is and is retried at CompileRetryInterval, doubling;
// compile_deferred is raised once it has been deferred CompileDeferredAlarmTimeout, and the compile that fits runs and
// clears it.
func TestACompileUnderTheHeapCeilingIsDeferredThenRuns(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.settings.CompileHeapCeilingByteCount = 8 * 1024 * 1024
	world.heapInUse.Store(8 * 1024 * 1024)
	forwarder := world.forwarder()
	if status := forwarder.Status(); status.Admission != ForwarderCompileDeferred || status.CompileRefusedCount != 1 || len(status.Alarms) != 0 {
		t.Fatalf("status %+v", status)
	}
	refused := uint64(1)
	for _, wait := range []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute} {
		if testForwarderAlarmStands(forwarder.Status(), ForwarderAlarmCompileDeferred) {
			t.Fatalf("compile_deferred before its timeout, at the wait of %s", wait)
		}
		world.advance(forwarder, wait-time.Second)
		if got := forwarder.Status().CompileRefusedCount; got != refused {
			t.Fatalf("a retry before %s: %d", wait, got)
		}
		world.advance(forwarder, time.Second)
		refused += 1
		if got := forwarder.Status().CompileRefusedCount; got != refused {
			t.Fatalf("no retry at %s: %d", wait, got)
		}
	}
	if status := forwarder.Status(); !testForwarderAlarmStands(status, ForwarderAlarmCompileDeferred) || world.stateCount() != 0 || status.Decision.State != BridgeSinkPending {
		t.Fatalf("after %s deferred: %+v", world.settings.CompileDeferredAlarmTimeout, status)
	}
	world.heapInUse.Store(0)
	world.advance(forwarder, world.settings.CompileRetryMaxInterval)
	if status := forwarder.Status(); status.Admission != ForwarderCompileAdmitted || len(status.Alarms) != 0 || world.stateCount() != 1 {
		t.Fatalf("the compile that fits: %+v", status)
	}
}

// The trap: an error anywhere in a compile changes nothing. A Forwarder killed while it reads gkm, while it reads the
// head, as it hands the state, or before it records the compile leaves a store a new Forwarder follows and compiles
// from, and the sink with no state but a whole one.
func TestAKillAtEachCompileStepLeavesTheStoreLoadable(t *testing.T) {
	for _, step := range []string{"keys", "head", "hand", "record"} {
		world := newTestForwarderWorld(t)
		world.rotate(world.recipient())
		ctx, cancel := context.WithCancel(context.Background())
		killed := errors.New("the test killed the component")
		switch step {
		case "keys":
			world.gkm.onGenerations = func(ctx context.Context) error {
				cancel()
				return killed
			}
		case "head":
			world.forwardHeads.onRead = func(ctx context.Context) error {
				cancel()
				return killed
			}
		case "hand":
			world.sink.onState = func(state *bridge.BridgeState) error {
				cancel()
				return killed
			}
		case "record":
			world.forwardStore.onCreate = func(name string) error {
				if name != forwarderCompiledName {
					return nil
				}
				cancel()
				return killed
			}
		}
		forwarder := world.forwarderIn(ctx)
		<-forwarder.done
		wantStates := 0
		if step == "record" {
			wantStates = 1
		}
		if world.stateCount() != wantStates || len(world.stored(forwarderCompiledName)) != 0 {
			t.Fatalf("%s: the killed compile left %v and %v", step, world.events.list(), world.stored(""))
		}
		if _, inForce := forwarder.LinkTargets(); inForce && step != "record" {
			t.Fatalf("%s: a state in force", step)
		}

		world.gkm.onGenerations, world.forwardHeads.onRead, world.sink.onState, world.forwardStore.onCreate = nil, nil, nil, nil
		restarted := world.forwarder()
		status := restarted.Status()
		if !proto.Equal(status.CompiledPin, world.net.log.State().Pin()) || status.GenerationCount != 1 || len(world.stored(forwarderCompiledName)) != 1 {
			t.Fatalf("%s: the restart's status %+v", step, status)
		}
		if from, through, err := restarted.records.logRange(); err != nil || from != 1 || through != world.net.n {
			t.Fatalf("%s: the store's log is %d to %d: %v", step, from, through, err)
		}
		if _, inForce := restarted.LinkTargets(); !inForce {
			t.Fatalf("%s: no state in force after the restart", step)
		}
		restarted.Close()
		cancel()
	}
}

// The sink has a compile's state in force before any status shows that compile, so a host that looks at the status from
// its sink finds the compile before it, and would find this one only at its next look. The host is told of each compile
// once the status shows it, with the pin and the live forwarding Delegation a key set is promoted by (4.2.6's C8): once
// for each the sink took, and once after a restart for the one in force. A compile the sink refused tells nothing.
func TestTheHostHearsOfACompileOnceTheStatusShowsIt(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	running, told := atomic.Pointer[Forwarder]{}, []ForwarderStatus{}
	world.onCompiled = func(status ForwarderStatus) { told = append(told, status) }
	// what a host sees that looks at the status as its sink takes a state
	seen := []*bridge.AuthPin{}
	look := func(state *bridge.BridgeState) error {
		if forwarder := running.Load(); forwarder != nil {
			seen = append(seen, forwarder.Status().CompiledPin)
		}
		return nil
	}
	states := 0
	// every compile the sink took since the last check, and a restart's, was told by a status that shows it
	check := func(what string, forwarder *Forwarder, restarts int) {
		t.Helper()
		pin, taken := world.net.log.State().Pin(), world.stateCount()-states
		if taken+restarts == 0 || len(told) != taken+restarts {
			t.Fatalf("%s: the host heard of %d compiles, and its sink took %d", what, len(told), taken)
		}
		for _, status := range append(told, forwarder.Status()) {
			if !proto.Equal(status.CompiledPin, pin) || !proto.Equal(status.Decision.StatePin, pin) ||
				status.Decision.State != BridgeSinkEnforcing || !bytes.Equal(status.ForwardDelegationId, world.delegationId) {
				t.Fatalf("%s: the host heard %+v, and the log stands at %v", what, status, pin)
			}
		}
		told, states = nil, states+taken
	}

	forwarder := world.forwarder()
	running.Store(forwarder)
	check("the first compile", forwarder, 0)
	first := forwarder.Status().CompiledPin

	world.sink.onState = look
	world.net.mustPost(world.peer, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, world.net.bridgeAddress(world.peer, testBridgeIpv4(100, 80, 3, 11)))
	world.publish()
	world.hint(forwarder)
	if len(seen) != 1 || !proto.Equal(seen[0], first) {
		t.Fatalf("CONTROL FAILED: as the sink took the state the status showed %v, not the compile before it, %v", seen, first)
	}
	check("the next compile", forwarder, 0)

	refused := errors.New("the test refused the state")
	world.sink.onState = func(state *bridge.BridgeState) error { return refused }
	world.net.mustPost(world.peer, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, world.net.bridgeAddress(world.peer, testBridgeIpv4(100, 80, 3, 12)))
	world.publish()
	world.hint(forwarder)
	if len(told) != 0 {
		t.Fatalf("the host heard of a state its sink refused: %+v", told)
	}
	world.sink.onState = nil
	world.advance(forwarder, world.settings.CompileRetryMaxInterval)
	check("the compile after a refusal", forwarder, 0)

	forwarder.Close()
	check("a restart", world.forwarder(), 1)
}

// Step 3: a head that is not the one the anchored network's base names is head_alarm and no state, and is not kept;
// the base's own head then compiles.
func TestACompileTakesOnlyTheHeadOfItsOwnNetwork(t *testing.T) {
	world := newTestForwarderWorld(t)
	net := world.net
	genesis := &bridge.Genesis{
		NetworkId: testConfigId("another network").Bytes(), ConfigRepoId: net.configRepoId().Bytes(), OwnerMemberId: net.ownerMemberId.Bytes(),
		OwnerSidecarId: net.owner.sidecarId.Bytes(), OwnerIdentityPublicKey: net.owner.publicKey(), TimeMs: testConfigStartMs,
	}
	forged, err := NewConfigHead(map[string][]byte{ConfigHeadGenesisPath: net.sign(net.owner, bridge.SignedType_SIGNED_GENESIS, genesis)})
	if err != nil {
		t.Fatal(err)
	}
	world.forwardHeads.forged.Store(forged)
	forwarder := world.forwarder()
	status := forwarder.Status()
	if world.stateCount() != 0 || status.CompileErrorCount != 1 || status.Decision.State != BridgeSinkPending || len(world.stored(forwarderHeadPrefix)) != 0 {
		t.Fatalf("another network's head: %+v, %v", status, world.events.list())
	}
	if world.count(func(event string) bool { return event == "head_alarm "+string(SidecarHeadAlarmFork) }) != 1 {
		t.Fatalf("no head_alarm: %v", world.events.list())
	}
	world.forwardHeads.forged.Store(nil)
	world.advance(forwarder, world.settings.CompileRetryMaxInterval)
	if status := forwarder.Status(); world.stateCount() != 1 || status.CompileCount != 1 || len(world.stored(forwarderHeadPrefix)) != 1 {
		t.Fatalf("the base's own head: %+v", status)
	}
}

// Step 3's record: a head's keys/<hex hash> files go to the Forwarder's key store, one record a key, and not to the
// head's record, so no compile holds a team's keys with its head (D-TEAM-44; DESIGN-DETAILS 4.2.4): the head is
// counted without them, a restart finds the key on disk with the head read no more, and a file whose bytes are no key
// of its name is kept nowhere.
func TestAHeadsSigningKeysGoToTheKeyStoreAndNotItsRecord(t *testing.T) {
	world := newTestForwarderWorld(t)
	kept := bridge.TestSigningKey("forwarder-head-key").PublicKey()
	keptPath, keptData, err := ConfigSigningKeyFile(kept)
	if err != nil {
		t.Fatal(err)
	}
	misnamedPath, _, err := ConfigSigningKeyFile(bridge.TestSigningKey("forwarder-head-key-named").PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	misnamed := bridge.TestSigningKey("forwarder-head-key-carried").PublicKey()
	world.forwardHeads.files = map[string][]byte{keptPath: keptData, misnamedPath: misnamed}
	forwarder := world.forwarder()
	if status := forwarder.Status(); world.stateCount() != 1 || status.CompileCount != 1 || status.Admission != ForwarderCompileAdmitted {
		t.Fatalf("the first compile: %+v, %v", status, world.events.list())
	}
	heads := world.stored(forwarderHeadPrefix)
	if len(heads) != 1 {
		t.Fatalf("the store holds %v", world.stored(""))
	}
	data, err := forwarder.records.read(heads[0])
	if err != nil {
		t.Fatal(err)
	}
	files, err := forwarderDecodeHead(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files[ConfigHeadGenesisPath]; !ok {
		t.Fatalf("the head's record holds no genesis: %d files", len(files))
	}
	recorded, err := NewConfigHead(files)
	if err != nil {
		t.Fatal(err)
	}
	for path := range files {
		if strings.HasPrefix(path, ConfigHeadSigningKeyPrefix) {
			t.Errorf("the head's record holds %s", path)
		}
	}
	read, err := world.forwardHeads.ReadConfigHead(context.Background(), world.net.log.State().Base().GetConfigVersion(),
		world.net.log.State().Base().GetConfigHeadSha256())
	if err != nil {
		t.Fatal(err)
	}
	if forwarderHeadByteCount(read) != recorded.ByteCount() || read.ByteCount() != recorded.ByteCount()+int64(len(keptData)+len(misnamed)) {
		t.Errorf("a head of %d bytes counted as %d, its record's files %d", read.ByteCount(), forwarderHeadByteCount(read), recorded.ByteCount())
	}

	keyHash := bridge.SigningKeyHash(kept)
	if keys := world.stored(forwarderSigningKeyPrefix); !slices.Equal(keys, []string{forwarderSigningKeyPrefix + hex.EncodeToString(keyHash[:])}) {
		t.Fatalf("the key store's records: %v", keys)
	}
	forwarder.Close()
	reads := world.forwardHeads.reads.Load()
	restarted := world.forwarder()
	if held, err := restarted.signingKeys.holds(keyHash); err != nil || !held {
		t.Fatalf("the restarted key store holds the head's key: %t, %v", held, err)
	}
	found, err := restarted.signingKeys.Lookup(context.Background(), keyHash)
	if err != nil || !bytes.Equal(found, kept) || world.forwardHeads.reads.Load() != reads {
		t.Fatalf("the restarted key store's look-up: %d bytes, %v, the head read %d times", len(found), err, world.forwardHeads.reads.Load())
	}
}

// A compile restores at the base before the newest with its tail, applies the newest, reads the newest's head, and
// trims the store to the newest base's retention point or the previous base's tail, the two bases' rows and the newest
// heads, so the next compile restores at the previous base again; a restart compiles from what is left, and the links
// a folded address gives stand at every one.
func TestACompileRestoresAtThePreviousBaseAndTrimsTheStore(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	world.bind(world.peer)
	forwarder := world.forwarder()
	net := world.net
	linked := func(forwarder *Forwarder, what string) {
		t.Helper()
		targets, inForce := forwarder.LinkTargets()
		if status := forwarder.Status(); !inForce || !slices.Equal(targets, []Id{world.peer.sidecarId}) || status.CompiledPin.GetVersion() != net.n {
			t.Fatalf("%s: links %v in force %t, status %+v", what, targets, inForce, status)
		}
	}
	baseRows := func() string {
		return forwarderRowsName(net.log.State().Base().GetRowsSha256())
	}
	linked(forwarder, "at base 1")
	first := baseRows()

	world.ledger.foldLedger(net.n, nil)
	world.hint(forwarder)
	linked(forwarder, "at base 2")
	second := baseRows()
	if rows := world.stored(forwarderRowsPrefix); len(rows) != 2 || !slices.Contains(rows, first) || !slices.Contains(rows, second) ||
		len(world.stored(forwarderHeadPrefix)) != 2 || len(world.stored(forwarderLogPrefix)) != int(net.n) {
		t.Fatalf("after base 2 the store holds %v", world.stored(""))
	}
	secondAt := net.n
	net.consentedMember("after base 2")
	world.ledger.foldLedger(net.n, nil)
	world.hint(forwarder)
	linked(forwarder, "at base 3")
	if rows := world.stored(forwarderRowsPrefix); len(rows) != 2 || !slices.Contains(rows, second) || !slices.Contains(rows, baseRows()) ||
		len(world.stored(forwarderHeadPrefix)) != 2 || len(world.stored(forwarderLogPrefix)) != int(net.n-secondAt+1) {
		t.Fatalf("after base 3 the store holds %v", world.stored(""))
	}

	forwarder.Close()
	restarted := world.forwarder()
	net.consentedMember("after the restart")
	world.hint(restarted)
	linked(restarted, "after a restart")
	if status := restarted.Status(); status.CompileCount != 1 || status.CompileErrorCount != 0 {
		t.Errorf("the restart's compiles: %+v", status)
	}
}

// A Forwarder that refuses a base (config_base_log_part.go) keeps the state in force and the log it stored: a start at
// that base, from its store or from an api that serves nothing older, would believe the roles it refused.
func TestACompileNeverStartsAtABaseItRefused(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.rotate(world.recipient())
	world.bind(world.peer)
	net := world.net
	member, writer := net.consentedMember("it admin")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_ADMIN_SET, &protocol.AdminSet{Header: net.header(),
		Owners: [][]byte{net.owner.memberId.Bytes()}, ItAdmins: [][]byte{member.Bytes()}})
	world.ledger.foldLedger(net.n, nil)
	world.publish()
	forwarder := world.forwarder()
	before := forwarder.Status()
	if _, inForce := forwarder.LinkTargets(); !inForce || before.CompiledPin.GetVersion() != net.n {
		t.Fatalf("before the forged base: %+v", before)
	}
	states, stored := world.stateCount(), len(world.stored(forwarderLogPrefix))

	rows := net.log.State().Rows()
	for _, row := range rows.Members {
		if bytes.Equal(row.GetMemberId(), member.Bytes()) {
			row.Role = bridge.MemberRole_MEMBER_ROLE_OWNER
		}
	}
	base := net.log.State().Base()
	forged := net.makeBase(writer, rows, net.n, base.GetConfigVersion()+1, base.GetThreshold())
	world.publish()
	world.projection.stateLock.Lock()
	world.projection.entries = append(world.projection.entries, forged)
	world.projection.retainedFrom = net.n + 1
	world.projection.stateLock.Unlock()
	forwarder.ReceiveHint(net.n + 1)
	world.settle(forwarder)
	for range 3 {
		world.advance(forwarder, world.settings.CompileRetryMaxInterval)
	}
	status := forwarder.Status()
	if status.CompiledPin.GetVersion() != before.CompiledPin.GetVersion() || world.stateCount() != states || status.CompileErrorCount == 0 ||
		!testForwarderAlarmStands(status, string(SidecarBridgeAlarmStateUnverified)) {
		t.Errorf("after the forged base: %+v, %d states, not %d", status, world.stateCount(), states)
	}
	if kept := len(world.stored(forwarderLogPrefix)); kept != stored+1 {
		t.Errorf("the store holds %d entries, not %d", kept, stored+1)
	}
}
