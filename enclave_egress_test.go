//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A log of what a plan did, in order, which the fake tun and firewall system both write.
type testEnclaveEgressLog struct {
	stateLock sync.Mutex
	events    []string
}

func (self *testEnclaveEgressLog) add(event string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = append(self.events, event)
}

func (self *testEnclaveEgressLog) take() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	events := self.events
	self.events = nil
	return events
}

// ur tun's default routes as a test holds them: on or off, and a failure a test sets for adding them, as the kernel
// refusing a route would; taking them off always works.
type testEnclaveEgressTun struct {
	log  *testEnclaveEgressLog
	fail error

	stateLock sync.Mutex
	on        bool
}

// Whether the routes are on, which a follower's own passes set.
func (self *testEnclaveEgressTun) isOn() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.on
}

func (self *testEnclaveEgressTun) SetDefaultEgress(ctx context.Context, on bool) error {
	if on && self.fail != nil {
		self.log.add("tun failed")
		return self.fail
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.on = on
	}()
	if on {
		self.log.add("tun on")
	} else {
		self.log.add("tun off")
	}
	return nil
}

// The firewall's system, writing each table it applies to the log by its mode: direct's opens the output chain.
type testEnclaveEgressFirewallSystem struct {
	testEnclaveFirewallSystem
	log *testEnclaveEgressLog
}

func (self *testEnclaveEgressFirewallSystem) Apply(ctx context.Context, script string) error {
	if strings.Contains(script, "\t\taccept\n") {
		self.log.add("table direct")
	} else {
		self.log.add("table closed")
	}
	return self.testEnclaveFirewallSystem.Apply(ctx, script)
}

// A plan over a fake tun and a firewall installed closed, with the agents' container admitted.
func newTestEnclaveEgressPlan(t *testing.T) (*EnclaveEgressPlan, *testEnclaveEgressTun, *testEnclaveEgressFirewallSystem, *EnclaveHostFirewall, *testEnclaveEgressLog) {
	t.Helper()
	log := &testEnclaveEgressLog{}
	system := &testEnclaveEgressFirewallSystem{log: log}
	firewall := NewEnclaveHostFirewall(&EnclaveHostFirewallArgs{System: system})
	if err := firewall.Install(context.Background(), &EnclaveFirewallPlan{TunInterface: "ur-ur", Mode: EnclaveEgressNone}); err != nil {
		t.Fatal(err)
	}
	if err := firewall.AdmitContainer(context.Background(), testEnclaveFirewallContainers()[0]); err != nil {
		t.Fatal(err)
	}
	tun := &testEnclaveEgressTun{log: log}
	plan, err := NewEnclaveEgressPlan(&EnclaveEgressPlanArgs{Tun: tun, Firewall: firewall})
	if err != nil {
		t.Fatal(err)
	}
	log.take()
	return plan, tun, system, firewall, log
}

// Each mode's routes and rules on a fake tun and a fake nft: auto and exits the default routes through the tun and the
// host closed; none no default route and the host closed; direct the tun's default routes off and the host open; each
// closing before it opens; and web fetch's route the mode in force (§11.8, IC-8).
func TestEnclaveEgressModes(t *testing.T) {
	plan, tun, _, firewall, log := newTestEnclaveEgressPlan(t)
	exitId := NewId()
	for _, c := range []struct {
		state  *EnclaveEgressState
		events []string
		on     bool
	}{
		{state: &EnclaveEgressState{Mode: EnclaveEgressAuto}, events: []string{"table closed", "tun on"}, on: true},
		{state: &EnclaveEgressState{Mode: EnclaveEgressDirect}, events: []string{"tun off", "table direct"}, on: false},
		{state: &EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "sidecar:" + hex.EncodeToString(exitId.Bytes())}, events: []string{"table closed", "tun on"}, on: true},
		{state: &EnclaveEgressState{Mode: EnclaveEgressNone}, events: []string{"table closed", "tun off"}, on: false},
	} {
		if err := plan.Apply(context.Background(), c.state); err != nil {
			t.Fatalf("%s: %v", c.state.Mode, err)
		}
		if events := log.take(); !slices.Equal(events, c.events) {
			t.Errorf("%s: %v, want %v", c.state.Mode, events, c.events)
		}
		if tun.isOn() != c.on {
			t.Errorf("%s: the tun's default routes are on: %t", c.state.Mode, tun.isOn())
		}
		installed, err := firewall.Installed()
		if err != nil || installed.Mode != c.state.Mode || len(installed.Containers) != 1 {
			t.Errorf("%s: the table installed: %+v, %v", c.state.Mode, installed, err)
		}
		route, err := plan.EnclaveEgressRoute()
		if err != nil || string(route.Mode) != string(c.state.Mode) || route.Exit != c.state.Exit {
			t.Errorf("%s: web fetch's route: %+v, %v", c.state.Mode, route, err)
		}
	}

	// the mode from the config's spec for the enclave's tags and the sponsor's file, never from anywhere else
	enclaveId := NewEnclaveId()
	incarnationId := NewId()
	exitTag := NewId()
	keyBytes := sha256.Sum256([]byte("synthetic effect key"))
	direct := &EnclaveSettingsFile{Egress: string(EnclaveEgressDirect), EgressOffEffectKey: hex.EncodeToString(keyBytes[:])}
	for name, c := range map[string]struct {
		specs []*BridgeLedgerEgress
		file  *EnclaveSettingsFile
		want  EnclaveEgressState
	}{
		"nothing set":                      {want: EnclaveEgressState{Mode: EnclaveEgressAuto}},
		"the enclave's":                    {specs: []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"the network's":                    {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitTagId: exitTag.Bytes()}}, want: EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "tag:" + hex.EncodeToString(exitTag.Bytes())}},
		"another's":                        {specs: []*BridgeLedgerEgress{{Subject: NewId(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, want: EnclaveEgressState{Mode: EnclaveEgressAuto}},
		"the network's over the enclave's": {specs: []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{exitId}}, {Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"its own row":                      {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}, {Subject: incarnationId, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{exitId}}}, want: EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "sidecar:" + hex.EncodeToString(exitId.Bytes())}},
		"direct":                           {specs: []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, file: direct, want: EnclaveEgressState{Mode: EnclaveEgressDirect}},
		"direct required":                  {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitTagId: exitTag.Bytes(), RequireDefaultEgress: true}}, file: direct, want: EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "tag:" + hex.EncodeToString(exitTag.Bytes()), RequireDefaultEgress: true}},
		"none in the file":                 {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitTagId: exitTag.Bytes()}}, file: &EnclaveSettingsFile{Egress: string(EnclaveEgressNone)}, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"none in the file, no row":         {file: &EnclaveSettingsFile{Egress: string(EnclaveEgressNone)}, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"exits in the file, no row":        {file: &EnclaveSettingsFile{Egress: "tag:exit"}, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		// what goes before the sponsor's own choice holds the enclave whatever its sponsor's direct says, each of the two rows
		"direct under the network's exits":        {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitTagId: exitTag.Bytes()}}, file: direct, want: EnclaveEgressState{Mode: EnclaveEgressDirect}},
		"direct under the network's none":         {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, file: direct, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"direct under exits that do not read yet": {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS}}, file: direct, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"direct under its own row's none":         {specs: []*BridgeLedgerEgress{{Subject: incarnationId, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, file: direct, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"direct, its own row before the network's none": {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}, {Subject: incarnationId, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{exitId}}}, file: direct,
			want: EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "sidecar:" + hex.EncodeToString(exitId.Bytes())}},
		"direct, its own row before the network's requirement": {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitTagId: exitTag.Bytes(), RequireDefaultEgress: true}, {Subject: incarnationId, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{exitId}}}, file: direct,
			want: EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "sidecar:" + hex.EncodeToString(exitId.Bytes()), RequireDefaultEgress: true}},
		"direct unkeyed":             {file: &EnclaveSettingsFile{Egress: string(EnclaveEgressDirect), EgressOffEffectKey: "not a key"}, want: EnclaveEgressState{Mode: EnclaveEgressAuto}},
		"made with auto":             {file: &EnclaveSettingsFile{Egress: string(EnclaveEgressAuto)}, want: EnclaveEgressState{Mode: EnclaveEgressAuto}},
		"a row over the file's none": {specs: []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{exitId}}}, file: &EnclaveSettingsFile{Egress: string(EnclaveEgressNone)}, want: EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "sidecar:" + hex.EncodeToString(exitId.Bytes())}},
	} {
		state := enclaveEgressStateIn(c.specs, enclaveId, incarnationId, c.file)
		if *state != c.want {
			t.Errorf("%s: %+v, want %+v", name, state, c.want)
		}
	}
}

// A mode the daemon cannot apply leaves no default route and the table dropping: a mode no reader knows, exits that
// name no exit, direct where default egress is required, a tun that fails, a table that does not read back; then web
// fetch has no route, and every fetch is refused.
func TestEnclaveEgressFailsClosed(t *testing.T) {
	for name, c := range map[string]struct {
		state *EnclaveEgressState
		fault func(tun *testEnclaveEgressTun, system *testEnclaveEgressFirewallSystem)
	}{
		"an unknown mode":    {state: &EnclaveEgressState{Mode: "open"}},
		"no state":           {},
		"exits with no exit": {state: &EnclaveEgressState{Mode: EnclaveEgressExits}},
		"direct, required":   {state: &EnclaveEgressState{Mode: EnclaveEgressDirect, RequireDefaultEgress: true}},
		"a tun that fails": {state: &EnclaveEgressState{Mode: EnclaveEgressAuto}, fault: func(tun *testEnclaveEgressTun, system *testEnclaveEgressFirewallSystem) {
			tun.fail = errors.New("rtnetlink: operation not permitted")
		}},
		"a table that does not read back": {state: &EnclaveEgressState{Mode: EnclaveEgressDirect}, fault: func(tun *testEnclaveEgressTun, system *testEnclaveEgressFirewallSystem) {
			system.lie = func(listing string) string { return strings.Replace(listing, "\t\taccept\n", "", 1) }
		}},
	} {
		plan, tun, system, firewall, _ := newTestEnclaveEgressPlan(t)
		if err := plan.Apply(context.Background(), &EnclaveEgressState{Mode: EnclaveEgressAuto}); err != nil {
			t.Fatal(err)
		}
		if c.fault != nil {
			c.fault(tun, system)
		}
		if err := plan.Apply(context.Background(), c.state); !errors.Is(err, ErrEnclaveEgressNotApplied) {
			t.Errorf("%s: %v", name, err)
		}
		if tun.isOn() {
			t.Errorf("%s: a default route stays through the tun", name)
		}
		if installed, err := firewall.Installed(); err == nil && installed.Mode != EnclaveEgressNone {
			t.Errorf("%s: the table stays %s", name, installed.Mode)
		}
		if last := system.scripts[len(system.scripts)-1]; strings.Contains(last, "\t\taccept\n") {
			t.Errorf("%s: the last table applied opens the host", name)
		}
		if _, err := plan.EnclaveEgressRoute(); !errors.Is(err, ErrEnclaveEgressNotApplied) {
			t.Errorf("%s: web fetch has a route: %v", name, err)
		}
	}
	if _, err := NewEnclaveEgressPlan(&EnclaveEgressPlanArgs{}); !errors.Is(err, ErrEnclaveEgressNotApplied) {
		t.Errorf("a plan with no tun or firewall: %v", err)
	}
}

// The sponsor's device's world: a gate that runs an approved use's effect under its effect key, a filer of specs and
// egress filings, and an in-memory settings file with compare-and-set versions.
type testEnclaveEgressWorld struct {
	stateLock sync.Mutex
	specs     []*BridgeLedgerEgress
	exits     *BridgeEgressExits
	filed     []*BridgeEgressRequest
	actions   []*SidecarAction
	lookups   map[SidecarActionKind]SidecarEffectLookup
	effectKey []byte
	pending   bool
	file      *EnclaveSettingsFile
	version   uint64
	// a write by another device lands between the next read and its write
	raceNext bool
	// what the next filings answer, nil for filed
	fileErr error
	// runs once a statement was filed, and once before the next write, whose error it answers; each under the lock
	afterFiled  func()
	beforeWrite func() error
}

func (self *testEnclaveEgressWorld) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	self.stateLock.Lock()
	self.actions = append(self.actions, action)
	pending := self.pending
	self.stateLock.Unlock()
	if pending {
		return &ApprovalPendingError{ApprovalId: NewId()}
	}
	_, err := action.Effect.Run(ctx, self.effectKey)
	return err
}

func (self *testEnclaveEgressWorld) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.lookups == nil {
		self.lookups = map[SidecarActionKind]SidecarEffectLookup{}
	}
	self.lookups[kind] = lookup
	return func() {}
}

func (self *testEnclaveEgressWorld) SetEgress(ctx context.Context, origin *BridgeFileOrigin, request *BridgeEgressRequest) (*BridgeFiling, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.fileErr != nil {
		return nil, self.fileErr
	}
	copied := *request
	self.filed = append(self.filed, &copied)
	if self.afterFiled != nil {
		self.afterFiled()
	}
	return &BridgeFiling{}, nil
}

func (self *testEnclaveEgressWorld) EgressSpecs(ctx context.Context) ([]*BridgeLedgerEgress, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.specs), nil
}

func (self *testEnclaveEgressWorld) EgressExits(ctx context.Context, sidecarId Id) (*BridgeEgressExits, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.exits == nil {
		return &BridgeEgressExits{}, nil
	}
	return self.exits, nil
}

func (self *testEnclaveEgressWorld) Read(ctx context.Context, enclaveId Id) (*EnclaveSettingsRead, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	read := &EnclaveSettingsRead{EnclaveId: enclaveId, Version: self.version, base: self.version}
	if self.file != nil {
		copied := *self.file
		read.File = &copied
	}
	if self.raceNext {
		self.raceNext = false
		self.version += 1
	}
	return read, nil
}

func (self *testEnclaveEgressWorld) Write(ctx context.Context, read *EnclaveSettingsRead, file *EnclaveSettingsFile) (*EnclaveSettingsRead, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if before := self.beforeWrite; before != nil {
		self.beforeWrite = nil
		if err := before(); err != nil {
			return nil, err
		}
	}
	if read.base != self.version {
		return nil, ErrEnclaveSettingsConflict
	}
	copied := *file
	self.file = &copied
	self.version += 1
	return &EnclaveSettingsRead{EnclaveId: read.EnclaveId, File: &copied, Version: self.version, base: self.version}, nil
}

func newTestEnclaveEgress(t *testing.T, world *testEnclaveEgressWorld) *EnclaveEgress {
	t.Helper()
	egress, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: world, Filer: world, Settings: world})
	if err != nil {
		t.Fatal(err)
	}
	egress.Register()
	return egress
}

// The default at create: the network's mode for tag:enclave where a policy sets one, else auto (Q-ENC-2); a network
// that requires default egress for tag:enclave holds it on, so direct is refused before anything is filed (owner
// decision 607).
func TestEnclaveEgressDefaultAtCreate(t *testing.T) {
	exitTag := NewId()
	enclaveId := NewEnclaveId()
	for name, c := range map[string]struct {
		specs []*BridgeLedgerEgress
		want  EnclaveEgressState
	}{
		"no policy":         {want: EnclaveEgressState{Mode: EnclaveEgressAuto}},
		"another subject's": {specs: []*BridgeLedgerEgress{{Subject: NewId(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, want: EnclaveEgressState{Mode: EnclaveEgressAuto}},
		"none for enclaves": {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}, want: EnclaveEgressState{Mode: EnclaveEgressNone}},
		"exits, required": {specs: []*BridgeLedgerEgress{{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitTagId: exitTag.Bytes(), RequireDefaultEgress: true}},
			want: EnclaveEgressState{Mode: EnclaveEgressExits, Exit: "tag:" + hex.EncodeToString(exitTag.Bytes()), RequireDefaultEgress: true}},
	} {
		world := &testEnclaveEgressWorld{specs: c.specs, file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents"}}
		egress := newTestEnclaveEgress(t, world)
		state, err := egress.DefaultAtCreate(context.Background())
		if err != nil || *state != c.want {
			t.Errorf("%s: %+v, %v", name, state, err)
		}
		err = egress.Direct(context.Background(), &EnclaveEgressDirectRequest{EnclaveId: enclaveId, IncarnationId: NewId(), Incarnation: 1})
		// The synthetic guest has no verified input report for leaving none.
		refused := c.want.RequireDefaultEgress || c.want.Mode == EnclaveEgressNone
		if refused != errors.Is(err, ErrEnclaveEgressRefused) || (refused && len(world.actions) != 0) {
			t.Errorf("%s: direct refused %t: %v, %d actions", name, refused, err, len(world.actions))
		}
	}
}

// direct is kind 20 alone: filed through the gate at version 5, its subject the running incarnation and its enclave's
// fields; its effect a version of enclaves/<id>.json naming the use's effect key, once per key even where another
// device's write came between; its lookup done for that key and uncertain for any other; the incarnation applying it
// from the file; and a move back off it clearing the file before the BridgeEgress is filed (§11.8, §16.3).
func TestEnclaveEgressDirectKind20(t *testing.T) {
	enclaveId := NewEnclaveId()
	incarnationId := NewId()
	keyBytes := sha256.Sum256([]byte("synthetic effect key"))
	world := &testEnclaveEgressWorld{
		effectKey: keyBytes[:], raceNext: true,
		file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents", Egress: string(EnclaveEgressAuto)},
	}
	egress := newTestEnclaveEgress(t, world)
	if err := egress.Direct(context.Background(), &EnclaveEgressDirectRequest{
		EnclaveId: enclaveId, IncarnationId: incarnationId, Incarnation: 3, Name: "builder", Shape: "cpu-2",
		Provider: "cathedral", Label: "none", PricePerHour: 24_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	if len(world.actions) != 1 {
		t.Fatalf("%d actions", len(world.actions))
	}
	action := world.actions[0]
	stored, err := ParseStoredCanonicalAction(action.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	if action.Kind != SidecarActionEnclaveEgressDirect || stored.Action.GetVersion() != canonicalActionVersionCompute ||
		!bytes.Equal(stored.Action.GetSubject(), incarnationId.Bytes()) || !bytes.Equal(stored.Action.GetEnclave().GetEnclaveId(), enclaveId.Bytes()) ||
		stored.Action.GetEnclave().GetIncarnation() != 3 || stored.Action.GetEnclave().GetProvider() != "cathedral" {
		t.Errorf("the action: %v", stored.Action)
	}
	if world.file.Egress != string(EnclaveEgressDirect) || world.file.EgressOffEffectKey != hex.EncodeToString(keyBytes[:]) {
		t.Fatalf("the file: %+v", world.file)
	}
	// a second run of the use finds its effect
	if ref, err := action.Effect.Run(context.Background(), keyBytes[:]); err != nil || string(ref) != hex.EncodeToString(keyBytes[:]) {
		t.Errorf("a second run: %q, %v", ref, err)
	}
	lookup := world.lookups[SidecarActionEnclaveEgressDirect]
	if outcome, err := lookup(context.Background(), action.Canonical, keyBytes[:]); err != nil || outcome.State != ApprovalOutcomeDone {
		t.Errorf("the lookup of the key: %+v, %v", outcome, err)
	}
	standing := action.Effect.(SidecarEndedEffect)
	if standing.Ended(context.Background(), []byte(hex.EncodeToString(keyBytes[:])), time.Time{}) {
		t.Error("the direct in force has ended")
	}
	otherKey := sha256.Sum256([]byte("another use"))
	if outcome, err := lookup(context.Background(), action.Canonical, otherKey[:]); err != nil || outcome.State != ApprovalOutcomeUncertain {
		t.Errorf("the lookup of another key: %+v, %v", outcome, err)
	}
	// the incarnation applies it from the file, whatever the config's spec
	spec := &BridgeLedgerEgress{Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}
	if state := EnclaveEgressStateOf(spec, world.file); state.Mode != EnclaveEgressDirect {
		t.Errorf("the incarnation reads %s", state.Mode)
	}
	plan, tun, _, _, _ := newTestEnclaveEgressPlan(t)
	if err := plan.Apply(context.Background(), EnclaveEgressStateOf(spec, world.file)); err != nil || tun.isOn() {
		t.Errorf("the incarnation's application: %v, routes on %t", err, tun.isOn())
	}

	// a move back off direct clears the file first, then files the BridgeEgress for the enclave's tag
	filing, err := egress.Set(context.Background(), &BridgeFileOrigin{}, &EnclaveEgressRequest{EnclaveId: enclaveId, Mode: EnclaveEgressNone})
	if err != nil || filing == nil {
		t.Fatalf("set none: %v", err)
	}
	if world.file.Egress != string(EnclaveEgressNone) || world.file.EgressOffEffectKey != "" {
		t.Errorf("the file after a move off direct: %+v", world.file)
	}
	// direct asked again is a new act, so the first one's approval does not answer for it
	if !standing.Ended(context.Background(), []byte(hex.EncodeToString(keyBytes[:])), time.Time{}) {
		t.Error("a direct its sponsor moved off still stands")
	}
	if len(world.filed) != 1 || world.filed[0].Subject != EnclaveIdTagAtom(enclaveId) || world.filed[0].Mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE {
		t.Errorf("the filing: %+v", world.filed)
	}
	if _, err := egress.Set(context.Background(), &BridgeFileOrigin{}, &EnclaveEgressRequest{EnclaveId: enclaveId, Mode: EnclaveEgressDirect}); !errors.Is(err, ErrEnclaveEgressRefused) {
		t.Errorf("direct through Set: %v", err)
	}
	// a pending approval files nothing yet
	pending := &testEnclaveEgressWorld{pending: true, file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents"}}
	var pendingErr *ApprovalPendingError
	if err := newTestEnclaveEgress(t, pending).Direct(context.Background(), &EnclaveEgressDirectRequest{EnclaveId: enclaveId, IncarnationId: incarnationId, Incarnation: 1}); !errors.As(err, &pendingErr) ||
		pending.file.Egress == string(EnclaveEgressDirect) {
		t.Errorf("a pending direct: %v", err)
	}
}

// A filer that a person's approval did not reach.
type testEnclaveEgressRefusing struct{ *testEnclaveEgressWorld }

func (self *testEnclaveEgressRefusing) SetEgress(context.Context, *BridgeFileOrigin, *BridgeEgressRequest) (*BridgeFiling, error) {
	return nil, &ApprovalPendingError{ApprovalId: NewId()}
}

// An enclave made with no internet has it in its file alone, since the config holds no row for auto: it stays none until
// a wider mode was filed, and the file takes that mode only then.
func TestEnclaveEgressLeavesTheFilesNoneOnceFiled(t *testing.T) {
	enclaveId := NewEnclaveId()
	world := &testEnclaveEgressWorld{file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents", Egress: string(EnclaveEgressNone)}}
	request := &EnclaveEgressRequest{EnclaveId: enclaveId, Mode: EnclaveEgressAuto, TookTainted: true}
	refusing, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: world, Filer: &testEnclaveEgressRefusing{testEnclaveEgressWorld: world}, Settings: world})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := refusing.Set(t.Context(), &BridgeFileOrigin{}, request); err == nil || world.file.Egress != string(EnclaveEgressNone) {
		t.Fatalf("before it was approved the file says %q (%v)", world.file.Egress, err)
	}
	world.raceNext = false
	if _, err := newTestEnclaveEgress(t, world).Set(t.Context(), &BridgeFileOrigin{}, request); err != nil {
		t.Fatal(err)
	}
	if world.file.Egress != string(EnclaveEgressAuto) || len(world.filed) != 1 || !world.filed[0].TookTainted {
		t.Fatalf("the file says %q after %+v", world.file.Egress, world.filed)
	}
}

// An enclave made with none is held there by its settings file, since the config has no row for it (§11.8): it opens to
// auto only as the file takes a mode that was filed, so a filing still pending, or a file that does not take the mode,
// leaves it closed, and a direct approved meanwhile stands. Each mode filed is the file's, whatever came between.
func TestEnclaveEgressFileHoldsTheFiledMode(t *testing.T) {
	enclaveId := NewEnclaveId()
	keyBytes := sha256.Sum256([]byte("synthetic effect key"))
	newWorld := func(egress string) *testEnclaveEgressWorld {
		return &testEnclaveEgressWorld{file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents", Egress: egress}}
	}
	set := func(world *testEnclaveEgressWorld, mode EnclaveEgressMode) error {
		_, err := newTestEnclaveEgress(t, world).Set(t.Context(), &BridgeFileOrigin{}, &EnclaveEgressRequest{EnclaveId: enclaveId, Mode: mode})
		return err
	}
	check := func(when string, world *testEnclaveEgressWorld, want EnclaveEgressMode) {
		t.Helper()
		if state := EnclaveEgressStateOf(nil, world.file); state.Mode != want {
			t.Fatalf("%s the enclave reads %s, want %s", when, state.Mode, want)
		}
	}

	world := newWorld(string(EnclaveEgressNone))
	check("as made with none", world, EnclaveEgressNone)
	world.fileErr = &ApprovalPendingError{ApprovalId: NewId()}
	if pendingErr := (*ApprovalPendingError)(nil); !errors.As(set(world, EnclaveEgressAuto), &pendingErr) {
		t.Fatal("a pending filing was answered as filed")
	}
	check("while its filing pends", world, EnclaveEgressNone)
	world.fileErr = nil
	world.beforeWrite = func() error {
		world.version += 1
		return ErrEnclaveSettingsConflict
	}
	if err := set(world, EnclaveEgressAuto); err != nil {
		t.Fatal(err)
	}
	check("once auto was filed, another device's write between", world, EnclaveEgressAuto)
	if err := set(world, EnclaveEgressNone); err != nil {
		t.Fatal(err)
	}
	check("once none was filed", world, EnclaveEgressNone)

	refused := newWorld(string(EnclaveEgressNone))
	refused.beforeWrite = func() error { return ErrEnclaveSettingsWriter }
	if err := set(refused, EnclaveEgressAuto); !errors.Is(err, ErrEnclaveEgressNotRecorded) || !errors.Is(err, ErrEnclaveSettingsWriter) {
		t.Fatalf("a file that took no mode: %v", err)
	}
	check("where its file took no mode", refused, EnclaveEgressNone)

	direct := newWorld(string(EnclaveEgressNone))
	direct.afterFiled = func() {
		direct.file.Egress, direct.file.EgressOffEffectKey = string(EnclaveEgressDirect), hex.EncodeToString(keyBytes[:])
	}
	if err := set(direct, EnclaveEgressAuto); err != nil {
		t.Fatal(err)
	}
	check("where a direct was approved meanwhile", direct, EnclaveEgressDirect)

	// off direct: closed in the file before the statement of none is filed, and only as far as auto for any other
	for _, mode := range []EnclaveEgressMode{EnclaveEgressNone, EnclaveEgressAuto} {
		off := newWorld(string(EnclaveEgressDirect))
		off.file.EgressOffEffectKey = hex.EncodeToString(keyBytes[:])
		off.fileErr = &ApprovalPendingError{ApprovalId: NewId()}
		if err := set(off, mode); err == nil {
			t.Fatal("a pending filing was answered as filed")
		}
		check("off direct while "+string(mode)+" pends", off, mode)
	}
}

// Leaving none after tainted input files field 49 (§7.10, §16.3), and only then: not from another mode, not into none;
// the action is version 5's and every parser takes it; the requirement never rides with it.
func TestEnclaveEgressTookTainted(t *testing.T) {
	enclaveId := NewEnclaveId()
	for name, c := range map[string]struct {
		current bridge.BridgeEgressMode
		mode    EnclaveEgressMode
		want    bool
	}{
		"none to auto":  {current: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, mode: EnclaveEgressAuto, want: true},
		"auto to none":  {current: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, mode: EnclaveEgressNone, want: false},
		"exits to auto": {current: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, mode: EnclaveEgressAuto, want: false},
		"none to none":  {current: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, mode: EnclaveEgressNone, want: false},
	} {
		spec := &BridgeLedgerEgress{Subject: EnclaveIdTagAtom(enclaveId), Mode: c.current}
		if c.current == bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS {
			spec.ExitSidecarIds = []Id{NewId()}
		}
		world := &testEnclaveEgressWorld{specs: []*BridgeLedgerEgress{spec}, file: &EnclaveSettingsFile{Version: 1, EnclaveId: enclaveId, Role: "agents"}}
		if _, err := newTestEnclaveEgress(t, world).Set(context.Background(), &BridgeFileOrigin{}, &EnclaveEgressRequest{EnclaveId: enclaveId, Mode: c.mode, TookTainted: true}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if world.filed[0].TookTainted != c.want {
			t.Errorf("%s: field 49 %t", name, world.filed[0].TookTainted)
		}
	}
	request := &BridgeEgressRequest{Subject: EnclaveIdTagAtom(enclaveId), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, TookTainted: true}
	stored, err := bridgeEgressAction(request)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseStoredCanonicalAction(stored.Bytes)
	if err != nil || parsed.Action.GetVersion() != canonicalActionVersionCompute || !parsed.Action.GetTookTainted() {
		t.Errorf("field 49's action: %v, %v", parsed, err)
	}
	plain, err := bridgeEgressAction(&BridgeEgressRequest{Subject: request.Subject, Mode: request.Mode})
	if err != nil || plain.Action.GetVersion() == canonicalActionVersionCompute || plain.Action.GetTookTainted() {
		t.Errorf("a plain egress change: %v", err)
	}
	for name, refused := range map[string]*BridgeEgressRequest{
		"with the requirement": {Subject: request.Subject, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitTagId: NewId(), RequireDefaultEgress: true, TookTainted: true},
		"into none":            {Subject: request.Subject, Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, TookTainted: true},
	} {
		if _, _, err := bridgeEgressStatement(refused, nil); !errors.Is(err, ErrBridgeFileRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The enclave subject's BridgeEgress is its sponsor's to file (§11.8): a config_signer device of the member whose
// admission claimed tag:enclave-<id> signs it, as an admin's device may; another member's device, the incarnation
// itself and a sponsor naming a tag no admission claimed are refused, and nothing before the enclaves feature.
func TestEnclaveEgressSponsorFiles(t *testing.T) {
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("egress enclave")
	incarnation := net.incarnation("egress incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	tag := EnclaveIdTagAtom(enclaveId)
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(tag, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, nil))
	_, otherDevice := net.consentedMember("another member")
	net.mustRefuse(otherDevice, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(tag, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil), ErrConfigAuthority)
	net.mustRefuse(incarnation, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(tag, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil), ErrConfigAuthority)
	net.mustRefuse(net.sponsorDevice, bridge.SignedType_SIGNED_BRIDGE_EGRESS,
		net.bridgeEgress(EnclaveIdTagAtom(testConfigId("never admitted")), bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, nil), ErrConfigAuthority)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(tag, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, nil))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(tag, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, nil))
	rows, err := net.log.State().BridgeRows()
	if err != nil {
		t.Fatal(err)
	}
	if mode := BridgeRowsEgressMode(rows, tag); mode != bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE {
		t.Errorf("the enclave's tag's mode: %s", mode)
	}
}

// QD-1704, on a signed log whose policy names neither tag: a running enclave leaves as the sponsor's row for its own tag
// says, then as the network's for tag:enclave does, and by itself once both are gone. Another enclave of the same
// sponsor takes the network's row alone.
func TestEnclaveEgressRowsReachItsIncarnation(t *testing.T) {
	auto, none := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	net := newTestEnclaveNet(t)
	enclaveId := testConfigId("egress enclave")
	incarnation, other := net.incarnation("egress incarnation"), net.incarnation("another incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(incarnation, net.member, enclaveId))
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(other, net.member, testConfigId("another enclave")))
	own, network := EnclaveIdTagAtom(enclaveId), EnclaveTagAtom()
	for _, step := range []struct {
		signer  testConfigDevice
		subject Id
		mode    bridge.BridgeEgressMode
		// the modes the two enclaves then leave by
		want, others bridge.BridgeEgressMode
	}{
		{signer: net.sponsorDevice, subject: own, mode: none, want: none, others: auto},
		{signer: net.sponsorDevice, subject: own, mode: auto, want: auto, others: auto},
		{signer: net.owner, subject: network, mode: none, want: none, others: none},
		{signer: net.owner, subject: network, mode: auto, want: auto, others: auto},
	} {
		net.mustPost(step.signer, bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(step.subject, step.mode, nil))
		acl, err := net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		if mode := acl.EgressMode(AclSidecarSubject(incarnation.sidecarId)); mode != step.want {
			t.Errorf("%s for %s: the enclave leaves by %s, want %s", step.mode, step.subject, mode, step.want)
		}
		if mode := acl.EgressMode(AclSidecarSubject(other.sidecarId)); mode != step.others {
			t.Errorf("%s for %s: the other enclave leaves by %s, want %s", step.mode, step.subject, mode, step.others)
		}
		specs := []*BridgeLedgerEgress{{Subject: step.subject, Mode: step.mode}}
		if spec := bridgeEgressSpecOf(specs, acl, incarnation.sidecarId); spec != specs[0] {
			t.Errorf("%s for %s: the compile takes %+v", step.mode, step.subject, spec)
		}
	}
}

// QD-1704: an enclave holds tag:enclave and its own tag, and the network's row for the first goes before the sponsor's
// for the second whichever atom sorts first, for the mode and for the exits the bridge compile takes; the sidecar's own
// row goes before both, and the sponsor's applies where the network has none.
func TestAclEgressModeTakesTheNetworksEnclaveRowFirst(t *testing.T) {
	exits, none := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	// one enclave whose tag's atom sorts before tag:enclave's, and one whose sorts after
	enclaveIds := map[bool]Id{}
	for len(enclaveIds) < 2 {
		enclaveId := NewId()
		enclaveIds[EnclaveIdTagAtom(enclaveId).Cmp(EnclaveTagAtom()) < 0] = enclaveId
	}
	for first, enclaveId := range enclaveIds {
		fixture := newAclTestFixture()
		owner := fixture.member(bridge.MemberRole_MEMBER_ROLE_OWNER)
		networkTag, ownTag := EnclaveTagAtom(), EnclaveIdTagAtom(enclaveId)
		for _, atom := range []Id{networkTag, ownTag} {
			fixture.rows.Atoms = append(fixture.rows.Atoms, &protocol.AclAtom{Atom: atom.Bytes(), TagOwnerMemberIds: [][]byte{owner.Bytes()}})
		}
		room := fixture.agent(owner, networkTag, ownTag)
		// the three rows, then the first two removed in order, as auto removes a subject's row
		networkExit, sponsorExit, ownExit := NewId(), NewId(), NewId()
		specs := []*BridgeLedgerEgress{
			{Subject: room, Mode: exits, ExitSidecarIds: []Id{ownExit}},
			{Subject: networkTag, Mode: none, ExitSidecarIds: []Id{networkExit}},
			{Subject: ownTag, Mode: exits, ExitSidecarIds: []Id{sponsorExit}},
		}
		for i, want := range []bridge.BridgeEgressMode{exits, none, exits} {
			data := []byte(nil)
			var err error
			for _, spec := range specs[i:] {
				if data, err = bridgeRowsWithEgress(data, spec.Subject, spec.Mode); err != nil {
					t.Fatal(err)
				}
			}
			fixture.rows.Bridge = data
			state := fixture.state(t)
			if mode := state.EgressMode(AclSidecarSubject(room)); mode != want {
				t.Errorf("the enclave's tag first %t, %d rows removed: %s, want %s", first, i, mode, want)
			}
			// the ledger lists its specs in subject order
			held := slices.Clone(specs[i:])
			slices.SortFunc(held, func(a, b *BridgeLedgerEgress) int { return a.Subject.Cmp(b.Subject) })
			if spec := bridgeEgressSpecOf(held, state, room); spec != specs[i] {
				t.Errorf("the enclave's tag first %t, %d rows removed: the compile takes %+v", first, i, spec)
			}
			if spec := enclaveEgressSpecOf(held, enclaveId, room); spec != specs[i] {
				t.Errorf("the enclave's tag first %t, %d rows removed: the enclave's daemon takes %+v", first, i, spec)
			}
		}
	}
}
