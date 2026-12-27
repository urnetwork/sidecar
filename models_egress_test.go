//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Existing settings keep their defaults and each explicit provider takes its own choice.
func TestModelEgressGolden(t *testing.T) {
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	raw := json.RawMessage(`{"egress":{"default":"auto:us","engy":"exit:studio","chatgpt":"device","grok":"enclave:My enclave"}}`)
	key, warnings, err := ParseHarnessModelsKey(raw, true, settings, infer)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("models egress parse: %v (%v)", err, warnings)
	}
	if key.ModelEgressFor("engy", false) != "exit:studio" || key.ModelEgressFor("grok", true) != "enclave:My enclave" ||
		key.ModelEgressFor("chutes", false) != "auto:us" || key.ModelEgressFor("chatgpt", true) != ModelEgressDevice ||
		key.ModelEgressFor(computeLocalProvider, false) != "" {
		t.Fatalf("unexpected egress choices: %v", key.Egress)
	}

	cloned := key.Clone()
	delete(cloned.Egress, "engy")
	if key.ModelEgressFor("engy", false) != "exit:studio" {
		t.Fatal("editing the clone changed the read key")
	}
	again, _, err := ParseHarnessModelsKey(harnessModelsKeyJson(key), true, settings, infer)
	if err != nil || !maps.Equal(again.Egress, key.Egress) {
		t.Fatalf("egress round trip: %+v, %v", again, err)
	}

	defaults := &HarnessModelsKey{}
	if defaults.ModelEgressFor("engy", false) != ModelEgressAuto || defaults.ModelEgressFor("chatgpt", true) != ModelEgressDevice ||
		defaults.modelEgressOverride("engy") != "" || defaults.ModelEgressFor(computeLocalProvider, false) != "" {
		t.Fatal("default choices changed")
	}
}

// Invalid and duplicate values are refused under the normal versioned store's lenient read too.
func TestModelEgressUnknownValueCloses(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"egress":{"engy":"device"}}}`))
	for _, raw := range []string{
		`{"version":1,"models":{"egress":null}}`,
		`{"version":1,"models":{"egress":{"engy":null}}}`,
		`{"version":1,"models":{"egress":{"engy":"auto","engy":"device"}}}`,
		`{"version":1,"models":{"egress":{"Engy":"auto"}}}`,
		`{"version":1,"models":{"egress":{"engy":"later"}}}`,
		`{"version":1,"models":{"egress":{"engy":"exit:"}}}`,
		`{"version":1,"models":{"egress":{"engy":"auto:USA"}}}`,
		`{"version":1,"models":{"egress":{"engy":"exit:../other"}}}`,
	} {
		world.vault.put(world.phone, []byte(raw))
		read, err := ReadHarnessModelsKey(t.Context(), world.store, world.settings, world.infer)
		if err != nil || !read.Unreadable || read.Gap != MemberHarnessConfigGapUnreadable {
			t.Errorf("egress read for %s: %+v, %v", raw, read, err)
		}
		if err == nil && NewComputeModelGate(nil, read, world.infer).Allows("engy-glm-5.2-off", ComputeLabelNone) == nil {
			t.Errorf("remote model admitted after malformed config %s", raw)
		}
	}
}

// The existing person-confirmed writer persists one provider and keeps other devices' policy and bytes.
func TestModelEgressWritesOnlyFromConfirmedDevice(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	original := `{"version":1,"models":{"egress":{"engy" : "device","chutes" : "auto:ca"},"future" : 1.00}}`
	world.vault.put(world.phone, []byte(original))
	change := func(key *HarnessModelsKey) error {
		key.Egress["engy"] = "exit:studio"
		return nil
	}
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		_, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, &MemberHarnessConfigUpdateArgs{Origin: origin}, change)
		if !errors.Is(err, ErrHarnessConfigRefused) {
			t.Fatalf("origin %v wrote egress: %v", origin, err)
		}
	}
	if world.vault.writeCount != 0 {
		t.Fatal("an unconfirmed egress write reached the vault")
	}
	written, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, change)
	if err != nil || written.Egress["engy"] != "exit:studio" {
		t.Fatalf("confirmed write: %+v, %v", written, err)
	}
	if got, want := string(world.vault.versions[len(world.vault.versions)-1].data), strings.Replace(original, `"device"`, `"exit:studio"`, 1); got != want {
		t.Fatalf("vault bytes %s, want %s", got, want)
	}
	read, err := ReadHarnessModelsKey(t.Context(), world.storeOf(t, world.laptop), world.settings, world.infer)
	if err != nil || read.Unreadable || !maps.Equal(read.Key.Egress, written.Egress) {
		t.Fatalf("laptop egress: %+v, %v", read, err)
	}
}

// A Team restriction applies to an override before any provider receives a call.
func TestModelEgressRefusesForbiddenProviderRoute(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.key.read.Key.Egress = map[string]ModelEgress{"engy": ModelEgressDevice}
		world.block.network.Egress = AclComputeModelEgressAuto
	})
	refusal := testInferCheckRefusedBy(t, world, "engy-glm-5.2-off", inferRefusedRuleModelEgress)
	if !strings.Contains(refusal.Message, "does not allow") {
		t.Fatalf("egress refusal: %+v", refusal)
	}
	world.block.network.Egress = ""
	if err := world.infer(t, testInferRequest("chutes-qwen3.8-27b-tee-high", "")); err != nil {
		t.Fatalf("an unrelated provider was refused: %v", err)
	}
	if err := world.infer(t, testInferRequest("local-gemma-4-e4b-off", "")); err != nil {
		t.Fatalf("the local model was refused: %v", err)
	}
	if world.dispatched() != 2 {
		t.Fatalf("only unrelated remote and local calls should dispatch: %d", world.dispatched())
	}
}

// An ordinary call rechecks the provider's route after the person answers its disclosure.
func TestModelEgressRecheckedAfterDisclosure(t *testing.T) {
	const name = "engy-glm-5.2-off"
	for _, provider := range []string{"engy", "chutes"} {
		request := testInferRunRequest(name, NewId())
		world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
			world.asker.attached[*request.RunId] = true
			world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
				world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Egress: map[string]ModelEgress{provider: ModelEgressDevice}}}
				world.acks.acknowledge(ask.DisclosureId, ask.DisclosureVersion)
				return true, nil
			}
		})
		err := world.infer(t, request)
		if asks := world.asker.asked(); len(asks) != 1 || asks[0].DisclosureId != "inference:engy" {
			t.Fatalf("%s: disclosure asks: %+v", provider, asks)
		}
		if provider == "engy" {
			refused := testInferErrorOf(t, err, InferErrorModelRefused)
			if refused.Reason != inferRefusedRuleModelEgress || world.dispatched() != 0 {
				t.Fatalf("%s: route changed during disclosure: %v, dispatches %d", provider, refused, world.dispatched())
			}
		} else if err != nil || world.dispatched() != 1 {
			t.Fatalf("%s: another provider's route changed: %v, dispatches %d", provider, err, world.dispatched())
		}
	}
}

// A device budget check that lands a setting before returning its admission result.
type testModelEgressBudget struct {
	InferBudgetGate
	change func()
}

// See InferBudgetGate.
func (self testModelEgressBudget) Admit(ctx context.Context, call *InferCall) error {
	self.change()
	return self.InferBudgetGate.Admit(ctx, call)
}

// An already acknowledged Direct call rechecks egress after budgets, also before allowing a replay through Check.
func TestModelEgressRecheckedBeforeAcknowledgedDirectDispatch(t *testing.T) {
	const name = "engy-glm-5.2-off"
	for _, entry := range []string{"infer", "check"} {
		world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
			world.acks.acknowledge("inference:engy", 2)
			world.sources.Budgets = testModelEgressBudget{InferBudgetGate: world.budgets, change: func() {
				world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Egress: map[string]ModelEgress{"engy": ModelEgressDevice}}}
			}}
		})
		request := testInferRunRequest(name, NewId())
		var events <-chan *InferEvent
		var err error
		if entry == "infer" {
			events, err = world.router.Infer(t.Context(), request)
		} else {
			err = world.router.Check(t.Context(), request)
		}
		refused := testInferErrorOf(t, err, InferErrorModelRefused)
		if refused.Reason != inferRefusedRuleModelEgress || refused.Model != name || events != nil || world.dispatched() != 0 {
			t.Fatalf("%s: Direct admission: %v, stream %t, dispatches %d", entry, refused, events != nil, world.dispatched())
		}
		if len(world.asker.asked()) != 0 || world.budgets.asked != 1 || len(world.policy.operations) != 1 {
			t.Fatalf("%s: Direct checks: %d disclosure asks, %d budget checks, %d remote-work checks",
				entry, len(world.asker.asked()), world.budgets.asked, len(world.policy.operations))
		}
	}
}

// A run marks read during which the person's setting changes.
type testModelEgressMarks struct {
	InferMarkSource
	change func()
}

// See InferMarkSource.
func (self testModelEgressMarks) RunMarks(ctx context.Context, runId Id) ([]string, error) {
	self.change()
	return self.InferMarkSource.RunMarks(ctx, runId)
}

// A TEE call rechecks after the last marks read, and ignores a new choice for a different provider.
func TestModelEgressRecheckedBeforeTeeDispatch(t *testing.T) {
	const name = "chutes-qwen3.8-27b-tee-high"
	for _, provider := range []string{"chutes", "engy"} {
		world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
			world.sources.Marks = testModelEgressMarks{InferMarkSource: world.marks, change: func() {
				world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Egress: map[string]ModelEgress{provider: ModelEgressDevice}}}
			}}
		})
		events, err := world.router.Infer(t.Context(), testInferRunRequest(name, NewId()))
		if provider == "chutes" {
			refused := testInferErrorOf(t, err, InferErrorModelRefused)
			if refused.Reason != inferRefusedRuleModelEgress || refused.Model != name || events != nil || world.dispatched() != 0 {
				t.Fatalf("%s: TEE admission: %v, stream %t, dispatches %d", provider, refused, events != nil, world.dispatched())
			}
		} else {
			if err != nil {
				t.Fatalf("%s: %v", provider, err)
			}
			all := testInferDrain(t, events)
			if len(all) == 0 || all[len(all)-1].Kind != InferEventEnd || len(world.tee.called()) != 1 || world.dispatched() != 1 {
				t.Fatalf("%s: unrelated egress change: %+v, dispatches %d", provider, all, world.dispatched())
			}
		}
		if world.budgets.asked != 1 || len(world.policy.operations) != 1 {
			t.Fatalf("%s: TEE checks: %d budget checks, %d remote-work checks", provider, world.budgets.asked, len(world.policy.operations))
		}
	}
}

// Each choice the list refuses says why, by its code and in words: a compute policy that leaves it out, an egress mode
// with no automatic exit, a page; one offered says nothing; and each says what the company would see.
func TestModelEgressListSaysWhyRefused(t *testing.T) {
	const (
		auto  = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO
		exits = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
		none  = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	)
	for _, fixture := range []struct {
		policy           AclComputeModelEgress
		mode             bridge.BridgeEgressMode
		page             bool
		deviceBy, autoBy ModelEgressRefusal
	}{
		{policy: AclComputeModelEgressAny, mode: auto},
		{policy: AclComputeModelEgressAny, mode: exits, autoBy: ModelEgressRefusedEgressMode},
		{policy: AclComputeModelEgressAny, mode: none, autoBy: ModelEgressRefusedEgressMode},
		{policy: AclComputeModelEgressDevice, mode: auto, autoBy: ModelEgressRefusedPolicy},
		{policy: AclComputeModelEgressAuto, mode: auto, deviceBy: ModelEgressRefusedPolicy},
		{policy: AclComputeModelEgressAuto, mode: none, deviceBy: ModelEgressRefusedPolicy, autoBy: ModelEgressRefusedEgressMode},
		{policy: AclComputeModelEgressExits, mode: exits, deviceBy: ModelEgressRefusedPolicy, autoBy: ModelEgressRefusedPolicy},
		{policy: AclComputeModelEgressAny, mode: auto, page: true, deviceBy: ModelEgressRefusedPage},
		{policy: AclComputeModelEgressDevice, mode: auto, page: true, deviceBy: ModelEgressRefusedPage, autoBy: ModelEgressRefusedPolicy},
	} {
		choices := modelEgressChoices(fixture.policy, fixture.mode, fixture.page)
		if len(choices) != 2 || choices[0].Egress != ModelEgressDevice || choices[0].AddressKind != ModelEgressAddressDevice ||
			choices[1].Egress != ModelEgressAuto || choices[1].AddressKind != ModelEgressAddressNetworkExit {
			t.Fatalf("%+v: choices %+v", fixture, choices)
		}
		words := map[ModelEgressRefusal]string{
			ModelEgressRefusedPage:       "page opens no connection",
			ModelEgressRefusedPolicy:     "compute policy",
			ModelEgressRefusedEgressMode: "egress mode",
		}
		for i, want := range []ModelEgressRefusal{fixture.deviceBy, fixture.autoBy} {
			choice := choices[i]
			if choice.RefusedBy != want || (want == "") != (choice.Refusal == "") || !strings.Contains(choice.Refusal, words[want]) {
				t.Errorf("%+v: %s refused by %q (%q), want %q", fixture, choice.Egress, choice.RefusedBy, choice.Refusal, want)
			}
		}
		encoded, err := json.Marshal(choices[0])
		if err != nil {
			t.Fatal(err)
		}
		if fields := string(encoded); (fixture.deviceBy == "") == strings.Contains(fields, `"refused_by"`) {
			t.Errorf("%+v: device's json %s", fixture, fields)
		}
	}
}

// A device whose follower stands on the bridge file world's network, and the install of its ACL at the signed state's
// exact pin, which a test runs again once the state moves.
func testModelEgressStandingDevice(t *testing.T) (*testBridgeFileWorld, func()) {
	t.Helper()
	world := newTestBridgeFileWorld(t, true)
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: world.net.networkId}}
	client.configLog.Store(world.net.log)
	world.sidecar.configFollower.Store(&SidecarConfigFollower{
		client: client, state: NewMonitorValue(SidecarConfigFollowerStanding), aclEngine: world.engine,
	})
	aclFollower := &AclFollower{
		args: &AclFollowerArgs{Source: client, Heads: world.heads.reader}, settings: DefaultAclSettings(), ctx: t.Context(),
	}
	install := func() {
		t.Helper()
		state := client.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		local, _, err := aclFollower.compileLocal([sha256.Size]byte(state.Base().GetConfigHeadSha256()))
		if err != nil {
			t.Fatal(err)
		}
		if err := world.engine.Install(acl, local); err != nil {
			t.Fatal(err)
		}
	}
	return world, install
}

// The native inventory waits for the ACL install that matches the signed config's exact pin.
func TestModelEgressInventoryRequiresExactAclInstall(t *testing.T) {
	world, install := testModelEgressStandingDevice(t)
	install()
	choices, err := world.sidecar.ModelEgresses()
	if err != nil || len(choices) != 2 || choices[0].Refusal != "" || choices[1].Refusal != "" {
		t.Fatalf("current automatic egress: %+v, %v", choices, err)
	}

	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_BRIDGE_EGRESS,
		world.net.bridgeEgress(world.hostId, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, nil))
	if choices, err := world.sidecar.ModelEgresses(); !errors.Is(err, ErrComputePolicyUnread) || len(choices) != 0 {
		t.Fatalf("inventory while the installed ACL trails signed state: %+v, %v", choices, err)
	}
	if view, err := world.sidecar.ComputePolicy(); !errors.Is(err, ErrComputePolicyUnread) || view != nil {
		t.Fatalf("compute policy while the installed ACL trails signed state: %+v, %v", view, err)
	}

	install()
	choices, err = world.sidecar.ModelEgresses()
	if err != nil || len(choices) != 2 || choices[0].Refusal != "" || choices[1].RefusedBy != ModelEgressRefusedEgressMode ||
		!strings.Contains(choices[1].Refusal, "egress mode") {
		t.Fatalf("restricted egress after the matching install: %+v, %v", choices, err)
	}
}

// With no egress set, a plan's calls leave by this device and direct calls by auto; the local model sends nothing; a key
// naming other providers leaves an unnamed one at its path's default; and the defaults are no field a read or a write
// carries.
func TestModelEgressDefaults(t *testing.T) {
	if modelEgressInPage {
		t.Fatal("a native leg reads as a page")
	}
	for _, key := range []*HarnessModelsKey{nil, {}, {Egress: map[string]ModelEgress{}}, {Egress: map[string]ModelEgress{"engy": "exit:studio"}}} {
		if plan, direct := key.ModelEgressFor("chutes", true), key.ModelEgressFor("chutes", false); plan != ModelEgressDevice || direct != ModelEgressAuto {
			t.Errorf("defaults under %+v: plan %q, direct %q", key, plan, direct)
		}
		if key.ModelEgressFor(computeLocalProvider, true) != "" || key.ModelEgressFor(computeLocalProvider, false) != "" {
			t.Errorf("the local model took a route under %+v", key)
		}
		if key.modelEgressOverride("chutes") != "" {
			t.Errorf("an override for an unnamed provider under %+v", key)
		}
	}
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	key, warnings, err := ParseHarnessModelsKey(json.RawMessage(`{"tee_only":false}`), true, settings, infer)
	if err != nil || len(warnings) != 0 || key.Egress != nil {
		t.Fatalf("a key with no egress: %+v %v %v", key, warnings, err)
	}
	if raw := string(harnessModelsKeyJson(key)); strings.Contains(raw, harnessModelsFieldEgress) {
		t.Fatalf("the defaults wrote an egress field: %s", raw)
	}
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"tee_only":false}}`))
	written, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, func(key *HarnessModelsKey) error {
		key.TeeOnly = true
		return nil
	})
	if err != nil || written.Egress != nil || strings.Contains(string(world.vault.versions[len(world.vault.versions)-1].data), harnessModelsFieldEgress) {
		t.Fatalf("a write that changes no egress: %+v, %v", written, err)
	}
}

// A provider's own choice wins over the default for that provider alone, for a plan's calls and direct ones alike; the
// default covers every other remote provider; the local provider takes none and keys none; and a confirmed write of one
// provider's choice changes that entry alone.
func TestModelEgressPerProvider(t *testing.T) {
	key := &HarnessModelsKey{Egress: map[string]ModelEgress{"default": "auto:de", "engy": "exit:studio", "chatgpt": ModelEgressAuto}}
	for _, fixture := range []struct {
		provider string
		plan     bool
		want     ModelEgress
	}{
		{provider: "engy", plan: false, want: "exit:studio"},
		{provider: "engy", plan: true, want: "exit:studio"},
		{provider: "chatgpt", plan: true, want: ModelEgressAuto},
		{provider: "chutes", plan: true, want: "auto:de"},
		{provider: "chutes", plan: false, want: "auto:de"},
		{provider: computeLocalProvider, plan: false, want: ""},
	} {
		if got := key.ModelEgressFor(fixture.provider, fixture.plan); got != fixture.want {
			t.Errorf("%s (plan %t): %q, want %q", fixture.provider, fixture.plan, got, fixture.want)
		}
	}
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	for _, raw := range []string{
		`{"egress":{"local":"auto"}}`,
		`{"egress":{"engy-glm":"auto"}}`,
		`{"egress":{"":"auto"}}`,
		`{"egress":{"engy":""}}`,
	} {
		if _, _, err := ParseHarnessModelsKey(json.RawMessage(raw), true, settings, infer); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("%s read: %v", raw, err)
		}
	}

	world := newTestMemberConfigWorld(t)
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"egress":{"default":"auto:de","engy":"exit:studio"}}}`))
	change := &InferModelsChange{Egress: &InferModelEgressChange{Provider: "chutes", Choice: ModelEgressDevice}}
	written, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, change.Apply)
	want := map[string]ModelEgress{"default": "auto:de", "engy": "exit:studio", "chutes": ModelEgressDevice}
	if err != nil || !maps.Equal(written.Egress, want) {
		t.Fatalf("one provider's write: %+v, %v", written, err)
	}
	read, err := ReadHarnessModelsKey(t.Context(), world.storeOf(t, world.laptop), world.settings, world.infer)
	if err != nil || read.Unreadable || !maps.Equal(read.Key.Egress, want) || read.Key.ModelEgressFor("chutes", false) != ModelEgressDevice ||
		read.Key.ModelEgressFor("chatgpt", true) != "auto:de" {
		t.Fatalf("the laptop's read: %+v, %v", read, err)
	}
}

// The models key's settings bound egress, on a read and on a write, from the instance read: its entries, a provider's
// slug and an exit's or enclave's name. ur's own check before it asks holds the syntax alone, and the writer the rest.
func TestModelEgressBoundsFromSettings(t *testing.T) {
	infer := DefaultInferSettings()
	settings := DefaultModelsKeySettings()
	settings.EgressMaxCount = 2
	settings.EgressProviderMaxByteCount = 5
	settings.EgressTargetMaxByteCount = 6
	for raw, fits := range map[string]bool{
		`{"egress":{"default":"auto","engy":"device"}}`:               true,
		`{"egress":{"default":"auto","engy":"device","grok":"auto"}}`: false,
		`{"egress":{"chutes":"auto"}}`:                                false,
		`{"egress":{"default":"exit:studio"}}`:                        true,
		`{"egress":{"default":"exit:studios"}}`:                       false,
		`{"egress":{"default":"enclave:My lab"}}`:                     true,
		`{"egress":{"default":"enclave:My labs"}}`:                    false,
	} {
		key, _, err := ParseHarnessModelsKey(json.RawMessage(raw), true, settings, infer)
		if fits != (err == nil) || (!fits && !errors.Is(err, ErrModelsKeyInvalid)) {
			t.Errorf("%s read under narrow settings: %v", raw, err)
		}
		if _, _, err := ParseHarnessModelsKey(json.RawMessage(raw), true, DefaultModelsKeySettings(), infer); err != nil {
			t.Errorf("%s read under the defaults: %v", raw, err)
		}
		if fits {
			if err := checkHarnessModelsKey(key, settings, infer); err != nil {
				t.Errorf("%s check: %v", raw, err)
			}
		}
	}

	long := ModelEgress("exit:" + strings.Repeat("a", DefaultModelsKeySettings().EgressTargetMaxByteCount+1))
	if err := (&InferModelEgressChange{Provider: "default", Choice: long}).Check(); err != nil {
		t.Fatalf("the syntax check refused a long exit: %v", err)
	}
	world := newTestMemberConfigWorld(t)
	for _, change := range []*InferModelsChange{
		{Egress: &InferModelEgressChange{Provider: "default", Choice: long}},
		{Egress: &InferModelEgressChange{Provider: strings.Repeat("p", DefaultModelsKeySettings().EgressProviderMaxByteCount+1), Choice: ModelEgressAuto}},
	} {
		if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, change.Apply); !errors.Is(err, ErrModelsKeyInvalid) {
			t.Errorf("the writer took %+v: %v", change.Egress, err)
		}
	}
	world.settings.EgressMaxCount = 1
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"egress":{"default":"auto"}}}`))
	change := &InferModelsChange{Egress: &InferModelEgressChange{Provider: "engy", Choice: ModelEgressDevice}}
	if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, change.Apply); !errors.Is(err, ErrModelsKeyInvalid) {
		t.Errorf("the writer passed its count: %v", err)
	}
	if world.vault.writeCount != 0 {
		t.Fatal("a refused egress reached the vault")
	}
}

// No agent, tool or MCP call writes models.egress (§30.8: an agent cannot change the choice): the models key's writer
// refuses every act but the person's confirmed one made under no harness, nothing reaching the vault; and no source of
// this module calls the writer or sends models.set but the daemon's method, the writer's own chain and ur's commands
// that confirm on /dev/tty, and the person's provider selection. The console settings can change only cache policy
// or the confirmed task pick, and the recovery prompt can change only alternate providers.
func TestModelEgressNoToolOrMcpWrites(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.phone, []byte(`{"version":1,"models":{"egress":{"default":"auto"}}}`))
	change := &InferModelsChange{Egress: &InferModelEgressChange{Provider: "default", Choice: "exit:studio"}}
	for _, args := range []*MemberHarnessConfigUpdateArgs{
		nil,
		{},
		{Origin: SidecarActMcp},
		{Origin: SidecarActHook},
		{Origin: SidecarActUnconfirmed},
		{Origin: SidecarActConfirmed, HarnessAncestor: true},
	} {
		if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, args, change.Apply); !errors.Is(err, ErrHarnessConfigRefused) {
			t.Errorf("an act %+v wrote egress: %v", args, err)
		}
	}
	if world.vault.writeCount != 0 {
		t.Fatal("a refused act reached the vault")
	}

	// Each writer must stay in its confirmed caller. Track the alternate action as well as the underlying writer.
	calls := map[string]*regexp.Regexp{
		"rememberAlternate":     regexp.MustCompile(`\.rememberAlternate\(`),
		"InferSetModels":        regexp.MustCompile(`\.InferSetModels\(`),
		"SetInferTaskPick":      regexp.MustCompile(`\.SetInferTaskPick\b`),
		"SetModelsKey":          regexp.MustCompile(`\.SetModelsKey\(`),
		"SetHarnessModelsKey":   regexp.MustCompile(`\bSetHarnessModelsKey\(`),
		"DaemonMethodModelsSet": regexp.MustCompile(`\bDaemonMethodModelsSet\b`),
		"models.set":            regexp.MustCompile(`"models\.set"`),
	}
	allowed := map[string][]string{
		"infer_daemon.go": {"InferSetModels", "DaemonMethodModelsSet", "models.set"},
		// its row, which refuses it to an agent's shell and calls nothing
		"daemon_method_rules.go":        {"models.set"},
		"infer_models.go":               {"SetModelsKey"},
		"infer_picker_surface.go":       {"InferSetModels"},
		"cli/cmd_harness_cache.go":      {"DaemonMethodModelsSet"},
		"cli/harness_console_picker.go": {"DaemonMethodModelsSet"},
		"harness_alternate.go":          {"SetModelsKey", "rememberAlternate"},
		"models_key.go":                 {"SetHarnessModelsKey"},
		"cli/cmd_models.go":             {"DaemonMethodModelsSet"},
		"cli/cmd_models_tiers.go":       {"DaemonMethodModelsSet"},
		"cli/cmd_gateway_install.go":    {"DaemonMethodModelsSet"},
	}
	scanned, reached := 0, map[string]bool{}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if name := entry.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "testdata" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned += 1
		switch filepath.ToSlash(path) {
		case "cli/cmd_harness_cache.go", "cli/harness_console_picker.go":
			text := string(source)
			// Each console endpoint may submit just its own fields after an explicit choice.
			if len(calls["DaemonMethodModelsSet"].FindAll(source, -1)) != 1 || strings.Count(text, "sidecar.InferModelsChange{") != 1 || strings.Contains(text, "Egress") {
				t.Fatalf("%s changed the scope of its console edit", path)
			}
			if filepath.ToSlash(path) == "cli/cmd_harness_cache.go" {
				if !strings.Contains(text, "!self.person") || !strings.Contains(text, "confirmOnTty(self.cli,") || !strings.Contains(text, "err != nil || !confirmed") || !strings.Contains(text, "sidecar.InferModelsChange{CacheLonger: &mode}") {
					t.Fatal("the retention edit lost its confirmation or changed fields")
				}
			} else if !strings.Contains(text, "intent.kind != urHarnessIntentChoose") || !strings.Contains(text, "row.Acknowledge && !current.presented") ||
				!strings.Contains(text, "sidecar.InferModelsChange{Picks: map[string]string{string(task): row.Id}, AcknowledgePair: row.Acknowledge}") {
				t.Fatal("the picker edit lost its choice or changed fields")
			}
		case "infer_picker_surface.go":
			// ur.io's page hands this one to its frame for the person's pick of a model. Nothing else in the core calls
			// it, and it saves that pick alone.
			if text := string(source); len(calls["InferSetModels"].FindAll(source, -1)) != 1 ||
				!strings.Contains(text, "self.InferSetModels(ctx, &InferModelsChange{Picks: map[string]string{task: combination}})") || strings.Contains(text, "Egress") {
				t.Fatal("the page's pick changes more than the pick")
			}
		case "harness_alternate.go":
			// A provider edit is offered only by the second UI question. A tool, a one-time choice or a second
			// writer in this file must not acquire authority to change the person's egress preferences.
			text := string(source)
			_, always, ok := strings.Cut(text, `case "always":`)
			arm, _, ended := strings.Cut(always, "default:")
			if !ok || !ended || !strings.Contains(arm, "router.sidecar.rememberAlternate(ctx, model, name)") ||
				len(calls["rememberAlternate"].FindAll(source, -1)) != 1 || len(calls["SetModelsKey"].FindAll(source, -1)) != 1 ||
				!strings.Contains(text, "self.SetModelsKey(ctx, (&MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed}).of(saving)") ||
				!strings.Contains(text, "&InferModelsChange{Alternates: map[string][]string{model: {name}}}") ||
				strings.Contains(text, "Egress") {
				t.Fatal("the confirmed alternate provider edit acquired a second writer or a different authority")
			}
		}
		for name, call := range calls {
			if !call.Match(source) {
				continue
			}
			if !slices.Contains(allowed[filepath.ToSlash(path)], name) {
				t.Errorf("%s reaches the models key's writer through %s", path, name)
			}
			reached[filepath.ToSlash(path)+" "+name] = true
		}
		return nil
	})
	if err != nil || scanned < 100 {
		t.Fatalf("the source scan read %d files: %v", scanned, err)
	}
	// the scan sees the callers it allows, so a rename that hides one from it fails here rather than passing
	for path, names := range allowed {
		for _, name := range names {
			if !reached[path+" "+name] {
				t.Errorf("the scan found no %s in %s", name, path)
			}
		}
	}
}

// Check the confirmed provider change against an existing default and a provider-specific egress selection.
func TestModelEgressAlternateKeepsRoutes(t *testing.T) {
	world := newTestAlternateWorld(t)
	world.acks.acknowledge("inference:saygm", 1)
	check := world.router.checker.(*inferSourceChecker)
	change := &InferModelsChange{Alternates: map[string][]string{testAlternatePrimary: {testAlternateOther}}}
	save, err := check.alternateChange(t.Context(), world.router.brokerCatalog(t.Context()), change)
	if err != nil {
		t.Fatal(err)
	}
	routes := map[string]ModelEgress{"default": "auto:us", "engy": "exit:studio", "saygm": "device"}
	key := &HarnessModelsKey{Egress: maps.Clone(routes)}
	if err := save(key); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(key.Egress, routes) || !slices.Equal(key.Alternates[testAlternatePrimary], []string{testAlternateOther}) || world.dispatched() != 0 {
		t.Fatal("saving a provider alternate changed egress, lost the provider or dispatched an inference")
	}
}

// On ur.io's page device is never offered, its refusal saying why and that calls leave by URnetwork unless an exit is
// picked; a plan's calls and the person's own device choice leave by auto there; an exit, an enclave or a country stays
// as chosen; and on the other legs device stays device.
func TestModelEgressNotOfferedOnPageLeg(t *testing.T) {
	for _, policy := range []AclComputeModelEgress{AclComputeModelEgressAny, AclComputeModelEgressDevice, AclComputeModelEgressAuto, AclComputeModelEgressExits} {
		page := modelEgressChoices(policy, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, true)
		if page[0].Egress != ModelEgressDevice || page[0].RefusedBy != ModelEgressRefusedPage || !strings.Contains(page[0].Refusal, "unless an exit is picked") {
			t.Errorf("device in a page under %s: %+v", policy, page[0])
		}
		native := modelEgressChoices(policy, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, false)
		if native[0].RefusedBy == ModelEgressRefusedPage || page[1] != native[1] {
			t.Errorf("the native list under %s: %+v, the page's auto %+v", policy, native, page[1])
		}
	}
	for _, fixture := range []struct {
		key      *HarnessModelsKey
		provider string
		plan     bool
		page     ModelEgress
		native   ModelEgress
	}{
		{provider: "chatgpt", plan: true, page: ModelEgressAuto, native: ModelEgressDevice},
		{provider: "engy", plan: false, page: ModelEgressAuto, native: ModelEgressAuto},
		{key: &HarnessModelsKey{Egress: map[string]ModelEgress{"default": ModelEgressDevice}}, provider: "engy", page: ModelEgressAuto, native: ModelEgressDevice},
		{key: &HarnessModelsKey{Egress: map[string]ModelEgress{"chatgpt": ModelEgressDevice}}, provider: "chatgpt", plan: true, page: ModelEgressAuto, native: ModelEgressDevice},
		{key: &HarnessModelsKey{Egress: map[string]ModelEgress{"default": "exit:studio"}}, provider: "chatgpt", plan: true, page: "exit:studio", native: "exit:studio"},
		{key: &HarnessModelsKey{Egress: map[string]ModelEgress{"default": "enclave:My lab"}}, provider: "engy", page: "enclave:My lab", native: "enclave:My lab"},
		{key: &HarnessModelsKey{Egress: map[string]ModelEgress{"grok": "auto:ca"}}, provider: "grok", plan: true, page: "auto:ca", native: "auto:ca"},
		{provider: computeLocalProvider, plan: true, page: "", native: ""},
	} {
		if got := fixture.key.modelEgressOnLeg(fixture.provider, fixture.plan, true); got != fixture.page {
			t.Errorf("%s (plan %t) in a page under %+v: %q, want %q", fixture.provider, fixture.plan, fixture.key, got, fixture.page)
		}
		if got := fixture.key.modelEgressOnLeg(fixture.provider, fixture.plan, false); got != fixture.native {
			t.Errorf("%s (plan %t) natively under %+v: %q, want %q", fixture.provider, fixture.plan, fixture.key, got, fixture.native)
		}
	}
}

// A default selection and a Team's unsupported narrowing hold remote inference independently.
func TestModelEgressDefaultAndTeamRefuseUndeployedRoutes(t *testing.T) {
	defaultChoice := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.key.read.Key.Egress = map[string]ModelEgress{"default": ModelEgressAuto}
	})
	testInferCheckRefusedBy(t, defaultChoice, "chutes-qwen3.8-27b-tee-high", inferRefusedRuleModelEgress)

	team := newTestInferCheckWorld(t, func(world *testInferCheckWorld) { world.block.err = ErrModelEgressUnwired })
	testInferCheckRefusedBy(t, team, "chutes-qwen3.8-27b-tee-high", inferRefusedRuleModelEgress)
}

// The selected exit passes through real admission, including the second
// policy read after budget checks, into the provider's direct path.
func TestModelEgressDirectDispatchUsesTheAllowedChoice(t *testing.T) {
	for _, choice := range []ModelEgress{"device", "auto:ca", "exit:home"} {
		world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
			world.acks.acknowledge("inference:engy", 2)
			world.key.read.Key.Egress = map[string]ModelEgress{"engy": choice}
			world.block.network.Egress = map[ModelEgress]AclComputeModelEgress{"device": AclComputeModelEgressDevice, "auto:ca": AclComputeModelEgressAuto, "exit:home": AclComputeModelEgressExits}[choice]
		})
		if err := world.infer(t, testInferRunRequest("engy-glm-5.2-off", NewId())); err != nil {
			t.Fatal(err)
		}
		if calls := world.direct.called(); len(calls) != 1 || calls[0].Egress != choice {
			t.Fatalf("admitted %s, dispatched %v", choice, calls)
		}
	}
}
