//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"maps"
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

// An applicable override stops the actual inference router before any provider receives a call.
func TestModelEgressRefusesUndeployedProviderRoute(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.key.read.Key.Egress = map[string]ModelEgress{"engy": ModelEgressDevice}
	})
	refusal := testInferCheckRefusedBy(t, world, "engy-glm-5.2-off", inferRefusedRuleModelEgress)
	if !strings.Contains(refusal.Message, ErrModelEgressUnwired.Error()) {
		t.Fatalf("egress refusal: %+v", refusal)
	}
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
		t.Run(provider, func(t *testing.T) {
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
				t.Fatalf("disclosure asks: %+v", asks)
			}
			if provider == "engy" {
				refused := testInferErrorOf(t, err, InferErrorModelRefused)
				if refused.Reason != inferRefusedRuleModelEgress || world.dispatched() != 0 {
					t.Fatalf("route changed during disclosure: %v, dispatches %d", refused, world.dispatched())
				}
			} else if err != nil || world.dispatched() != 1 {
				t.Fatalf("another provider's route changed: %v, dispatches %d", err, world.dispatched())
			}
		})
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
		t.Run(entry, func(t *testing.T) {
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
				t.Fatalf("Direct admission: %v, stream %t, dispatches %d", refused, events != nil, world.dispatched())
			}
			if len(world.asker.asked()) != 0 || world.budgets.asked != 1 || len(world.policy.operations) != 1 {
				t.Fatalf("Direct checks: %d disclosure asks, %d budget checks, %d remote-work checks",
					len(world.asker.asked()), world.budgets.asked, len(world.policy.operations))
			}
		})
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
		t.Run(provider, func(t *testing.T) {
			world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
				world.sources.Marks = testModelEgressMarks{InferMarkSource: world.marks, change: func() {
					world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Egress: map[string]ModelEgress{provider: ModelEgressDevice}}}
				}}
			})
			events, err := world.router.Infer(t.Context(), testInferRunRequest(name, NewId()))
			if provider == "chutes" {
				refused := testInferErrorOf(t, err, InferErrorModelRefused)
				if refused.Reason != inferRefusedRuleModelEgress || refused.Model != name || events != nil || world.dispatched() != 0 {
					t.Fatalf("TEE admission: %v, stream %t, dispatches %d", refused, events != nil, world.dispatched())
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				all := testInferDrain(t, events)
				if len(all) == 0 || all[len(all)-1].Kind != InferEventEnd || len(world.tee.called()) != 1 || world.dispatched() != 1 {
					t.Fatalf("unrelated egress change: %+v, dispatches %d", all, world.dispatched())
				}
			}
			if world.budgets.asked != 1 || len(world.policy.operations) != 1 {
				t.Fatalf("TEE checks: %d budget checks, %d remote-work checks", world.budgets.asked, len(world.policy.operations))
			}
		})
	}
}

// The choice rows explain which native routes the verified Team and device mode refuse.
func TestModelEgressChoiceRefusals(t *testing.T) {
	choices := modelEgressChoices(AclComputeModelEgressExits, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS)
	if len(choices) != 2 || choices[0].Egress != ModelEgressDevice || choices[0].AddressKind != "device" ||
		choices[1].Egress != ModelEgressAuto || choices[1].AddressKind != "network_exit" ||
		!strings.Contains(choices[0].Refusal, "compute policy") || !strings.Contains(choices[1].Refusal, "compute policy") {
		t.Fatalf("choices under Team exits: %+v", choices)
	}
}

// The native inventory waits for the ACL install that matches the signed config's exact pin.
func TestModelEgressInventoryRequiresExactAclInstall(t *testing.T) {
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
	if err != nil || len(choices) != 2 || choices[0].Refusal != "" || !strings.Contains(choices[1].Refusal, "egress mode") {
		t.Fatalf("restricted egress after the matching install: %+v, %v", choices, err)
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
