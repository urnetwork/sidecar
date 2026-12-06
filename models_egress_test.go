//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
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

// Choices report the address kind and why a device's verified network mode would disallow automatic egress.
func TestModelEgressChoiceRefusals(t *testing.T) {
	choices := modelEgressChoices(AclComputeModelEgressExits, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, []ModelEgress{"exit:studio"})
	if len(choices) != 3 || choices[0].Refusal == "" || choices[1].Refusal == "" ||
		choices[2].Egress != "exit:studio" || choices[2].AddressKind != "named_exit" || choices[2].Refusal != "" {
		t.Fatalf("named egress choices: %+v", choices)
	}

	none := modelEgressChoices(AclComputeModelEgressAny, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, nil)
	if len(none) != 2 || none[0].Refusal != "" || !strings.Contains(none[1].Refusal, "egress mode") {
		t.Fatalf("restricted network egress choices: %+v", none)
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
