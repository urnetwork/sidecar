//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/picker"
)

// The versions of member config this device reads and writes preserve the choice
// independently of default, agent and harness preferences.
func TestInferPickerModelPicks(t *testing.T) {
	settings, infer := DefaultModelsKeySettings(), DefaultInferSettings()
	raw := json.RawMessage(`{"default":"local-gemma-4-e4b-off","picks":{"files":"local-gemma-4-e4b-off+review:chutes-qwen3.8-27b-tee-high","chat":"local-gemma-4-e4b-off"}}`)
	key, warnings, err := ParseHarnessModelsKey(raw, true, settings, infer)
	if err != nil || len(warnings) != 0 {
		t.Fatalf("parse %v %v", warnings, err)
	}
	clone := key.Clone()
	if err := (&InferModelsChange{Picks: map[string]string{"chat": ""}}).Apply(clone); err != nil {
		t.Fatal(err)
	}
	if len(clone.Picks) != 1 || len(key.Picks) != 2 || clone.Default != key.Default || len(harnessModelsKeyEdits(key, clone)) != 1 {
		t.Fatal("changed an unrelated setting")
	}
	read, _, err := ParseHarnessModelsKey(harnessModelsKeyJson(clone), true, settings, infer)
	if err != nil || read.Picks["files"] != key.Picks["files"] {
		t.Fatalf("round-trip %+v, %v", read, err)
	}
	for _, input := range []string{`{"picks":{"chat":"a+b"}}`, `{"picks":{"chat":"local-gemma-4-e4b-off+review:chutes-qwen3.8-27b-tee-high"}}`, `{"picks":{"other":"local-gemma-4-e4b-off"}}`, `{"picks":null}`} {
		if _, _, err := ParseHarnessModelsKey([]byte(input), true, settings, infer); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
}

// The host's own local model stays visible and a lost choice cannot silently become another model.
func TestInferPickerHostAvailability(t *testing.T) {
	local := &InferModelsEntry{Name: "local-gemma-4-e4b-off", Kind: InferCatalogKindLocal, Label: ComputeLabelLocal, Signed: true, Unavailable: "team policy"}
	remote := &InferModelsEntry{Name: "chutes-qwen3.8-27b-tee-high", Kind: InferCatalogKindTee, Label: ComputeLabelAp, Signed: true}
	blocked := &InferModelsEntry{Name: "engy-glm-5.2-high", Kind: InferCatalogKindDirect, Label: ComputeLabelNone, Signed: true, Unavailable: "not connected"}
	listing := &InferModelsListing{Recommended: local.Name, Entries: []*InferModelsEntry{remote, local, blocked}}
	view, err := BuildInferPicker(listing, nil, picker.Files, false, "")
	if err != nil || len(view.Rows) != 2 || !view.Rows[0].Own || view.Rows[0].Disabled == "" || !view.Rows[0].Free || view.Rows[0].Tag.Status != "No tag yet" || len(view.Recommendations) > 0 {
		t.Fatalf("availability %+v %v", view, err)
	}
	listing.Picker, err = BuildInferPicker(listing, nil, picker.Files, true, blocked.Name)
	if err != nil || len(listing.Picker.Rows) != 3 {
		t.Fatalf("all %+v %v", listing.Picker, err)
	}
	settings := &InferModelsSettings{Default: remote.Name, Picks: map[string]string{"files": blocked.Name}}
	spec := &HarnessAgentSpec{Task: "files"}
	if _, err := inferTaskSpec(spec, settings, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("lost choice switched silently: %v", err)
	}
	local.Unavailable = ""
	delete(settings.Picks, "files")
	chosen, err := inferTaskSpec(spec, settings, listing)
	if err != nil || chosen.Model != remote.Name {
		t.Fatalf("default %+v %v", chosen, err)
	}
	settings.Default = ""
	chosen, err = inferTaskSpec(spec, settings, listing)
	if err != nil || chosen.Model != local.Name || chosen.Mentor != "" {
		t.Fatalf("local %+v %v", chosen, err)
	}
	listing.Recommended = ""
	if _, err := inferTaskSpec(spec, settings, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("paid implicit default %v", err)
	}
}

// Equal displayed tags use the private route before cost, independently of unrounded rank.
func TestInferPickerTies(t *testing.T) {
	direct := &InferPickerRow{Group: "Providers that see your work", Tag: picker.Tag{Display: "4.0× · projected", Ratio: 4.08}}
	local := &InferPickerRow{Group: "On this device", Tag: picker.Tag{Display: "4.0×", Ratio: 4.01}}
	if inferPickerCompare(local, direct) >= 0 {
		t.Fatal("unrounded comparison displaced the private row")
	}
}

// An unavailable local default remains visible. A saved model which has disappeared
// entirely remains a disabled row and cannot become a paid implicit default.
func TestInferPickerLostDefault(t *testing.T) {
	settings := DefaultInferSettings()
	device := &InferDeviceCapabilities{Class: InferDeviceClassDesktop, MemoryByteCount: 48 * 1024 * 1024 * 1024, UnifiedMemory: true}
	own := settings.LocalDefaults[0].Name
	local := &InferCatalogEntry{Kind: InferCatalogKindLocal, Unavailable: "policy"}
	catalog := &InferCatalog{device: device, settings: settings, nameEntries: map[string]*InferCatalogEntry{own: local}}
	deviceModel, _ := catalog.localDefault(true)
	if deviceModel != own {
		t.Fatal("lost device model")
	}
	const missing = "engy-unavailable-high"
	listing := &InferModelsListing{deviceModel: deviceModel, Entries: []*InferModelsEntry{
		{Name: own, Kind: InferCatalogKindLocal, Unavailable: local.Unavailable},
		{Name: "engy-other-high", Kind: InferCatalogKindDirect, Signed: true},
	}}
	view, err := BuildInferPicker(listing, nil, picker.Chat, false, missing)
	if err != nil || len(view.Rows) != 3 || !view.Rows[0].Own || view.Rows[0].Disabled != "policy" || view.Entry(missing) == nil || view.Entry(missing).Disabled == "" {
		t.Fatalf("lost picks %+v %v", view, err)
	}
	listing.Recommended = listing.Entries[1].Name
	if _, err := inferTaskSpec(&HarnessAgentSpec{}, &InferModelsSettings{}, listing); !errors.Is(err, ErrInferPickRequired) {
		t.Fatalf("paid model chosen without a pick %v", err)
	}
}
