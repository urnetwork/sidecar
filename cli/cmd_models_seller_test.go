package main

import (
	"strings"
	"testing"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
)

// Opt in on just the chosen model. A second edit preserves the
// member's other picks. Only the existing confirmation path can write.
func TestUrModelsSetAnySeller(t *testing.T) {
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	opts, err := parser.ParseArgs("Usage:\n"+urCommands["models"].usage+"\n", []string{"models", "set", "--any-seller", "ptest-model-high", "--network=lab"}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ptest-model", "local-model-high", "ptest-*", "ptest-model-HIGH"} {
		bad, err := parser.ParseArgs("Usage:\n"+urCommands["models"].usage+"\n", []string{"models", "set", "--any-seller", name}, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := urModelsSetParams("lab", bad); err == nil {
			t.Fatalf("accepted %q", name)
		}
	}
	params, err := urModelsSetParams("lab", opts)
	if err != nil || params.AddSeller != "ptest-model-high" {
		t.Fatalf("seller choice %v %v", params, err)
	}
	lines := urModelsSetLines(&sidecar.InferModelsSettings{}, params)
	if len(lines) != 1 || !strings.Contains(lines[0], "ptest-model-high") {
		t.Fatalf("missing preview %q", lines)
	}
	key := &sidecar.HarnessModelsKey{AnySeller: []string{"qtest-other-high"}}
	for range 2 {
		if err := params.InferModelsChange.Apply(key); err != nil {
			t.Fatal(err)
		}
	}
	if len(key.AnySeller) != 2 || key.AnySeller[0] != "qtest-other-high" || key.AnySeller[1] != params.AddSeller {
		t.Fatal("lost an unrelated choice")
	}
}

// The seller may state its location but has no way to name a custodian
// in a catalog, even when serving an older daemon.
func TestUrModelsSettingsHolderLine(t *testing.T) {
	entry := &sidecar.InferModelsEntry{Name: "ptest-model-high", Kind: sidecar.InferCatalogKindTee, Label: sidecar.ComputeLabelAp, Signed: true, Remote: &sidecar.InferRemoteModel{Holder: "custodian", RegionClaim: "Finland"}}
	listing := &sidecar.InferModelsListing{Entries: []*sidecar.InferModelsEntry{entry}}
	printed := strings.Join(urModelsListingLines(listing), "\n")
	if !strings.Contains(printed, "anonymous holder") || !strings.Contains(printed, "seller says") || !strings.Contains(printed, "Finland") || strings.Contains(printed, "custodian") {
		t.Fatal(printed)
	}
}

// A clear must also be positively acknowledged. A country restriction
// changes neither the seller choice nor any of the other model settings.
func TestUrModelsSetResidency(t *testing.T) {
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	for _, rule := range []string{"anywhere", "custodian", `{"allow":["US","EU/EEA"]}`, `{"deny":["DE"]}`, "unknown", `{"allow":[]}`} {
		opts, err := parser.ParseArgs("Usage:\n"+urCommands["models"].usage+"\n", []string{"models", "set", "--residency", rule}, "")
		if err != nil {
			t.Fatal(err)
		}
		params, err := urModelsSetParams("lab", opts)
		if rule == "unknown" || rule == `{"allow":[]}` {
			if err == nil {
				t.Fatalf("accepted %q", rule)
			}
			continue
		}
		if err != nil || params.Residency == nil {
			t.Fatalf("missing choice %q: %v", rule, err)
		}
		lines := urModelsSetLines(&sidecar.InferModelsSettings{}, params)
		if len(lines) != 1 || !strings.Contains(lines[0], rule) {
			t.Fatalf("missing preview %q", lines)
		}
		key := &sidecar.HarnessModelsKey{TeeOnly: true, AnySeller: []string{"ptest-model-high"}}
		if err := params.Apply(key); err != nil || len(key.AnySeller) != 1 || !key.TeeOnly {
			t.Fatalf("%q: lost other settings: %v", rule, err)
		}
		if params.CheckPlacementReply(&sidecar.InferModelsSettings{}) == nil ||
			params.CheckPlacementReply(sidecar.InferModelsSettingsOf(key, nil)) != nil {
			t.Fatalf("incorrect placement confirmation for %q", rule)
		}
	}
}
