package main

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// The registered command parses default and provider choices and previews the exact entry it will change.
func TestUrModelsSetEgress(t *testing.T) {
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	usage := "Usage:\n" + urCommands["models"].usage + "\n"
	for _, fixture := range []struct {
		args     []string
		provider string
		choice   sidecar.ModelEgress
		preview  string
	}{
		{[]string{"--egress", "auto:ca"}, "default", "auto:ca", "egress default: unset -> auto:ca"},
		{[]string{"--egress=exit:studio", "--provider=fixture"}, "fixture", "exit:studio", "egress fixture: device -> exit:studio"},
	} {
		args := append([]string{"models", "set", "--network=lab"}, fixture.args...)
		options, err := parser.ParseArgs(usage, args, "")
		if err != nil {
			t.Fatal(err)
		}
		network, _ := options.String("--network")
		params, err := urModelsSetParams(network, options)
		if err != nil || params.Network != "lab" || params.Egress == nil ||
			params.Egress.Provider != fixture.provider || params.Egress.Choice != fixture.choice {
			t.Fatalf("params for %v: %+v, %v", fixture.args, params, err)
		}
		now := &sidecar.InferModelsSettings{Egress: map[string]sidecar.ModelEgress{"fixture": sidecar.ModelEgressDevice}}
		if got := urModelsSetLines(now, params); !slices.Equal(got, []string{fixture.preview}) {
			t.Fatalf("preview for %v: %q", fixture.args, got)
		}
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		decoded := &sidecar.DaemonModelsSetParams{}
		if err := json.Unmarshal(encoded, decoded); err != nil || decoded.Egress == nil || *decoded.Egress != *params.Egress {
			t.Fatalf("egress parameters do not round trip: %s, %v", encoded, err)
		}
	}
}

// A provider alone is not a setting, and unknown values fail before the terminal or writer is consulted.
func TestUrModelsSetEgressRejectsInvalidOptions(t *testing.T) {
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler, SkipHelpFlags: true}
	usage := "Usage:\n" + urCommands["models"].usage + "\n"
	if _, err := parser.ParseArgs(usage, []string{"models", "set", "--provider=fixture"}, ""); err == nil {
		t.Fatal("a provider alone matched models set")
	}
	for _, options := range []docopt.Opts{
		{"--egress": ""},
		{"--egress": "inherit"},
		{"--egress": "auto", "--provider": ""},
		{"--egress": "auto", "--provider": "local"},
	} {
		if _, err := urModelsSetParams("", options); !errors.Is(err, sidecar.ErrModelsKeyInvalid) {
			t.Fatalf("invalid option %v: %v", options, err)
		}
	}
}

// Egress writes use the network-scoped Confirm method and cannot pass the guard without a verified caller.
func TestUrModelsSetEgressUsesGuardedMethod(t *testing.T) {
	methods := urModelsMethods(&urDaemonNetwork{})
	index := slices.IndexFunc(methods, func(method *sidecar.DaemonMethod) bool {
		return method.Name == sidecar.DaemonMethodModelsSet
	})
	if index < 0 || !methods[index].Confirm || !methods[index].Network {
		t.Fatal("models.set must be a network-scoped Confirm method")
	}
	call := &sidecar.DaemonCall{
		Confirmed: true,
		Params:    json.RawMessage(`{"egress":{"provider":"default","choice":"auto"}}`),
	}
	if _, err := methods[index].Handler(t.Context(), call); !errors.Is(err, errUrModelsSetUnderHarness) {
		t.Fatalf("egress write without caller ancestry: %v", err)
	}
}

// Explicit settings display by provider in stable order.
func TestUrModelsSettingsPrintsEgress(t *testing.T) {
	settings := &sidecar.InferModelsSettings{Egress: map[string]sidecar.ModelEgress{
		"fixture": "exit:studio",
		"default": sidecar.ModelEgressDevice,
	}}
	lines := urModelsSettingsLines(settings)
	if i := slices.Index(lines, "egress default: device"); i < 0 || i+1 >= len(lines) || lines[i+1] != "egress fixture: exit:studio" {
		t.Fatalf("egress settings: %q", lines)
	}
}
