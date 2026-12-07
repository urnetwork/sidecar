package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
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
		{args: []string{"--egress", "auto:ca"}, provider: "default", choice: "auto:ca", preview: "egress default: unset -> auto:ca"},
		{args: []string{"--egress=exit:studio", "--provider=fixture"}, provider: "fixture", choice: "exit:studio",
			preview: "egress fixture: device -> exit:studio"},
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

// Changes the fixture's resolver when the terminal reads the person's answer.
type testUrModelsEgressTty struct {
	*testTty
	beforeAnswer func()
}

func (self *testUrModelsEgressTty) readLine() (string, error) {
	self.beforeAnswer()
	return self.testTty.readLine()
}

// Both an implicit network and an alias can move while the terminal waits. The write uses the id shown before yes.
func TestUrModelsSetEgressPinsPreviewNetwork(t *testing.T) {
	networkA, networkB := sidecar.Id{15: 1}, sidecar.Id{15: 2}
	for _, selector := range []string{"", "lab"} {
		resolved := networkA
		tty := &testUrModelsEgressTty{
			testTty: &testTty{lines: []string{"yes"}},
			beforeAnswer: func() {
				resolved = networkB
			},
		}
		cli := &urCli{stdout: &bytes.Buffer{}, openTty: func() (urTty, error) { return tty, nil }}
		var methods []string
		call := func(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
			methods = append(methods, method)
			switch method {
			case sidecar.DaemonMethodModelsSettings:
				read := params.(*sidecar.DaemonModelsSettingsParams)
				if read.Network != selector || !read.EgressPreview || confirmed {
					t.Fatalf("preview for %q input: %+v, confirmed %v", selector, read, confirmed)
				}
				result.(*sidecar.DaemonModelsEgressPreview).NetworkId = resolved
			case sidecar.DaemonMethodModelsSet:
				set := params.(*sidecar.DaemonModelsSetParams)
				if !confirmed || resolved != networkB || set.Network != networkA.String() || set.Egress == nil ||
					set.Egress.Provider != "default" || set.Egress.Choice != "auto:ca" {
					t.Fatalf("write for %q input: %+v, confirmed %v, current network %s", selector, set, confirmed, resolved)
				}
			default:
				t.Fatalf("unexpected method %s", method)
			}
			return nil
		}
		if err := runUrModelsSet(t.Context(), cli, selector, docopt.Opts{"--egress": "auto:ca"}, call); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(methods, []string{sidecar.DaemonMethodModelsSettings, sidecar.DaemonMethodModelsSet}) {
			t.Fatalf("methods for %q input: %v", selector, methods)
		}
		if shown := tty.written.String(); !strings.HasPrefix(shown, "network "+networkA.String()+"\negress default: unset -> auto:ca\n") {
			t.Fatalf("preview for %q input: %q", selector, shown)
		}
	}
}

// Missing preview identity or disagreement with an explicit id stops before opening a terminal or writing.
func TestUrModelsSetEgressRefusesUnboundPreview(t *testing.T) {
	networkA, networkB := sidecar.Id{15: 1}, sidecar.Id{15: 2}
	for _, fixture := range []struct {
		selector  string
		networkId sidecar.Id
	}{
		{selector: "lab"},
		{selector: networkA.String(), networkId: networkB},
	} {
		cli := &urCli{openTty: func() (urTty, error) {
			t.Fatal("an unbound preview reached the terminal")
			return nil, nil
		}}
		call := func(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
			if method != sidecar.DaemonMethodModelsSettings || confirmed {
				t.Fatalf("an unbound preview tried %s, confirmed %v", method, confirmed)
			}
			result.(*sidecar.DaemonModelsEgressPreview).NetworkId = fixture.networkId
			return nil
		}
		if err := runUrModelsSet(t.Context(), cli, fixture.selector, docopt.Opts{"--egress": "device"}, call); !errors.Is(err, errUrModelsEgressNetwork) {
			t.Fatalf("preview of %q with network %s: %v", fixture.selector, fixture.networkId, err)
		}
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
