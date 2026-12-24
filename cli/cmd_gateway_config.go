// ur gateway config <harness> [--model=<name>] [--port=<port>] [--network=<net>] (DESIGN-COMPUTE §8.8, §8.3; Q-GW-6;
// GW-M12-07): the gateway's settings for a harness ur writes no files for, printed for the person to set. Each Chat
// Completions harness §8.8 names (OpenCode, Goose, Aider, Zed, Continue, Cline, Roo, pi) takes its key from a file or
// its environment with no command to renew it, so it is printed in the ur gateway run form (cmd_gateway_run.go): the
// harness runs under the runner, which gives it a base URL on a loopback port of its own and a session key, both in its
// environment alone, and relays each call under an hour-long token it renews, so no token outlives its hour and no
// credential reaches a file. A harness whose settings name a fixed URL takes the runner's --port. Codex and Claude Code
// are ur install's; Cursor is refused (Q-GW-2).
//
// The model is --model, else the models key's default (§16.4), and must be one this device's catalog offers. Each
// harness's settings are read from its documentation as of 2026-11-23 ([Rpt:bb]'s gateway_harness_compat.md), which
// the release's conformance run pins (§8.13). Nothing is written and no grant is made: ur gateway run makes the
// harness's grant at the agent's default budget where none stands.

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

func init() {
	registerUrGatewaySubcommand(&urGatewaySubcommand{
		words: []string{"config"},
		usage: "  ur gateway config <harness> [--model=<name>] [--port=<port>] [--network=<net>]",
		run:   runUrGatewayConfig,
	})
}

// What a printed config names in a fixed URL's port where --port names none: a placeholder the person fills.
const urGatewayConfigExamplePort = "<port>"

// One Chat Completions harness's settings: whether its settings name a fixed URL, so its runner takes --port, the command
// it runs as, and the lines that set it, each with <model>, <base_url> and <port> to fill.
type urGatewayConfigHarness struct {
	fixedUrl bool
	command  string
	lines    []string
}

// The Chat Completions harnesses §8.8 names, by the name ur gateway run takes.
var urGatewayConfigHarnesses = map[string]*urGatewayConfigHarness{
	"opencode": {command: "opencode", lines: []string{
		`in opencode.json, a provider using the OpenAI-compatible package, its baseURL "{env:` + sidecar.GatewayRunBaseUrlVariable + `}", its key "{env:` + sidecar.GatewayRunKeyVariable + `}", and a model <model>`,
	}},
	"goose": {command: "goose session", lines: []string{
		"set GOOSE_PROVIDER=openai and GOOSE_MODEL=<model>: Goose reads OPENAI_HOST and OPENAI_API_KEY, which the runner sets",
	}},
	"aider": {command: "aider --model openai/<model>", lines: []string{
		"Aider reads OPENAI_API_BASE and OPENAI_API_KEY, which the runner sets",
	}},
	"zed": {fixedUrl: true, command: "zed", lines: []string{
		`in Zed's settings.json, language_models.openai_compatible.ur with api_url "<base_url>" and available_models [{"name": "<model>"}]`,
		"Zed reads the provider's key from UR_API_KEY, which the runner sets",
	}},
	"continue": {fixedUrl: true, command: "code", lines: []string{
		"in Continue's config, a model with provider openai, apiBase <base_url> and model <model>",
		"its key is the runner's, which VS Code started under the runner holds as OPENAI_API_KEY",
	}},
	"cline": {fixedUrl: true, command: "code", lines: []string{
		"in Cline's OpenAI Compatible provider, the base URL <base_url> and the model <model>",
		"Cline keeps its key in its own settings: the runner's key works only while that run lasts, and is refused after",
	}},
	"roo": {fixedUrl: true, command: "code", lines: []string{
		"in Roo Code's OpenAI Compatible provider, the base URL <base_url> and the model <model>",
		"Roo keeps its key in its own settings: the runner's key works only while that run lasts, and is refused after",
	}},
	"pi": {fixedUrl: true, command: "pi", lines: []string{
		`in ~/.pi/agent/models.json, a provider with baseUrl "<base_url>", api "openai-completions" and a model with id "<model>"`,
		"its apiKey is the runner's, in the environment as " + sidecar.GatewayRunKeyVariable,
	}},
}

func runUrGatewayConfig(ctx context.Context, cli *urCli, options docopt.Opts) error {
	harness := urOptionString(options, "<harness>")
	network := urOptionString(options, "--network")
	switch {
	case harness == sidecar.HarnessModelsCodex || harness == sidecar.HarnessModelsClaudeCode:
		if err := mcp.HarnessGatewayRefusal(harness); err != nil {
			return err
		}
		cli.printf("%s takes the gateway's settings from its own files, which ur install %s --gateway writes and seals\n", harness, harness)
		return nil
	case slices.Contains(mcp.HarnessNames(), harness):
		return mcp.HarnessGatewayRefusal(harness)
	}
	config, ok := urGatewayConfigHarnesses[harness]
	if !ok {
		names := []string{}
		for name := range urGatewayConfigHarnesses {
			names = append(names, name)
		}
		slices.Sort(names)
		return fmt.Errorf("no gateway settings for %q: ur gateway config takes %s, and ur install codex --gateway sets Codex",
			sidecar.HarnessSanitizeLine(harness), strings.Join(names, ", "))
	}
	port := urGatewayConfigExamplePort
	if text := urOptionString(options, "--port"); text != "" {
		parsed, err := strconv.Atoi(text)
		if err != nil || parsed < 1 || 65535 < parsed {
			return errors.New("--port is a port number, 1 to 65535")
		}
		port = strconv.Itoa(parsed)
	}
	model, err := urGatewayConfigModel(ctx, cli, network, harness, urOptionString(options, "--model"))
	if err != nil {
		return err
	}
	baseUrl := "http://127.0.0.1:" + port + "/v1"
	fill := func(line string) string {
		return strings.NewReplacer("<model>", model, "<base_url>", baseUrl, "<port>", port).Replace(line)
	}
	run := "ur gateway run " + harness
	if config.fixedUrl {
		run += " --port=" + port
	}
	cli.printf("%s through the local gateway (DESIGN-COMPUTE §8.8): %s takes its key from a file or its environment, so it runs under ur gateway run\n", harness, harness)
	cli.printf("  run:       %s -- %s\n", run, fill(config.command))
	cli.printf("  model:     %s\n", model)
	cli.printf("  base url:  the runner's, %s, in %s and OPENAI_BASE_URL\n", baseUrl, sidecar.GatewayRunBaseUrlVariable)
	cli.printf("  key:       the runner's session key, in %s and OPENAI_API_KEY, for as long as the run lasts\n", sidecar.GatewayRunKeyVariable)
	for _, line := range config.lines {
		cli.printf("  settings:  %s\n", fill(line))
	}
	if config.fixedUrl && port == urGatewayConfigExamplePort {
		cli.printf("  port:      %s's settings name a fixed URL: choose a free port and give it to both, ur gateway config %s --port=<port> fills it in\n", harness, harness)
	}
	cli.printf("  grant:     ur gateway run makes %s's grant at its agent's default budget where none stands; ur gateway grants lists it\n", harness)
	return nil
}

// The model a printed config names: asked, else the models key's default, checked against the device's catalog; a
// placeholder, with a note, where neither names one.
func urGatewayConfigModel(ctx context.Context, cli *urCli, network string, harness string, asked string) (string, error) {
	model := asked
	if model == "" {
		settings := &sidecar.InferModelsSettings{}
		if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsSettings, &sidecar.DaemonModelsParams{Network: network}, false, settings); err != nil {
			return "", fmt.Errorf("the models key: %w", err)
		}
		model = settings.Default
	}
	if model == "" {
		cli.printf("no model named and the models key names no default: ur models lists the catalog, and --model=<name> names one\n")
		return "<model>", nil
	}
	listing := &sidecar.InferModelsListing{}
	if err := cli.callDaemon(ctx, sidecar.DaemonMethodModelsList, &sidecar.DaemonModelsListParams{Network: network}, false, listing); err != nil {
		return "", fmt.Errorf("the catalog: %w", err)
	}
	keys := &urProviderKeys{cli: cli, network: network}
	if err := urGatewayKeyRows(harness, listing, func() ([]*sidecar.ProviderKeyView, error) { return keys.list(ctx) }); err != nil {
		return "", err
	}
	if urGatewayCatalogEntry(listing, model) == nil {
		return "", fmt.Errorf("%s is not a model this device's catalog offers now: ur models lists them.%s", sidecar.HarnessSanitizeLine(model), urGatewayKeyHint(harness, model))
	}
	return model, nil
}
