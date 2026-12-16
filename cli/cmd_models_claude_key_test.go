//go:build (darwin || linux) && !ios && !android && !ios_extension && !sdk_mobile_bind

package main

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// ur models settings reads a signed member's key through the registered daemon.
// Only the current Claude tier is active. Both retired entries survive both reads.
func TestUrModelsSettingsReadsClaudeKeyThroughDaemon(t *testing.T) {
	directory := shortTestDirectory(t)
	world := newTestUrFollowWorld(t, 1)
	network := world.networks[0]
	engines := enginenet.NewEngines(t, world.net, testUrHostedEnginesSettings())
	engines.OpenNetwork(network.NetworkId())
	running := world.host(network, nil)
	world.standing(running, network)
	if err := engines.Sync(world.ctx, network.NetworkId()); err != nil {
		t.Fatal(err)
	}
	keys, err := urDaemonGkmClient(running)
	if err != nil {
		t.Fatal(err)
	}
	member := network.Owner().MemberId
	vault, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: running, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &member,
	})
	if err != nil {
		t.Fatal(err)
	}
	evs, err := urDaemonEvsClient(running)
	if err != nil {
		t.Fatal(err)
	}
	const model = "chutes-qwen3.8-27b-tee-medium"
	const key = `{"version":1,"models":{"harness":{` +
		`"claude-code":{"opus":"chutes-qwen3.8-27b-tee-high"},` +
		`"cursor":{"model":"local-gemma-4-e4b-off"},` +
		`"claude":{"sonnet":"` + model + `"}}}}`
	write, err := evs.Repo(vault).WritePaths(world.ctx, &sidecar.EvsWritePathsArgs{
		Writes: []*sidecar.EvsPathWrite{{Path: sidecar.MemberHarnessConfigPath, Content: strings.NewReader(key)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(write.PathVersions) != 1 || write.PathVersions[0] == 0 {
		t.Fatal("no committed harness config version")
	}

	started := startTestUrDaemon(t, directory, nil)
	if addr := started.daemon.Addr(); addr.Network() != "unix" || addr.String() != started.socketPath {
		t.Fatal("the daemon opened the wrong endpoint")
	}
	if err := started.daemon.AddSidecar(network.NetworkId(), running); err != nil {
		t.Fatal(err)
	}
	target := &urDaemonNetwork{daemon: started.daemon}
	if err := registerUrDaemonMethods(started.daemon, "test", target, osKeyStoreKeyFile,
		func() []sidecar.SidecarHostCredentialStore { return nil }); err != nil {
		t.Fatal(err)
	}
	invoke := func(asJson bool) string {
		t.Helper()
		cli, stdout, stderr := newTestUrCli(started.socketPath)
		cli.cwd = func() (string, error) { return directory, nil }
		args := []string{"ur", "models", "settings"}
		if asJson {
			args = append(args, "--json")
		}
		args = append(args, "--network="+network.NetworkId().String())
		if code := cli.main(world.ctx, args); code != urExitOk || stderr.Len() != 0 {
			t.Fatalf("ur models settings exited %d with %d bytes on stderr", code, stderr.Len())
		}
		return stdout.String()
	}

	warnings := []string{"models.harness.claude-code is not known to this build", "models.harness.cursor is not known to this build"}
	var lines []string
	for _, line := range strings.Split(invoke(false), "\n") {
		if strings.HasPrefix(line, "harness ") || strings.HasPrefix(line, "passed over: ") {
			lines = append(lines, line)
		}
	}
	want := []string{"harness claude sonnet: " + model, "passed over: " + warnings[0], "passed over: " + warnings[1]}
	if !slices.Equal(lines, want) {
		t.Errorf("unexpected harness lines: %q", lines)
	}
	var settings sidecar.InferModelsSettings
	if err := json.Unmarshal([]byte(invoke(true)), &settings); err != nil {
		t.Fatal(err)
	}
	tiers := settings.Harness["claude"]
	if settings.Unreadable || len(settings.Harness) != 1 || len(tiers) != 1 || tiers["sonnet"] != model ||
		!slices.Equal(settings.Warnings, warnings) {
		t.Error("JSON settings lost the current Claude tier or activated a retired tier")
	}
	read, err := running.ModelsKey(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	config := read.Config
	if read.Unreadable || config == nil || config.Source != sidecar.MemberHarnessConfigSourceFile ||
		config.VaultId != vault || config.WriterSidecarId != running.Identity().SidecarId ||
		config.Version != write.PathVersions[0] || string(config.Bytes()) != key {
		t.Error("the CLI reads changed the signed member config or selected a different version")
	}
}
