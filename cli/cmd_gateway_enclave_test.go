// No socket, host credentials or listening process participates.
package main

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// Both previews ask only for the named harness. A missing listener
// proof must refuse before any token request or stdout write.
func TestContainerGatewayInstallAndTokenCommands(t *testing.T) {
	network := sidecar.NewId()
	requests := []sidecar.EnclaveContainerGrantRequest{}
	call := func(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
		if method != sidecar.EnclaveContainerGatewayGrantMethod || confirmed || len(spawnArgs) != 0 {
			t.Errorf("unexpected method %s", method)
			return errors.New("wrong method")
		}
		req := params.(*sidecar.EnclaveContainerGrantRequest)
		requests = append(requests, *req)
		*result.(*sidecar.EnclaveContainerGrant) = sidecar.EnclaveContainerGrant{
			NetworkId: network, Port: 31990, Harness: "codex", Agent: "codex", Container: true,
			Tiers:  map[string]string{"model": "engy-glm-5.2-high"},
			Models: []*sidecar.EnclaveContainerModel{{Name: "engy-glm-5.2-high", ContextWindow: 26000, Tools: true, Effort: "high"}},
		}
		return nil
	}
	args := &mcp.HarnessInstallArgs{Harness: "codex"}
	for _, preview := range []bool{true, false} {
		gateway, install, err := urContainerGatewayInstall(t.Context(), call, args, "", false, preview)
		if err != nil || gateway.Port != 31990 || gateway.NetworkId != network || gateway.Default ||
			gateway.Tiers["model"] != "engy-glm-5.2-high" || len(gateway.Models) != 1 || install.made {
			t.Fatal("wrong gateway", err)
		}
	}
	var stdout strings.Builder
	err := urContainerGatewayToken(t.Context(), call, &stdout, &sidecar.GatewayTokenParams{Harness: "codex"})
	if !errors.Is(err, sidecar.ErrGatewayListenerUnproven) || stdout.Len() != 0 {
		t.Fatal("unproven listener", err)
	}
	want := []sidecar.EnclaveContainerGrantRequest{{Harness: "codex", Preview: true}, {Harness: "codex"}, {Harness: "codex", Preview: true, Existing: true}}
	if !slices.Equal(requests, want) {
		t.Fatal(requests)
	}
	args.CloudKeyFile = "forbidden"
	if _, _, err := urContainerGatewayInstall(t.Context(), call, args, "", false, false); err == nil || len(requests) != len(want) {
		t.Fatal("imported a credential")
	}
}

// Claude Code's settings take the gateway only under the agent its install was asked for, and an import's setup asks for
// none (program_import_setup.go), so the grant's own label never stands for it.
func TestContainerGatewayInstallPlansClaude(t *testing.T) {
	const model = "engy-glm-5.2-high"
	call := func(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
		*result.(*sidecar.EnclaveContainerGrant) = sidecar.EnclaveContainerGrant{
			NetworkId: sidecar.NewId(), Port: 31990, Harness: "claude", Agent: "claude", Container: true,
			Tiers:  map[string]string{"opus": model, "sonnet": model, "haiku": model},
			Models: []*sidecar.EnclaveContainerModel{{Name: model, ContextWindow: 26000, Tools: true, Effort: "high"}},
		}
		return nil
	}
	for _, agent := range []string{"", "claude"} {
		args := &mcp.HarnessInstallArgs{
			Harness: "claude", Agent: agent, Instance: "default", Home: t.TempDir(), StateDirectory: t.TempDir(),
			UrPath: "/usr/local/bin/ur", Ingest: sidecar.DefaultSidecarSettings().Ingest,
		}
		gateway, _, err := urContainerGatewayInstall(t.Context(), call, args, "", false, false)
		if err != nil {
			t.Fatal(err)
		}
		args.Gateway = gateway
		plan, err := mcp.PlanHarnessInstall(args)
		if err != nil {
			t.Fatalf("an install for agent %q: %v", agent, err)
		}
		plan.Close()
	}
}

// A failed connection to the image's fixed socket cannot spawn a
// desktop daemon, consult a different instance or fall back to a key.
func TestContainerGatewayMissingSocket(t *testing.T) {
	cli := newUrCli()
	cli.container = true
	const path = "/run/ur/ur.sock"
	cli.socketPath = func(string) (string, error) { return path, nil }
	cli.spawnDaemon = func([]string) error { t.Fatal("spawn"); return nil }
	count := 0
	missing := errors.New("container socket missing")
	cli.dialDaemon = func(ctx context.Context, asked string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		count++
		if asked != path || hello.Mode != sidecar.DaemonModeControl {
			t.Fatal("foreign socket")
		}
		return nil, missing
	}
	if err := cli.callDaemon(t.Context(), sidecar.EnclaveContainerGatewayGrantMethod, nil, false, nil); !errors.Is(err, missing) || count != 1 {
		t.Fatal(err, count)
	}
}

// Codex's app server applies no profile, so an import's install makes the container's gateway Codex's own default.
func TestContainerGatewayInstallDefaultsCodex(t *testing.T) {
	const model = "engy-glm-5.2-high"
	call := func(ctx context.Context, method string, params any, confirmed bool, result any, spawnArgs ...string) error {
		grant := sidecar.EnclaveContainerGrant{
			NetworkId: sidecar.NewId(), Port: 31990, Harness: "codex", Agent: "codex", Container: true, Tiers: map[string]string{},
			Models: []*sidecar.EnclaveContainerModel{{Name: model, ContextWindow: 26000, Tools: true, Effort: "high"}},
		}
		for _, tier := range mcp.HarnessGatewayTiers("codex") {
			grant.Tiers[tier] = model
		}
		*result.(*sidecar.EnclaveContainerGrant) = grant
		return nil
	}
	home := t.TempDir()
	args := &mcp.HarnessInstallArgs{
		Harness: "codex", Instance: "default", Home: home, StateDirectory: t.TempDir(), UrPath: "/usr/local/bin/ur", Ingest: sidecar.DefaultSidecarSettings().Ingest,
	}
	for _, makeDefault := range []bool{false, true} {
		gateway, _, err := urContainerGatewayInstall(t.Context(), call, args, "", makeDefault, false)
		if err != nil {
			t.Fatal(err)
		}
		args.Gateway = gateway
		plan, err := mcp.PlanHarnessInstall(args)
		if err != nil {
			t.Fatalf("an install with the default %t: %v", makeDefault, err)
		}
		// the gateway's own profile always names it; Codex's config names it for every command
		index := slices.IndexFunc(plan.Files, func(file *mcp.HarnessFilePlan) bool {
			return strings.HasSuffix(filepath.ToSlash(file.Path), "/.codex/config.toml")
		})
		if index < 0 {
			t.Fatalf("an install with the default %t leaves Codex's config alone", makeDefault)
		}
		if named := strings.Contains("\n"+string(plan.Files[index].After), "\nmodel_provider = "); named != makeDefault {
			t.Errorf("with the default %t Codex's config names the provider %t:\n%s", makeDefault, named, plan.Files[index].After)
		}
		plan.Close()
	}
}
