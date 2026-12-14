//go:build !js && !ios && !android && !sdk_mobile_bind

// Fresh SDK connections to the actual MCP server. The holder and counts are
// synthetic. The CLI's decision to end a relay is covered in its own tests.
package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/urnetwork/sidecar"
)

// End the server side only. Neither the client's context nor its local
// endpoint is closed by the fixture until the SDK has seen EOF and returned.
func testEvsServerLoss(t *testing.T, env *testEvsToolEnv, session *gomcp.ClientSession, pipe *testEvsClientPipe) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := pipe.serverEnd.Close(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- session.Wait() }()
	select {
	case err := <-waited:
		if err != nil || !pipe.eof.Load() {
			t.Fatalf("old SDK session EOF %t, Wait %v", pipe.eof.Load(), err)
		}
	case <-ctx.Done():
		t.Fatalf("old SDK session did not end: %v", ctx.Err())
	}
	select {
	case <-pipe.served:
		if len(env.server.Sessions()) != 0 {
			t.Fatal("the old server retained a session")
		}
	case <-ctx.Done():
		t.Fatalf("old Serve did not return: %v", ctx.Err())
	}
	// Tools/list and resources/read have SDK caches. A tool invocation
	// requires a live connection even when the tool's schema is cached.
	_, err := session.CallTool(ctx, &gomcp.CallToolParams{Name: "evs_read", Arguments: map[string]any{
		"repo": env.general.String(), "path": "notes",
	}})
	if !errors.Is(err, gomcp.ErrConnectionClosed) || ctx.Err() != nil {
		t.Fatalf("call on ended session: %v, context: %v", err, ctx.Err())
	}
}

// Retain the same SDK client, offer, process, run and repo URIs. Each server
// must negotiate its own schema and return its own six reads.
func TestMcpEvsMeterReconnectSdk(t *testing.T) {
	const offered = testEvsReadExtension
	const other = "other.example/evs-read"
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		for _, pair := range []struct {
			name, before, after string
		}{
			{"enabled-to-disabled", offered, ""},
			{"enabled-to-different-id", offered, other},
			{"declined-to-enabled", other, offered},
			{"enabled-to-enabled", offered, offered},
		} {
			t.Run(version+"/"+pair.name, func(t *testing.T) {
				env := newTestEvsRepoEnv(t)
				for _, path := range []string{"notes", "zero", "large-count"} {
					env.putWith(env.general, path, "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
				}
				env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), HolderReachable: true})
				client := testEvsNamedClient(offered, testEvsReadSettings())

				readCount := func() int {
					repo := env.evs.repos[env.general]
					repo.stateLock.Lock()
					defer repo.stateLock.Unlock()
					return len(repo.readArgs)
				}
				connect := func(configured string) (*gomcp.ClientSession, *testEvsClientPipe) {
					t.Helper()
					catalog := NewMcpCatalog(env.server.settings.Mcp, env.clock, nil)
					addEvsTools(catalog)
					catalog.Install(env.server)
					env.resources = NewMcpResources(t.Context(), env.server)
					addEvsResource(env.resources, env.server)
					env.resources.Install()
					if configured != "" {
						profile := testEvsReadProfile(map[string]mcpEvsReadReport{
							"zero":        {complete: true},
							"large-count": {complete: true, relayed: 1<<53 + 1},
						})
						if err := env.server.enableEvsReadExtension(configured, profile); err != nil {
							t.Fatal(err)
						}
					}
					agreed := configured == offered
					before := readCount()
					session, pipe := testEvsConnectNamed(t, env, client, version, offered, agreed)
					wantExtensions := 0
					if agreed {
						wantExtensions = 1
					}
					if got := len(session.InitializeResult().Capabilities.Extensions); got != wantExtensions {
						t.Fatalf("server acknowledged %d extensions, want %d", got, wantExtensions)
					}

					// Check the negotiated schema and raw JSON in structured
					// output, tool text and resource text on both connections.
					unknown, zero, large := "3", "3", "3"
					if agreed {
						unknown, zero, large = "null", "0", "9007199254740993"
					}
					testEvsClientReadCounts(t, env, session, agreed, unknown, unknown)
					testEvsClientReadPathCounts(t, env, session, "zero", agreed, zero, zero)
					testEvsClientReadPathCounts(t, env, session, "large-count", agreed, large, large)
					if got := readCount() - before; got != 6 {
						t.Fatalf("session served %d repo reads, want 6", got)
					}
					return session, pipe
				}
				old, pipe := connect(pair.before)
				testEvsServerLoss(t, env, old, pipe)
				env.server = env.newServer()
				env.catalog.Install(env.server)
				fresh, _ := connect(pair.after)
				if fresh == old || fresh.InitializeResult() == old.InitializeResult() {
					t.Fatal("the replacement reused the old session or handshake")
				}
			})
		}
	}
}
