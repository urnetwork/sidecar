//go:build !js && !ios && !android && !sdk_mobile_bind

// Exercise the daemon's registered name search through a real MCP session.
package mcp

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A names partition with both a trusted and a foreign writer. The synthetic
// reserved path must never be listed, even with an explicit inclusion.
type testFindMcpRepo struct{ *fakeMcpEvsRepo }

// The caller has only an offline names snapshot, no readable file body.
func (self *testFindMcpRepo) FileNames(context.Context, []byte, bool) (*sidecar.FileNames, error) {
	return &sidecar.FileNames{Coverage: "offline", Files: []*sidecar.FileName{
		{Path: "notes.md", Kind: "file"},
		{Path: "other.md", Kind: "file", Tainted: true},
		{Path: ".ur-index/secret.md", Kind: "file"},
	}}, nil
}

// Offer the partition only through the same network that granted access.
type testFindMcpNetwork struct{ *fakeMcpEvsNetwork }

// A request for a nonexistent repository yields no reader.
func (self *testFindMcpNetwork) EvsRepo(id sidecar.Id) McpEvsRepo {
	if repo := self.repos[id]; repo != nil {
		return &testFindMcpRepo{fakeMcpEvsRepo: repo}
	}
	return nil
}

// The registered read returns only trusted names by default. Inclusion
// persists the run's taint, and revocation prevents any further listing.
func TestEvsFindCatalogTrust(t *testing.T) {
	env := newTestEvsRepoEnv(t)
	target := (&sidecar.GitRemoteUrl{Network: "example", RepoId: env.general}).String()
	env.evs.remotes = func(kinds map[sidecar.Id]protocol.RepoKind) map[sidecar.Id]sidecar.EvsRepoRemote {
		return map[sidecar.Id]sidecar.EvsRepoRemote{env.general: {Url: target}}
	}
	env.daemon.hostNetwork(env.networkId, &testFindMcpNetwork{fakeMcpEvsNetwork: env.evs})
	catalog := NewDaemonMcpCatalog(env.server, nil)
	if err := checkMcpCatalog(catalog); err != nil {
		t.Fatal(err)
	}
	catalog.Install(env.server)
	const version = "2025-11-25"
	conn := env.conn(version)
	args := map[string]any{"pattern": "*.md", "path": target}
	call := func() *testMcpResponse { return env.callTool(conn, version, "evs_find", args) }
	trusted := &mcpFindOut{}
	first := testViewData(t, call(), trusted)
	if first.Trust != McpTrustMember || len(trusted.Files) != 1 || trusted.Files[0].Path != "/evs/id:"+env.general.String()+"/notes.md" || trusted.Withheld != 1 || len(trusted.Coverage) != 1 || env.taintedOnDisk(env.runId) {
		t.Fatalf("trusted listing %s", first.Data)
	}
	// a model names the repository apart, which the schema doesn't say (CO-252)
	for _, repo := range []string{"id:" + env.general.String(), "/evs/id:" + env.general.String()} {
		apart := &mcpFindOut{}
		if testViewData(t, env.callTool(conn, version, "evs_find", map[string]any{"pattern": "*.md", "repo": repo}), apart); len(apart.Files) != 1 || apart.Files[0].Path != trusted.Files[0].Path {
			t.Errorf("a find in the repository %s: %+v", repo, apart)
		}
	}
	// where nothing is found, what is near stands among the lines of coverage, and no name that others wrote
	near := &mcpFindOut{}
	testViewData(t, env.callTool(conn, version, "evs_find", map[string]any{"pattern": "note", "path": target}), near)
	if told := strings.Join(near.Coverage, "\n"); len(near.Files) != 0 || !strings.Contains(told, `No name fits "note"`) || !strings.Contains(told, "notes") || strings.Contains(told, "other") {
		t.Errorf("a find of nothing: %+v", near)
	}
	args["untrusted"] = "include"
	included := &mcpFindOut{}
	second := testViewData(t, call(), included)
	if second.Trust != McpTrustUntrusted || len(included.Files) != 2 || !env.taintedOnDisk(env.runId) {
		t.Fatalf("tainted listing %s", second.Data)
	}
	for _, row := range included.Files {
		if !strings.HasPrefix(row.Path, McpUntrustedBegin) || !strings.HasSuffix(row.Path, McpUntrustedEnd) || strings.Contains(row.Path, "secret.md") {
			t.Fatalf("unexpected path %q", row.Path)
		}
	}
	env.tools.stateLock.Lock()
	env.tools.allowed = nil
	env.tools.stateLock.Unlock()
	if response := call(); response.Error == nil || response.Error.Message != errMcpNotAllowed.Message {
		t.Fatalf("a revoked read answers %+v, %s", response.Error, response.Result)
	}
}

// The tool's answer has every part that a find of names has, so that one which is added there isn't lost here.
func TestEvsFindAnswersEveryPart(t *testing.T) {
	names := func(answer any) []string {
		held := []string{}
		for field := range reflect.TypeOf(answer).Fields() {
			if field.IsExported() {
				name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
				held = append(held, name)
			}
		}
		return held
	}
	// what is near where nothing was found stands among the lines of coverage, as TestEvsFindCatalogTrust sees
	isNear := func(name string) bool { return name == "near" }
	if found, told := slices.DeleteFunc(names(sidecar.FileFindResult{}), isNear), names(mcpFindOut{}); !slices.Equal(found, told) {
		t.Errorf("a find has %v, and the tool answers %v", found, told)
	}
	found := &sidecar.FileFindResult{Coverage: []string{"plum: searched"}, Away: &sidecar.FileReposAway{Count: 2, Line: "2 repos not searched"}}
	if told := mcpFindOutOf(nil, nil, found, func(text string) string { return text }); told.Away != found.Away || !slices.Equal(told.Coverage, found.Coverage) {
		t.Errorf("the tool answers %+v", told)
	}
}
