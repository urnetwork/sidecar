//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Every way that a tool wrote a place, and that a model wrote it, means it over MCP too, and the answer has the one form
// (CO-253). The calls are the shapes of those that failed on 2026-12-29.
func TestEvsToolsTakeEveryNameOfAPlace(t *testing.T) {
	env := newTestEvsToolEnv(t)
	env.evs.names = map[sidecar.Id]string{env.general: "family"}
	env.putWith(env.general, "2026/visits.md", "on Saturday\n", env.tools.identity.SidecarId, testEvsCleanProvenance())
	conn := env.conn("2025-11-25")
	general := env.general.String()
	network := env.tools.identity.NetworkId.String()
	for _, arguments := range []map[string]any{
		{"path": "/evs/family/2026/visits.md"},
		{"path": "ur://plum-home/id:" + general + "/2026/visits.md"},
		{"path": "ur://" + network + "/id:" + general + "/2026/visits.md"},
		{"repo": "family", "path": "2026/visits.md"},
		{"repo": strings.ToUpper(strings.ReplaceAll(general, "-", "")), "path": "/2026/visits.md"},
		{"repo": general, "path": "/evs/family/2026/visits.md"},
	} {
		read := &mcpEvsReadOut{}
		envelope := testViewData(t, env.callTool(conn, "2025-11-25", "evs_read", arguments), read)
		if read.Repo != "family" || read.Path != "/evs/family/2026/visits.md" || read.Content != "on Saturday\n" || envelope.Source != "evs:"+general {
			t.Errorf("evs_read %v: %+v from %s", arguments, read, envelope.Source)
		}
	}
	for path, want := range map[string]string{"ur://plum-home/id:" + general: "/evs/family", "/evs/family/2026/": "/evs/family/2026"} {
		list := &mcpEvsListOut{}
		testViewData(t, env.callTool(conn, "2025-11-25", "evs_list", map[string]any{"path": path}), list)
		if list.Repo != "family" || list.Path != want {
			t.Errorf("evs_list %s: %+v", path, list)
		}
	}
	for path, want := range map[string]string{
		"visits.md": "/evs/<repository>/<path>", "/evs/zebra/visits.md": `no repository has the name or id "zebra"`, "ur://fig-home/family/visits.md": "ur://" + network + "/",
		"/evs/mail/visits.md": "mail_read",
	} {
		wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"path": path}), McpCodeInvalidArguments, want)
	}
	// the guard judges the place, not the text: a secret repo's file stays shut under each spelling
	env.evs.names[env.secret] = "keys"
	for _, path := range []string{"/evs/keys/a.txt", "ur://plum-home/keys/a.txt", "/evs/id:" + env.secret.String() + "/a.txt"} {
		if response := env.callTool(conn, "2025-11-25", "evs_read", map[string]any{"path": path}); response.Error == nil {
			t.Errorf("%s was read: %s", path, response.Result)
		}
	}
}

func TestEvsWritesNameOnePlace(t *testing.T) {
	env := newTestEvsToolEnv(t)
	env.evs.names = map[sidecar.Id]string{env.general: "family"}
	conn := env.conn("2025-11-25")
	written := &mcpEvsWriteOut{}
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{"path": "/evs/family/new.md", "content": "hello", "base_version": 0}), written)
	if written.Repo != "family" || written.Path != "/evs/family/new.md" || len(env.evs.repos[env.general].writes) != 1 {
		t.Errorf("evs_write: %+v", written)
	}
	start := env.general.String()[:8]
	env.evs.repos[env.general].children["2026"] = []string{"visits.md"}
	env.evs.repos[env.general].children[".ur"] = []string{"steps.md"}
	for _, one := range []struct {
		tool, want string
		arguments  map[string]any
	}{
		{tool: "evs_write", want: "main version", arguments: map[string]any{"path": "/evs/family@draft/new.md", "content": "x", "base_version": 0}},
		{tool: "evs_write", want: "ends with / is a folder", arguments: map[string]any{"path": "/evs/family/drafts/", "content": "x", "base_version": 0}},
		{tool: "evs_delete", want: "never the start of one", arguments: map[string]any{"path": "/evs/" + start + "/new.md", "base_version": 1}},
		{tool: "evs_delete", want: "ends with / is a folder", arguments: map[string]any{"path": "/evs/family/2026/", "base_version": 1}},
		{tool: "evs_delete", want: "a deletion is of one file", arguments: map[string]any{"path": "/evs/family/2026", "base_version": 1}},
		{tool: "evs_delete", want: "a deletion is of one file", arguments: map[string]any{"path": "/evs/family/.ur", "base_version": 1}},
	} {
		wantMcpError(t, env.callTool(conn, "2025-11-25", one.tool, one.arguments), McpCodeInvalidArguments, one.want)
	}
	if len(env.evs.repos[env.general].writes) != 1 {
		t.Error("a write went to a branch or a folder, or a deletion to one or by the start of an id")
	}
	// without its first /, a path that names its repository means the same
	testViewData(t, env.callTool(conn, "2025-11-25", "evs_write", map[string]any{"path": "evs/family/slash.md", "content": "hello", "base_version": 0}), written)
	if written.Path != "/evs/family/slash.md" {
		t.Errorf("evs_write: %+v", written)
	}
}

// A request for access goes to a person, so its repository is named whole; what directory_requests answers, it takes.
func TestDirectoryRequestNamesARepositoryAsEveryToolDoes(t *testing.T) {
	repoId := sidecar.NewId()
	call := &McpCall{places: sidecar.NewEvsPlaces(&sidecar.EvsPlacesArgs{
		Names: func() (map[sidecar.Id]string, error) { return map[sidecar.Id]string{repoId: "family"}, nil },
		Kinds: func() map[sidecar.Id]protocol.RepoKind {
			return map[sidecar.Id]protocol.RepoKind{repoId: protocol.RepoKind_REPO_KIND_GENERAL}
		},
	})}
	for _, target := range []string{"repo:family", "repo:" + repoId.String(), "repo:id:" + repoId.String(), "repo:/evs/family"} {
		if parsed, _, err := mcpDirectoryTarget(call, target, "reader"); err != nil || string(parsed.GetRepoId()) != string(repoId.Bytes()) {
			t.Errorf("%s: %+v, %v", target, parsed, err)
		}
	}
	for _, target := range []string{"repo:" + repoId.String()[:8], "repo:zebra", "repo:/evs/family/a.md", "repo:/evs"} {
		if _, _, err := mcpDirectoryTarget(call, target, "reader"); err == nil {
			t.Errorf("%s was taken", target)
		}
	}
}
