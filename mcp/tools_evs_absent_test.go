//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// SKL-19. Over MCP too a repository or a path that isn't there is answered with what is. The calls are those that agents
// made. Nothing is told of what the caller can't read, and no text has a value that only the call had.
func TestEvsToolsAnswerWithWhatThereIs(t *testing.T) {
	env := newTestEvsToolEnv(t)
	env.evs.names = map[sidecar.Id]string{env.general: "club", env.vault: "family", env.secret: "keys", env.other: "zebra"}
	conn := env.conn("2025-11-25")
	club := env.evs.repos[env.general]
	club.children = map[string][]string{"": {"2026", "members.csv", ".ur-index"}, "2026": {"notes.md"}}
	club.listErrs = map[string]error{"trips": sidecar.ErrEvsPathAbsent, "trips/may": sidecar.ErrEvsPathAbsent}
	env.putWith(env.general, "2026/payments.csv", "a,b\n", env.tools.identity.SidecarId, testEvsCleanProvenance())
	for _, c := range []struct {
		tool, want string
		code       int64
		arguments  map[string]any
	}{
		{tool: "evs_list", arguments: map[string]any{"path": "/", "repo": "ur"}, code: McpCodeInvalidArguments,
			want: `no repository has the name or id "ur": there are "club" and "family"`},
		{tool: "evs_read", arguments: map[string]any{"path": "/evs/famly/visits.md"}, code: McpCodeInvalidArguments,
			want: `no repository has the name or id "famly": the nearest is "family"`},
		{tool: "evs_read", arguments: map[string]any{"path": "visits.md"}, code: McpCodeInvalidArguments,
			want: `which repository? Give the path as /evs/<repository>/<path>: there are "club" and "family"`},
		{tool: "evs_read", arguments: map[string]any{"path": "2026/payments", "repo": "club"}, code: McpCodeFailedPrecondition,
			want: `nothing stands at that path: the nearest is "/evs/club/2026/payments.csv"`},
		{tool: "evs_history", arguments: map[string]any{"path": "trips/may/costs.csv", "repo": "club"}, code: McpCodeFailedPrecondition,
			want: `nothing stands at that path: /evs/club holds "2026" and "members.csv"`},
		{tool: "evs_read", arguments: map[string]any{"path": "2026/payments.csv", "repo": "club", "version": 700}, code: McpCodeFailedPrecondition,
			want: "nothing stands at that path in that version: evs_history lists its versions"},
		{tool: "evs_read", arguments: map[string]any{"repo": "club", "version": 0}, code: McpCodeInvalidArguments,
			want: "path takes a file's path in the repository, as letters/spring.md: evs_list shows what there is"},
	} {
		response := env.callTool(conn, "2025-11-25", c.tool, c.arguments)
		wantMcpError(t, response, c.code, c.want)
		if text := response.Error.Message; !strings.HasSuffix(text, c.want) || strings.Contains(text, "zebra") || strings.Contains(text, "keys") {
			t.Errorf("%s %v answered %s", c.tool, c.arguments, text)
		}
	}
}

// A refusal that names files is checked for secrets as a result is, and isn't told where it can't be checked.
func TestEvsRefusalsNameNoSecret(t *testing.T) {
	env := newTestEvsToolEnv(t)
	env.evs.names = map[sidecar.Id]string{env.general: "club"}
	conn := env.conn("2025-11-25")
	club := env.evs.repos[env.general]
	club.children = map[string][]string{"": {"key-" + string(testToolCredential) + ".txt"}}
	missing := map[string]any{"path": "/evs/club/key.txt"}
	response := env.callTool(conn, "2025-11-25", "evs_read", missing)
	wantMcpError(t, response, McpCodeFailed, "holds a credential")
	if strings.Contains(response.Error.Message, string(testToolCredential)) {
		t.Error("the refusal told the credential")
	}
	club.children = map[string][]string{"": {"keys.txt"}}
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_read", missing), McpCodeFailedPrecondition, `the nearest is "/evs/club/keys.txt"`)
	env.tools.matcherErr = sidecar.ErrSidecarStoreLocked
	wantMcpError(t, env.callTool(conn, "2025-11-25", "evs_read", missing), errMcpLocked.Code, errMcpLocked.Message)
}

// A search of names that finds nothing says how its words were read and where it looked.
func TestFindThatFindsNothingSaysWhereItLooked(t *testing.T) {
	env := newTestEvsToolEnv(t)
	env.evs.names = map[sidecar.Id]string{env.general: "club", env.vault: "family"}
	found := env.places().NothingFound("visits OR costs", "")
	if text := strings.Join(found, " "); len(found) != 2 || !strings.HasPrefix(text, "Every word of the query has to fit") || !strings.Contains(text, "/evs/club") {
		t.Errorf("nothing found answers %q", text)
	}
	if found := env.places().NothingFound("visits", "/evs/club"); len(found) != 0 {
		t.Errorf("a search of one folder for one word answers %q", found)
	}
}

func (self *testEvsToolEnv) places() *sidecar.EvsPlaces {
	return sidecar.NewEvsPlaces(&sidecar.EvsPlacesArgs{
		Names: func() (map[sidecar.Id]string, error) { return self.evs.names, nil },
		Kinds: func() map[sidecar.Id]protocol.RepoKind {
			return map[sidecar.Id]protocol.RepoKind{self.general: protocol.RepoKind_REPO_KIND_GENERAL, self.vault: protocol.RepoKind_REPO_KIND_VAULT}
		},
	})
}
