//go:build !ios_extension && !sidecar_http && !js

// Session file links require both a current identity and an available secret matcher.
package sidecar

import (
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The display bound is not a search bound. Revoked paths, stale
// identities and other devices cannot contribute a resolved name.
func TestSessionSearchFilesBounded(t *testing.T) {
	device, agent, one, two := NewId(), NewId(), NewId(), NewId()
	held := &sessionSearchWorkspace{device: device, paths: map[Id]string{one: "notes/one.md", two: "notes/two.md"}}
	access := &sessionSearchAccess{secret: func(text []byte) bool { return string(text) == "secret.txt" }, workspaces: map[Id]*sessionSearchWorkspace{agent: held}, repos: map[fileScope]map[Id]string{}}
	files := &sessionSearchFiles{limit: 1, agent: &agent, access: access}
	link := &protocol.FileLink{Where: 2, Kind: 1, Who: 1, SidecarId: device.Bytes(), FileId: one.Bytes(), Path: "notes/before-rename.md"}
	add := func() string { return files.add(t.Context(), link) }
	if add() != "notes/one.md" || add() != "notes/one.md" {
		t.Fatal("renamed workspace link omitted")
	}
	link.FileId = two.Bytes()
	if add() != "notes/two.md" || !slices.Equal(files.paths, []string{"notes/one.md"}) {
		t.Fatal("display cap changed search")
	}
	link.FileId = NewId().Bytes()
	if add() != "" {
		t.Fatal("unknown id included")
	}
	link.FileId = one.Bytes()
	held.paths[one] = "secret.txt"
	if add() != "" {
		t.Fatal("secret included")
	}
	held.paths[one] = "notes/one.md"
	link.SidecarId = NewId().Bytes()
	if add() != "" {
		t.Fatal("different device included")
	}
	link.Where = 3
	if add() != "" {
		t.Fatal("unbound host folder included")
	}
	scope := fileScope{where: 1, repoId: NewId(), refId: NewId()}
	access.repos[scope] = nil
	link = &protocol.FileLink{Where: 1, Kind: 1, Who: 1, RepoId: scope.repoId.Bytes(), RefId: scope.refId.Bytes(), FileId: one.Bytes(), Path: "ur://n/private/file", Written: "file"}
	if add() != "" {
		t.Fatal("revoked repo link included")
	}
	access.repos[scope] = map[Id]string{one: "ur://n/private/now"}
	if add() != "ur://n/private/now" {
		t.Fatal("current repo spelling missing")
	}
}

// A session is found by a file its tools touched and no one named: the link stands in the call's own entry, not in the
// session's text (T9, DESIGN-COMPUTE §39.10). A call whose entry is flagged or gone names nothing.
func TestSessionSearchMatchesTheFilesACallTouched(t *testing.T) {
	agent, file, scope := NewId(), NewId(), fileScope{where: 1, repoId: NewId(), refId: NewId()}
	access := &sessionSearchAccess{secret: func([]byte) bool { return false }, repos: map[fileScope]map[Id]string{scope: {file: "ur://n/id:1/finance/2026-q3.md"}}}
	link := &protocol.FileLink{Where: 1, Kind: 3, Who: 2, AgentId: agent.Bytes(), RepoId: scope.repoId.Bytes(), RefId: scope.refId.Bytes(), FileId: file.Bytes(), Path: "finance/2026-q3.md", Written: "finance/2026-q3.md"}
	body, err := proto.Marshal(&protocol.ToolCallBody{ToolName: HarnessToolEvsWrite, Links: []*protocol.FileLink{link}})
	if err != nil {
		t.Fatal(err)
	}
	normalizer, err := indexNewNormalizer(indexLinkedTables())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		query string
		call  *RecordReadEntry
		found bool
	}{
		{query: "2026-q3", call: &RecordReadEntry{State: RecordEntryLive, Body: body}, found: true},
		{query: "2026-q4", call: &RecordReadEntry{State: RecordEntryLive, Body: body}},
		{query: "2026-q3", call: &RecordReadEntry{State: RecordEntryLive, Body: body, Flagged: true}},
		{query: "2026-q3", call: &RecordReadEntry{State: RecordEntryErased}},
	} {
		query, err := searchParseQuery(c.query, normalizer)
		if err != nil {
			t.Fatal(err)
		}
		files := &sessionSearchFiles{limit: 1, agent: &agent, access: access}
		matched, _, _, err := sessionSearchMatchFiles(t.Context(), &SessionRunView{}, normalizer, query, files, sessionSearchTouched([]*RecordReadEntry{c.call}))
		if err != nil || matched != c.found {
			t.Errorf("a search of %q over a call in state %v, flagged %t, found %t: %v", c.query, c.call.State, c.call.Flagged, matched, err)
		}
	}
}

// An unavailable matcher excludes names while signed text searches continue.
// With the real matcher, a current file resolves only within its own agent.
func TestSessionSearchFilesRequirePolicy(t *testing.T) {
	core, workspace, agent := testFileEditorHost(t)
	snapshot := workspace.names.snapshot()
	row := snapshot.paths["notes.md"]
	link := &protocol.FileLink{Where: 2, Kind: 1, Who: 1, SidecarId: snapshot.deviceId.Bytes(), FileId: row.file.FileId.Bytes(), Path: "old.md"}
	noPolicy := &Sidecar{settings: &SidecarSettings{}}
	files := &sessionSearchFiles{limit: 1, agent: &agent, access: noPolicy.sessionFileAccess()}
	if files.add(t.Context(), link) != "" || len(files.paths) != 0 {
		t.Fatal("a name escaped without the credential filter")
	}
	files.access = core.sessionFileAccess()
	if got := files.add(t.Context(), link); got != "notes.md" {
		t.Fatalf("held name %q", got)
	}
	other := NewId()
	files.agent = &other
	if files.add(t.Context(), link) != "" {
		t.Fatal("another agent inherited the path")
	}
}
