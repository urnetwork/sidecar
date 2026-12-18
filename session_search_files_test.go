//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"slices"
	"testing"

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
