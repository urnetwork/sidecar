//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

// A search over what this device's reads have shown.

import (
	"io"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A search confirms against the very version a read of this device showed, and no request is made for it.
func TestEvsReadsKeepTheirTextForSearch(t *testing.T) {
	world := newRgEvsFixture(t, protocol.RepoKind_REPO_KIND_GENERAL)
	client := world.repo.client
	read := func(args *EvsReadArgs) *EvsFileInfo {
		t.Helper()
		info, err := world.repo.ReadHead(t.Context(), args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	check := func(what string, info *EvsFileInfo, want string) {
		t.Helper()
		content, held := client.searchTexts.get(evsSearchTextKey{repoId: world.repo.repoId, refId: info.RefId, path: info.Path, version: info.Version})
		if held != (want != "") || string(content) != want {
			t.Fatalf("%s: %q is held, want %q", what, content, want)
		}
	}
	world.write(t, "a.txt", "alpha\n", false)
	check("a client no search runs on", read(&EvsReadArgs{Path: "a.txt"}), "")
	client.searchNames.Store(true)
	older := read(&EvsReadArgs{Path: "a.txt"})
	check("a read", older, "alpha\n")
	world.write(t, "a.txt", "omega\n", false)
	newer := read(&EvsReadArgs{Path: "a.txt", Fresh: true, Provenance: true})
	if newer.Version == older.Version {
		t.Fatalf("both reads showed version %d", newer.Version)
	}
	check("a read of the next version with who wrote it", newer, "omega\n")
	check("the version before", older, "alpha\n")
	client.searchTexts.forget(world.repo.repoId)
	check("an erasure", newer, "")
	client.settings.SearchTextMaxByteCount = int64(len("omega\n")) - 1
	check("a file past the bound", read(&EvsReadArgs{Path: "a.txt"}), "")
}
