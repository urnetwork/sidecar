// History of a removed path end to end on T2 (QD-672; question mail-m8-02-history-of-a-removed-path): an
// sidecar.EvsClient device against evsservice over FakeHost's stores, in a record repo, where every version's chain
// sits under a slot key of its own. A fresh reader's History of a path written three times and then removed walks the
// removal and every version below it, each with the slots its entry names, so an erasure of a removed path names
// every retained version's slot keys (§11.12's closure row). History's stop and alarm on a walk that does not descend
// are evs_history_test.go's, on the stand-in that repeats the removal.

package sidecartest

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestEvsHistoryOfARemovedPathWalksItsVersionsOnTheEngine(t *testing.T) {
	world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_RECORD)
	w := world.device("w", nil)
	for _, content := range []string{"one", "two", "three"} {
		if _, err := w.write("notes/a.md", bytes.Repeat([]byte("version "+content+"; "), 200)); err != nil {
			t.Fatalf("version %s: %v", content, err)
		}
	}
	if _, err := w.write("notes/a.md", nil); err != nil {
		t.Fatalf("the removal: %v", err)
	}
	fresh := world.device("r", nil)
	history, err := fresh.repo.History(world.ctx, &sidecar.EvsReadArgs{Path: "notes/a.md"})
	if err != nil {
		t.Fatal(err)
	}
	versions := []string{}
	for _, version := range history.Versions {
		label := fmt.Sprint(version.Version)
		if version.Removed {
			label += "/removed"
		}
		versions = append(versions, label)
	}
	if fmt.Sprint(versions) != "[4/removed 3 2 1]" {
		t.Fatalf("versions %v", versions)
	}
	slotIds := map[sidecar.Id]bool{}
	for _, version := range history.Versions[1:] {
		if len(version.SlotIds) == 0 {
			t.Fatalf("version %d names no slot", version.Version)
		}
		for _, slotId := range version.SlotIds {
			slotIds[slotId] = true
		}
	}
	if len(slotIds) < 1 {
		t.Fatalf("slots %v", slotIds)
	}
}

// A directory keeps no versions: evs answers a read by number at one that stands with the directory itself, whatever the
// number. History gives what stands there, or what it walked before the directory took the path, and calls no such answer
// tampering.
func TestEvsHistoryOfADirectoryRaisesNoAlarmOnTheEngine(t *testing.T) {
	world := newEpochWorldOf(t, protocol.RepoKind_REPO_KIND_GENERAL)
	w := world.device("w", nil)
	push := func(files map[string][]byte) {
		t.Helper()
		if _, err := w.writePaths(files); err != nil {
			t.Fatal(err)
		}
	}
	push(map[string][]byte{"docs/a.md": []byte("one"), "log": []byte("one"), "moved": []byte("one"), "notes/a.md": []byte("one")})
	push(map[string][]byte{"docs/b.md": []byte("one"), "log": []byte("two"), "moved": []byte("two"), "notes/b.md": []byte("one")})
	push(map[string][]byte{"docs/a.md": []byte("two"), "log": nil, "moved": []byte("three"), "notes": nil})
	push(map[string][]byte{"log/a.md": []byte("one"), "notes": []byte("one")})
	reader := world.device("r", nil)
	check := func(when string, args *sidecar.EvsReadArgs, want string) {
		t.Helper()
		history, err := reader.repo.History(world.ctx, args)
		if err != nil {
			t.Errorf("%s: %v", when, err)
			return
		}
		versions := []string{}
		for _, version := range history.Versions {
			label := fmt.Sprint(version.Version)
			if version.Removed {
				label += "/removed"
			}
			versions = append(versions, label)
		}
		if fmt.Sprint(versions) != want {
			t.Errorf("%s: versions %v", when, versions)
		}
		if alarms := reader.raised(); len(alarms) != 0 {
			t.Errorf("%s: alarms %v", when, alarms)
		}
	}
	check("a directory", &sidecar.EvsReadArgs{Path: "docs"}, "[2]")
	check("a directory by number", &sidecar.EvsReadArgs{Path: "docs", Version: 1}, "[]")
	check("a directory where a file was", &sidecar.EvsReadArgs{Path: "log"}, "[4]")
	check("a file where a directory was", &sidecar.EvsReadArgs{Path: "notes", Fresh: true}, "[4 3/removed 2 1]")

	// a directory takes the path while its file's versions are walked
	reads := 0
	world.setIntercept(func(device *epochDevice, request *http.Request) error {
		if device != reader || !strings.HasSuffix(request.URL.Path, "/read") {
			return nil
		}
		if reads += 1; reads == 2 {
			push(map[string][]byte{"moved": nil})
			push(map[string][]byte{"moved/a.md": []byte("one")})
		}
		return nil
	})
	check("a directory made meanwhile", &sidecar.EvsReadArgs{Path: "moved", Fresh: true}, "[3]")
	if reads < 2 {
		t.Errorf("%d reads", reads)
	}
}
