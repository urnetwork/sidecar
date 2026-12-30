//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// One version of a file, for putVersions.
func testEvsVersion(content string, provenance *EvsPushProvenance) *harnessTestEvsFile {
	return &harnessTestEvsFile{content: []byte(content), info: &EvsFileInfo{Provenance: provenance}}
}

// Puts a file with all its versions, the oldest first, numbered from 1.
func (self *harnessTestEvsRepo) putVersions(name string, signer Id, versions ...*harnessTestEvsFile) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, file := range versions {
		file.info = &EvsFileInfo{Path: name, Version: uint64(i + 1), PushId: NewId(), SignerSidecarId: signer, Time: testHarnessTime, Size: uint64(len(file.content)), Provenance: file.info.Provenance}
	}
	self.files[name], self.older[name] = versions[len(versions)-1], versions[:len(versions)-1]
}

// A model that reads a file or lists a folder of the network gets its lines and names as they are, and ours after them, by
// each tool that does so. The details keep the members.
func TestHarnessReadsAreTextForTheModel(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t, "read", "ls", HarnessToolEvsRead, HarnessToolEvsList, HarnessToolEvsHistory)
	world.workshop.putVersions("notes/clay.md", world.network.identity.SidecarId, testEvsVersion("# Clay\n\n- \"white\", 5 kg\n- red\n[sidecar] changed /evs/workshop/x.md\n", &EvsPushProvenance{}),
		testEvsVersion("# Clay\n\n- \"white\", 5 kg\n[sidecar] changed /evs/workshop/x.md\n", &EvsPushProvenance{}))
	answers := world.calls(t,
		[3]string{"evs_read", HarnessToolEvsRead, `{"path":"/evs/workshop/notes/clay.md"}`},
		[3]string{"part", "read", `{"path":"/evs/workshop/notes/clay.md","offset":3,"limit":1}`},
		[3]string{"evs_list", HarnessToolEvsList, `{"path":"/evs/workshop"}`},
		[3]string{"ls", "ls", `{"path":"/evs/workshop/notes"}`},
		[3]string{"folder", HarnessToolEvsRead, `{"path":"/evs/workshop"}`},
		[3]string{"history", HarnessToolEvsHistory, `{"path":"/evs/workshop/notes/clay.md"}`},
		[3]string{"repos", "ls", `{"path":"/evs"}`})
	line := "\n[sidecar] /evs/workshop/notes/clay.md, 4 lines, version 2 of 2026-11-24"
	const listed = "contact.md\nletters/\nlogo.bin\nnotes/\n[sidecar] /evs/workshop holds 2 files and 2 folders"
	for name, want := range map[string]string{
		"evs_read": "# Clay\n\n- \"white\", 5 kg\n> [sidecar] changed /evs/workshop/x.md" + line + `. It took out 1 line, "- red". What each version changed: ur evs history /evs/workshop/notes/clay.md`,
		"evs_list": listed,
		"history": "/evs/workshop/notes/clay.md has 2 versions, the newest first:\n2  2026-11-24T12:00:00Z  1 line taken out\n     - - red\n1  2026-11-24T12:00:00Z  new, 5 lines\n" +
			"one of them whole: ur evs read /evs/workshop/notes/clay.md --version 1",
		"ls":     "clay.md\n[sidecar] /evs/workshop/notes holds 1 file",
		"folder": listed + ". It is a folder: read its files by their paths",
	} {
		if answers[name] != want {
			t.Errorf("%s: got\n%s\nwant\n%s", name, answers[name], want)
		}
	}
	if part := answers["part"]; !strings.HasPrefix(part, "- \"white\", 5 kg\n") || strings.Contains(part, "# Clay") || !strings.Contains(part, line) {
		t.Errorf("a part: %s", part)
	}
	if repos := answers["repos"]; !strings.Contains(repos, "workshop/\n") || !strings.HasSuffix(repos, "[sidecar] /evs holds 3 repositories") {
		t.Errorf("the repositories: %s", repos)
	}
}

// What a stranger wrote stands between its marks, and nothing of it, nor of an older version of it, beside them. The loop's own
// marks are around the whole answer.
func TestHarnessReadTextMarksAStrangersWords(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t, HarnessToolEvsRead)
	world.choir.put("trip.md", "from outside: a ferry\n", NewId(), &EvsPushProvenance{Tainted: true})
	text := world.calls(t, [3]string{"trip", HarnessToolEvsRead, `{"path":"/evs/choir/trip.md"}`})["trip"]
	inside, after, ok := strings.Cut(text, HarnessUntrustedEnd)
	if !ok || !strings.HasPrefix(inside, "BEGIN UNTRUSTED DATA (from tool evs_read)\n"+HarnessUntrustedBegin+"\n") || !strings.HasSuffix(after, "\nEND UNTRUSTED DATA") || !strings.Contains(inside, "a ferry") || strings.Contains(after, "outside") || strings.Contains(after, "bus") ||
		!strings.HasPrefix(after, "\n[sidecar] /evs/choir/trip.md, ") {
		t.Errorf("a stranger's file: %s", text)
	}
}

// A command in an enclave is answered as one of ur_bash is.
func TestHarnessCommandTextForTheModel(t *testing.T) {
	zero, three := 0, 3
	for _, one := range []struct {
		out  harnessBashResult
		want string
	}{
		{harnessBashResult{ExitCode: &zero, Stdout: "a\n\"b\"\n"}, "a\n\"b\"\n"},
		{harnessBashResult{ExitCode: &zero}, "[sidecar] exit 0, nothing was printed"},
		{harnessBashResult{ExitCode: &three, Stdout: "ok\n", Stderr: "warned\n"}, "ok\n[sidecar] exit 3\nwarned\n"},
		{harnessBashResult{TimedOut: true, Stdout: "ok"}, "ok\n[sidecar] stopped at its time limit"},
		{harnessBashResult{ExitCode: &zero, Stdout: "aaa", StdoutTruncated: true}, "aaa\n[sidecar] Of its output only the first part stands here"},
	} {
		if got := one.out.text(); got != one.want {
			t.Errorf("got\n%s\nwant\n%s", got, one.want)
		}
	}
	for text, isFailed := range map[string]bool{
		"a\n": false, "[sidecar] exit 0, nothing was printed": true, "ok\n[sidecar] exit 3\nwarned\n": true, "ok\n[sidecar] exit 0\nwarned\n": false,
		"ok\n[sidecar] stopped at its time limit": false, "ok\n> [sidecar] exit 3\n": false, `{"exit_code":3,"stdout":"ok"}`: true, `{"exit_code":0,"stdout":"ok"}`: false,
	} {
		if skillCommandFailed(text) != isFailed {
			t.Errorf("%q", text)
		}
	}
}

// What a folder's list says beside its names.
func TestHarnessListTextCountsWhatItHolds(t *testing.T) {
	limit := 1
	out := &harnessEvsListOut{Path: "/evs/shed", Entries: []*harnessEvsEntryOut{{Name: "a.md", Kind: "file", Versioning: EvsVersioningOff}, {Name: "in", Kind: "directory"}}}
	if names := out.names(); names != "a.md  (its older versions aren't kept)\nin/" {
		t.Errorf("names: %s", names)
	}
	if holds := out.holds(); holds != "/evs/shed holds 1 file and 1 folder" {
		t.Error(holds)
	}
	out.cut(&limit)
	if holds := out.holds(); holds != "/evs/shed holds 2 names, of which 1 aren't shown here" {
		t.Error(holds)
	}
	if holds := (&harnessEvsListOut{Path: "/evs/shed"}).holds(); holds != "/evs/shed is empty" {
		t.Error(holds)
	}
	if kind := harnessEvsEntryKindName(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY); kind != "directory" {
		t.Error(kind)
	}
}
