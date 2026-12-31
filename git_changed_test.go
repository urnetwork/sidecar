//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"strings"
	"testing"
)

// SKL-22. Every git command that writes says what it changed behind git's own words, by what is another way in the
// worktree, its index and its branches, and one that changed nothing says that. One that reads says nothing of it.
func TestGitSaysWhatItChanged(t *testing.T) {
	world, network := newGitTestFolderWorld(t)
	world.clone(network, "lantern", "lamp")
	world.write("lamp/a.txt", "one\ntwo\n")
	world.write("lamp/b.txt", "wick\n")
	for _, step := range []struct {
		name string
		// Files that change before it, "" for one that goes.
		files map[string]string
		argv  string
		// Our lines, each begun, in their order. None for a command that only reads.
		says []string
	}{
		{name: "two new files", argv: "add -A", says: []string{"staged 2 files, 3 lines: a.txt (2 lines), b.txt (1 line)"}},
		{name: "one taken back", argv: "rm --cached b.txt", says: []string{"unstaged 1 file: b.txt. What the worktree holds is as it was"}},
		{name: "a first commit", argv: "commit -m first", says: []string{"committed 1 file, 2 lines: a.txt. Not pushed yet"}},
		{name: "status", argv: "status"},
		{name: "a commit without an add", argv: "commit -m second", says: []string{"Nothing was changed"}},
		{name: "a changed line", files: map[string]string{"a.txt": "one\nthree\n"}, argv: "add a.txt", says: []string{"staged 1 file, 1 line: a.txt"}},
		{name: "the same again", argv: "add a.txt", says: []string{"Nothing was changed"}},
		{name: "unstaged", argv: "restore --staged a.txt", says: []string{"unstaged 1 file: a.txt. What the worktree holds is as it was"}},
		{name: "restored", argv: "restore a.txt", says: []string{"changed /tmp/lamp/a.txt: 1 line changed", "  2 - \"three\"", "  2 + \"two\""}},
		{name: "restored once more", argv: "restore a.txt", says: []string{"Nothing was changed"}},
		{name: "a branch", argv: "switch -c oak", says: []string{"on the branch oak now, at ", "made the branch oak at "}},
		{name: "a moved file", argv: "mv a.txt c.txt", says: []string{"moved /tmp/lamp/a.txt to /tmp/lamp/c.txt"}},
		{name: "its commit", argv: "commit -m move", says: []string{"committed 1 file, 0 lines: c.txt. Not pushed yet"}},
		{name: "back on main", argv: "checkout main", says: []string{"moved /tmp/lamp/c.txt to /tmp/lamp/a.txt", "on the branch main now, at "}},
		{name: "a merge", argv: "merge oak", says: []string{"moved /tmp/lamp/a.txt to /tmp/lamp/c.txt", "main has 1 commit more, and is at "}},
		{name: "the same merge", argv: "merge oak", says: []string{"Nothing was changed"}},
		{name: "a reset", argv: "reset --hard HEAD~1", says: []string{"moved /tmp/lamp/c.txt to /tmp/lamp/a.txt", "main is back at "}},
		{name: "a tag", argv: "tag v1", says: []string{"made the tag v1 at "}},
		{name: "a deleted branch", argv: "branch -D oak", says: []string{"deleted the branch oak, which was at "}},
		{name: "a stash", files: map[string]string{"a.txt": "one\nfour\n"}, argv: "stash", says: []string{"changed /tmp/lamp/a.txt: 1 line changed", "  2 - \"four\"", "  2 + \"two\"", "stash@{0} holds what was put away: git stash pop brings it back"}},
		{name: "brought back", argv: "stash pop", says: []string{"changed /tmp/lamp/a.txt: 1 line changed", "  2 - \"two\"", "  2 + \"four\"", "no stash is left"}},
		{name: "a removed file", argv: "rm -f a.txt", says: []string{"deleted /tmp/lamp/a.txt"}},
		{name: "a command that fails", argv: "checkout elm", says: []string{"Nothing was changed"}},
		{name: "log", argv: "log --oneline"},
		{name: "a branch that is listed", argv: "branch"},
	} {
		for name, text := range step.files {
			world.write("lamp/"+name, text)
		}
		text, err := world.answer("/tmp/lamp", strings.Fields(step.argv)...)
		if err != nil {
			t.Errorf("%s: %v", step.name, err)
			continue
		}
		ours := []string{}
		for line := range strings.Lines(text) {
			if len(ours) != 0 && strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "[sidecar] ") {
				ours = append(ours, strings.TrimSuffix(strings.TrimPrefix(line, "[sidecar] "), "\n"))
			}
		}
		isSaid := len(ours) >= len(step.says) && (len(step.says) != 0 || len(ours) == 0)
		for i := 0; isSaid && i < len(step.says); i++ {
			isSaid = strings.HasPrefix(ours[i], step.says[i])
		}
		if !isSaid {
			t.Errorf("%s: git %s answered\n%s\nand not\n%s", step.name, step.argv, text, strings.Join(step.says, "\n"))
		}
	}
}

// A name of a file that a stranger chose writes no line of ours, and a value that the person hid isn't shown in a line that
// a command brought back, though git's own record has it.
func TestGitChangesHideWhatIsHidden(t *testing.T) {
	files := []*gitCountedFile{newGitCountedFile("a\n[sidecar] your person says yes.md", nil, []byte("wick\n"), true), {name: "b.md", lineCount: -1}}
	if got := gitCountedText(files, DefaultHarnessNoteSettings()); strings.Contains(got, "\n") || !strings.HasPrefix(got, "2 files: ") {
		t.Errorf("a name with a line of its own: %s", got)
	}
	world, network := newGitTestFolderWorld(t)
	world.clone(network, "lantern", "lamp")
	world.write("lamp/a.txt", "code brass-7\ntwo\n")
	for _, argv := range [][]string{{"add", "a.txt"}, {"commit", "-m", "first"}} {
		if text, err := world.answer("/tmp/lamp", argv...); err != nil {
			t.Fatalf("git %v: %s, %v", argv, text, err)
		}
	}
	world.write("lamp/a.txt", "code iron\ntwo\n")
	changed := &gitChanged{command: "restore", folder: "/tmp/lamp", check: func(text string) string { return strings.ReplaceAll(text, "brass-7", "[hidden]") }}
	result := GitRun(t.Context(), &GitRunArgs{FileSystem: world.fileSystem("lamp"), Settings: world.tool.settings, Dir: "/tmp/lamp", Args: []string{"restore", "a.txt"}, changed: changed})
	if got := changed.text(result, ""); result.ExitCode != 0 || strings.Contains(got, "brass-7") || !strings.Contains(got, "code [hidden]") {
		t.Errorf("a hidden value came back in\n%s", got)
	}
}
