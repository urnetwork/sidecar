//go:build !ios_extension && !sidecar_http

// GIT-M13-06's line merge tests (DESIGN-COMPUTE §13.5's merge row): hand vectors for each rule of the three-way merge
// (a clean merge, a conflict's diff3 markers, touching changes, the same change on both sides, a last line with no
// end, CRLF markers, an empty base), and texts drawn from a fixed seed merged alike by stock git's merge-file with
// diff3 and the histogram matching its merges use, where the host has git.

package sidecar

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Merges three texts with the default settings and the labels ours, base and theirs.
func gitTestMergeText(base string, ours string, theirs string) (string, int) {
	settings := DefaultGitSettings()
	result := gitMergeText(&gitMergeTextArgs{
		Base: []byte(base), Ours: []byte(ours), Theirs: []byte(theirs), OursLabel: "ours", BaseLabel: "base", TheirsLabel: "theirs",
		MarkerLength: settings.MergeMarkerLength, Settings: settings,
	})
	return string(result.Content), len(result.Regions)
}

func TestMergeTextVectors(t *testing.T) {
	for _, vector := range []struct {
		name      string
		base      string
		ours      string
		theirs    string
		merged    string
		conflicts int
	}{
		{
			name: "apart", base: "1\n2\n3\n4\n5\n", ours: "one\n2\n3\n4\n5\n", theirs: "1\n2\n3\n4\nfive\n",
			merged: "one\n2\n3\n4\nfive\n",
		},
		{
			name: "conflict", base: "a\nb\nc\n", ours: "a\nB1\nc\n", theirs: "a\nB2\nc\n",
			merged:    "a\n<<<<<<< ours\nB1\n||||||| base\nb\n=======\nB2\n>>>>>>> theirs\nc\n",
			conflicts: 1,
		},
		{
			name: "touching", base: "1\n2\n3\n4\n", ours: "1\ntwo\n3\n4\n", theirs: "1\n2\nthree\n4\n",
			merged:    "1\n<<<<<<< ours\ntwo\n3\n||||||| base\n2\n3\n=======\n2\nthree\n>>>>>>> theirs\n4\n",
			conflicts: 1,
		},
		{
			name: "alike", base: "1\n2\n3\n4\n5\n6\n", ours: "1\nsame\n3\n4\n5\n6\n", theirs: "1\nsame\n3\n4\n5\nsix\n",
			merged: "1\nsame\n3\n4\n5\nsix\n",
		},
		{
			name: "one side", base: "x\n", ours: "x\n", theirs: "y\n", merged: "y\n",
		},
		{
			name: "no end", base: "a\nlast", ours: "a\nlast, ours", theirs: "a\nlast, theirs",
			merged:    "a\n<<<<<<< ours\nlast, ours\n||||||| base\nlast\n=======\nlast, theirs\n>>>>>>> theirs\n",
			conflicts: 1,
		},
		{
			name: "crlf", base: "a\r\nb\r\nc\r\n", ours: "a\r\nB1\r\nc\r\n", theirs: "a\r\nB2\r\nc\r\n",
			merged:    "a\r\n<<<<<<< ours\r\nB1\r\n||||||| base\r\nb\r\n=======\r\nB2\r\n>>>>>>> theirs\r\nc\r\n",
			conflicts: 1,
		},
		{
			name: "empty base", base: "", ours: "ours\n", theirs: "theirs\n",
			merged:    "<<<<<<< ours\nours\n||||||| base\n=======\ntheirs\n>>>>>>> theirs\n",
			conflicts: 1,
		},
	} {
		merged, conflicts := gitTestMergeText(vector.base, vector.ours, vector.theirs)
		if merged != vector.merged || conflicts != vector.conflicts {
			t.Errorf("%s: merged %q with %d conflicts, want %q with %d", vector.name, merged, conflicts, vector.merged, vector.conflicts)
		}
	}
}

// A text of count lines drawn from a small alphabet, so lines repeat, sometimes with no end on its last line.
func gitTestDrawText(random *rand.Rand, count int) string {
	alphabet := []string{"a", "b", "c", "}", "", "{", "x = 1", "return"}
	lines := make([]string, count)
	for i := range lines {
		lines[i] = alphabet[random.IntN(len(alphabet))]
	}
	text := strings.Join(lines, "\n")
	if 0 < count && random.IntN(5) != 0 {
		text += "\n"
	}
	return text
}

// side drawn from base by a few edits: lines replaced, removed and added.
func gitTestDrawEdit(random *rand.Rand, base string) string {
	lines := strings.SplitAfter(base, "\n")
	if 0 < len(lines) && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	edits := 1 + random.IntN(3)
	for range edits {
		at := 0
		if 0 < len(lines) {
			at = random.IntN(len(lines) + 1)
		}
		switch random.IntN(3) {
		case 0:
			if at < len(lines) {
				lines[at] = fmt.Sprintf("edit %d\n", random.IntN(4))
			}
		case 1:
			if at < len(lines) {
				lines = append(lines[:at], lines[at+1:]...)
			}
		default:
			lines = append(lines[:at], append([]string{fmt.Sprintf("added %d\n", random.IntN(4))}, lines[at:]...)...)
		}
	}
	return strings.Join(lines, "")
}

// Texts drawn from a fixed seed merge alike in stock git's merge-file (diff3, histogram) and here, where the host's git
// is 2.44 or later, the first whose merge-file takes the algorithm.
func TestMergeTextAgainstStockGit(t *testing.T) {
	gitPath := gitTestStockGit(t)
	gitTestNeedsGit(t, gitPath, 2, 44, "merge-file --diff-algorithm")
	dir := t.TempDir()
	// the bundled git's algorithm, which an older git's merge-file cannot be asked for (2.34's and 2.43's cannot)
	if usage, _ := exec.Command(gitPath, "merge-file", "-h").CombinedOutput(); !strings.Contains(string(usage), "diff-algorithm") {
		t.Skip("this host's git merge-file takes no --diff-algorithm")
	}
	random := rand.New(rand.NewPCG(13, 6))
	for trial := range 300 {
		base := gitTestDrawText(random, random.IntN(12))
		ours, theirs := gitTestDrawEdit(random, base), gitTestDrawEdit(random, base)
		for name, content := range map[string]string{"base": base, "ours": ours, "theirs": theirs} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		command := exec.Command(gitPath, "merge-file", "-p", "--diff3", "--diff-algorithm=histogram", "-L", "ours", "-L", "base", "-L", "theirs", "ours", "base", "theirs")
		command.Dir = dir
		command.Env = []string{"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
		want, err := command.Output()
		wantConflicts := 0
		if exit, ok := err.(*exec.ExitError); ok {
			wantConflicts = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		merged, conflicts := gitTestMergeText(base, ours, theirs)
		if merged != string(want) || conflicts != wantConflicts {
			t.Fatalf("trial %d: base %q ours %q theirs %q:\n--- stock git (%d)\n%s--- bundled git (%d)\n%s", trial, base, ours, theirs, wantConflicts, want, conflicts, merged)
		}
	}
}
