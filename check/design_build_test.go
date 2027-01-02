//go:build sidecar_check

// DESIGN.md and DESIGN-DEFER.md are generated: design/source/build.sh writes both from design/source. An
// edit to a document alone reads well until the next build, which drops it without a word, and an edit to a
// source alone reaches no reader. So this rule runs the build in a temporary folder and holds the committed
// documents to it, byte for byte. Only a host without python3, which the build runs on, skips it.

package check

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The sources, the build and the documents it writes stay at the repository's top (§4.9).
const (
	designDirectoryName  = "design"
	designSourceName     = "source"
	designBuildPath      = "design/source/build.sh"
	designExcerptBefore  = 40
	designExcerptAfter   = 120
	designBuildDirection = "Edit both. First carry what the document alone holds into design/source (sections/, defer/, " +
		"or asm/ for the registers and appendices), since the build writes over it. Then run design/source/build.sh, " +
		"which writes DESIGN.md and DESIGN-DEFER.md, and commit sources and documents together. " +
		"design/source/build.sh OUT.md, with OUT.md in a folder of its own, builds without writing over either"
)

// What the build writes.
var designDocumentNames = []string{"DESIGN.md", "DESIGN-DEFER.md"}

// The document whose register totals alone the build writes.
const designTotalsName = "DESIGN-COMPUTE.md"

// Lays out in directory what the build reads: a copy of design/source, since the build keeps its intermediate
// files there, a copy of the document whose totals it writes, and links to the rest of design/ and to everything
// beside it, which the documents' links lead to, but for the two documents it writes.
func layDesignBuild(topDirectory string, directory string) error {
	sourcePath := filepath.Join(designDirectoryName, designSourceName)
	if err := os.CopyFS(filepath.Join(directory, sourcePath), os.DirFS(filepath.Join(topDirectory, sourcePath))); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(topDirectory, designDirectoryName))
	if err != nil {
		return err
	}
	names := []string{}
	for _, entry := range entries {
		if entry.Name() != designSourceName {
			names = append(names, filepath.Join(designDirectoryName, entry.Name()))
		}
	}
	if entries, err = os.ReadDir(topDirectory); err != nil {
		return err
	}
	for _, entry := range entries {
		switch name := entry.Name(); {
		case name == ".git" || name == designDirectoryName || slices.Contains(designDocumentNames, name):
		case name == designTotalsName:
			content, err := os.ReadFile(filepath.Join(topDirectory, name))
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(directory, name), content, 0o600); err != nil {
				return err
			}
		default:
			names = append(names, name)
		}
	}
	for _, name := range names {
		if err := os.Symlink(filepath.Join(topDirectory, name), filepath.Join(directory, name)); err != nil {
			return err
		}
	}
	return nil
}

// The text around offset, within its line: a paragraph of the design is one line, of thousands of bytes.
func designExcerpt(text []byte, offset int) string {
	start := max(offset-designExcerptBefore, 1+bytes.LastIndexByte(text[:offset], '\n'))
	end := min(offset+designExcerptAfter, len(text))
	if newline := bytes.IndexByte(text[offset:end], '\n'); 0 <= newline {
		end = offset + newline
	}
	return strings.ToValidUTF8(string(text[start:end]), "")
}

// Whether the documents in topDirectory are what its sources build, and a finding for each that is not. The
// build runs in directory, which starts empty, and writes nothing in topDirectory.
func designBuildFindings(topDirectory string, directory string) []string {
	if err := layDesignBuild(topDirectory, directory); err != nil {
		return []string{findingf("laying out the design's build: %v", err)}
	}
	if output, err := exec.Command("sh", filepath.Join(directory, designBuildPath)).CombinedOutput(); err != nil {
		return []string{findingf("%s fails: %v\n%s", designBuildPath, err, output)}
	}
	findings := []string{}
	for _, name := range append(slices.Clone(designDocumentNames), designTotalsName) {
		committed, err := os.ReadFile(filepath.Join(topDirectory, name))
		if name == designTotalsName && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			findings = append(findings, findingf("reading the committed document: %v; %s writes it", err, designBuildPath))
			continue
		}
		built, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			findings = append(findings, findingf("reading what %s wrote: %v", designBuildPath, err))
			continue
		}
		if bytes.Equal(committed, built) {
			continue
		}
		offset := 0
		for offset < min(len(committed), len(built)) && committed[offset] == built[offset] {
			offset += 1
		}
		findings = append(findings, findingf("%s is not what design/source builds, first at line %d:\n  the document: %s\n  the build:    %s\n%s",
			name, 1+bytes.Count(committed[:offset], []byte("\n")), designExcerpt(committed, offset), designExcerpt(built, offset), designBuildDirection))
	}
	return findings
}

func TestDesignIsWhatItsSourcesBuild(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("design/source/build.sh runs on python3, which this host lacks, so nothing compared DESIGN.md with its sources: %v", err)
	}
	failFindings(t, "design build", designBuildFindings(openThisCheckout(t).topDirectory, t.TempDir()))
}

// A repository's top whose build copies one section, and what it built last.
func plantDesignBuild(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	if err := os.MkdirAll(filepath.Join(directory, "design/source/sections"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		designBuildPath: "set -eu\nsource=$(cd \"$(dirname \"$0\")\" && pwd)\ntop=$source/../..\n" +
			"cat \"$source/sections/01.md\" \"$top/OTHER.md\" > \"$top/DESIGN.md\"\necho deferred > \"$top/DESIGN-DEFER.md\"\n",
		"design/source/sections/01.md": "One.\nTwo, decided.\n",
		"OTHER.md":                     "Beside it.\n",
		"DESIGN.md":                    "One.\nTwo, decided.\nBeside it.\n",
		"DESIGN-DEFER.md":              "deferred\n",
	} {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

func TestDesignBuildPassesWhatItBuilt(t *testing.T) {
	failFindings(t, "design build", designBuildFindings(plantDesignBuild(t), t.TempDir()))
}

// Each side edited alone is refused, the finding naming the place and the command, and the run changes neither.
func TestDesignBuildRefusesAnEditOfOneSide(t *testing.T) {
	for _, edit := range []struct {
		name string
		text string
		want string
	}{
		{name: "DESIGN.md", text: "One.\nTwo, amended.\nBeside it.\n", want: "DESIGN.md is not what design/source builds, first at line 2"},
		{name: "DESIGN.md", text: "One.\nTwo, decided.\nBeside it.\nThree.\n", want: "DESIGN.md is not what design/source builds, first at line 4"},
		{name: "DESIGN-DEFER.md", text: "", want: "DESIGN-DEFER.md is not what design/source builds, first at line 1"},
		{name: "design/source/sections/01.md", text: "One.\n", want: "DESIGN.md is not what design/source builds, first at line 2"},
	} {
		directory := plantDesignBuild(t)
		if err := os.WriteFile(filepath.Join(directory, edit.name), []byte(edit.text), 0o600); err != nil {
			t.Fatal(err)
		}
		findings := designBuildFindings(directory, t.TempDir())
		wantFindings(t, findings, edit.want)
		wantFindings(t, findings, "Then run design/source/build.sh, ")
		if kept, err := os.ReadFile(filepath.Join(directory, edit.name)); err != nil || string(kept) != edit.text {
			t.Errorf("%s holds %q after the check, not the edit (%v)", edit.name, kept, err)
		}
	}
}

func TestDesignBuildRefusesAMissingDocument(t *testing.T) {
	directory := plantDesignBuild(t)
	if err := os.Remove(filepath.Join(directory, "DESIGN-DEFER.md")); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, designBuildFindings(directory, t.TempDir()), "design/source/build.sh writes it")
}

// A build that stops, as on a decision with no register row, has compared nothing.
func TestDesignBuildRefusesABuildThatFails(t *testing.T) {
	directory := plantDesignBuild(t)
	if err := os.WriteFile(filepath.Join(directory, designBuildPath), []byte("echo no row for D-ONE-1 >&2\nexit 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantFindings(t, designBuildFindings(directory, t.TempDir()), "no row for D-ONE-1")
}
