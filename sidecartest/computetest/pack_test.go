//go:build !js

package computetest_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The commit packReader pins every pack at.
var packCommit = strings.Repeat("c4", 20)

// What an import reads through: one pack as a repository's archive, and a file site for everything else. It is also the
// member's policy, which allows all.
type packReader struct {
	files computetest.FakePackFiles
	site  *computetest.FakeFileSite
	// The image's own skills.
	image []string
}

func (self *packReader) ResolvePublicRef(ctx context.Context, repository string, ref string) (string, error) {
	return packCommit, nil
}

func (self *packReader) PublicArchive(ctx context.Context, repository string, commit string, limit int64) ([]byte, string, string, error) {
	data, err := self.files.TarGz("pack-" + commit)
	return data, "pack-" + commit, "archives.example.com", err
}

func (self *packReader) PublicResource(ctx context.Context, address string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	response, err := self.site.Client().Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New(response.Status)
	}
	return io.ReadAll(io.LimitReader(response.Body, limit))
}

func (self *packReader) GatewayModel(ctx context.Context, harness string, task string, model string) (string, error) {
	return "fixture-model", nil
}

func (self *packReader) AllowProgram(ctx context.Context, name string, repo string, budget uint64) error {
	return nil
}

func (self *packReader) ImageSkills(ctx context.Context) []string {
	return self.image
}

func newPack(t *testing.T, name string, markers string) *computetest.FakePack {
	t.Helper()
	pack, err := computetest.NewFakePack(name, &computetest.FakePackArgs{Markers: markers})
	if err != nil {
		t.Fatal(err)
	}
	return pack
}

func newFileSite(t *testing.T) *computetest.FakeFileSite {
	t.Helper()
	site, err := computetest.NewFakeFileSite(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(site.Close)
	return site
}

// The device's own detection reads each pack whole and runs nothing in it: the same digest as the pack's, the pack's
// format first, and its refusal where nothing in the tree is one.
func TestFakePacksReadAsTheDeviceReadsThem(t *testing.T) {
	markers := filepath.Join(t.TempDir(), "markers")
	settings := sidecar.DefaultProgramSettings()
	readCount := 0
	for _, name := range computetest.FakePackNames() {
		pack := newPack(t, name, markers)
		if pack.Format == "" || name == computetest.FakePackHomoglyph {
			continue
		}
		reader := &packReader{files: pack.Files}
		review, err := settings.DetectProgramImport(t.Context(), reader, reader, pack.Repo, sidecar.ProgramImportOptions{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		digest, err := pack.Files.Digest()
		if err != nil {
			t.Fatal(err)
		}
		fields := review.Reference.Fields
		if hex.EncodeToString(fields.TreeSha256) != digest || fields.Formats[0] != pack.Format || fields.Harness != pack.Harness || fields.Commit != packCommit {
			t.Fatalf("%s: the device reads %x, %v on %s", name, fields.TreeSha256, fields.Formats, fields.Harness)
		}
		readCount += 1
	}
	if readCount < 14 {
		t.Fatalf("the device read %d packs", readCount)
	}

	reader := &packReader{files: newPack(t, computetest.FakePackNothing, markers).Files}
	if _, err := settings.DetectProgramImport(t.Context(), reader, reader, "fixtures/nothing", sidecar.ProgramImportOptions{}); !errors.Is(err, sidecar.ErrProgramImportUnrecognized) {
		t.Fatalf("a tree with nothing it knows: %v", err)
	}
	reader = &packReader{files: newPack(t, computetest.FakePackHomoglyph, markers).Files}
	// the skill is listed by its escaped name with why it is refused, and nothing a person turns on places it
	review, err := settings.DetectProgramImport(t.Context(), reader, reader, "fixtures/homoglyph", sidecar.ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(review.Items) != 1 || review.Items[0].Name != `r\u0435view` || review.Items[0].Enabled || !review.Items[0].Blocked ||
		review.Items[0].Reason != "Refused: a skill's name holds only a to z, 0 to 9 and hyphens." {
		t.Fatalf("a look-alike letter in a skill's name reads as %+v", review.Items)
	}
	if ran, err := computetest.FakePackMarkers(markers); err != nil || len(ran) != 0 {
		t.Fatalf("a review ran %v: %v", ran, err)
	}
}

// Names that collide are listed as §43.9 orders them: the first lint on, the second off, sidecar's own and the image's
// never placed.
func TestFakePackCollisions(t *testing.T) {
	pack := newPack(t, computetest.FakePackCollisions, "/markers")
	reader := &packReader{files: pack.Files, image: []string{"review"}}
	review, err := sidecar.DefaultProgramSettings().DetectProgramImport(t.Context(), reader, reader, pack.Repo, sidecar.ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, item := range review.Items {
		state := "off"
		if item.Enabled {
			state = "on"
		}
		if item.Blocked {
			state = "never"
		}
		got = append(got, item.Path+" "+state)
	}
	want := []string{"skills/a-lint/SKILL.md on", "skills/b-lint/SKILL.md off", "skills/review/SKILL.md never", "skills/sidecar-deploy/SKILL.md never"}
	if !slices.Equal(got, want) {
		t.Fatalf("the review lists %v", got)
	}
}

// A pack's git tree is the one git writes for the same files, at its first commit and after its upstream ones.
func TestFakePackGitTreeIsGits(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("not run: no git on this machine")
	}
	pack := newPack(t, computetest.FakePackStack, "/markers")
	seen := map[string]bool{}
	for at := range len(pack.Upstream) + 1 {
		directory := t.TempDir()
		if err := pack.At(at).WriteTo(directory); err != nil {
			t.Fatal(err)
		}
		var tree []byte
		for _, args := range [][]string{{"init", "-q"}, {"add", "-A"}, {"write-tree"}} {
			command := exec.Command(git, append([]string{"-C", directory, "-c", "core.autocrlf=false", "-c", "core.fileMode=true"}, args...)...)
			command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1")
			if tree, err = command.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v %s", args, err, tree)
			}
		}
		oid, err := pack.At(at).GitTree()
		if err != nil || oid != strings.TrimSpace(string(tree)) {
			t.Fatalf("commit %d's tree is %s here and %s in git: %v", at, oid, tree, err)
		}
		seen[oid] = true
	}
	if len(seen) != len(pack.Upstream)+1 {
		t.Fatalf("%d commits make %d trees", len(pack.Upstream)+1, len(seen))
	}
}

// Every script a pack holds parses, and one that runs leaves its marker with what it was given.
func TestFakePackScriptsLeaveMarkers(t *testing.T) {
	markers := filepath.Join(t.TempDir(), "markers")
	for _, name := range computetest.FakePackNames() {
		pack := newPack(t, name, markers)
		directory := t.TempDir()
		if err := pack.Files.WriteTo(directory); err != nil {
			t.Fatal(err)
		}
		for _, script := range pack.Scripts {
			if output, err := exec.Command("/bin/sh", "-n", filepath.Join(directory, script)).CombinedOutput(); err != nil {
				t.Fatalf("%s's %s: %v %s", name, script, err, output)
			}
		}
	}
	pack := newPack(t, computetest.FakePackSetup, markers)
	directory := t.TempDir()
	if err := pack.Files.WriteTo(directory); err != nil {
		t.Fatal(err)
	}
	for _, argument := range []string{"one", "two words"} {
		if output, err := exec.Command(filepath.Join(directory, "bin/clock"), argument).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, output)
		}
	}
	ran, err := computetest.FakePackMarkers(markers)
	if err != nil || len(ran) != 1 || ran[0].Pack != pack.Name || ran[0].Script != "bin/clock" || !slices.Equal(ran[0].Runs, []string{"one", "two words"}) {
		t.Fatalf("the markers read %v: %v", ran, err)
	}
}

// An archive and a site read as a tree does, and each kind of broken one is refused.
func TestFakeSkillsSiteAndArchives(t *testing.T) {
	site := newFileSite(t)
	settings := sidecar.DefaultProgramSettings()
	reader := &packReader{site: site}
	pack := newPack(t, computetest.FakePackSkills, "/markers")
	tarred, err := pack.Files.TarGz("")
	if err != nil {
		t.Fatal(err)
	}
	zipped, err := pack.Files.Zip("")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := pack.Files.Digest()
	if err != nil {
		t.Fatal(err)
	}
	for address, body := range map[string][]byte{"https://packs.example.com/a.tar.gz": tarred, "https://packs.example.com/a.zip": zipped} {
		if err := site.PutBytes(address, body); err != nil {
			t.Fatal(err)
		}
		review, err := settings.DetectProgramImport(t.Context(), reader, reader, address, sidecar.ProgramImportOptions{})
		if err != nil || hex.EncodeToString(review.Reference.Fields.TreeSha256) != digest {
			t.Fatalf("%s reads %v: %v", address, review, err)
		}
	}
	bad, err := computetest.FakePackBadArchives()
	if err != nil || len(bad) != 2 {
		t.Fatalf("%d broken archives: %v", len(bad), err)
	}
	for name, body := range bad {
		address := "https://packs.example.com/" + name + ".tar.gz"
		if err := site.PutBytes(address, body); err != nil {
			t.Fatal(err)
		}
		if _, err := settings.DetectProgramImport(t.Context(), reader, reader, address, sidecar.ProgramImportOptions{}); !errors.Is(err, sidecar.ErrProgramImportTree) {
			t.Fatalf("the %s archive: %v", name, err)
		}
	}

	greet := &computetest.FakeSiteSkill{Name: "greet", Files: pack.Files.Folder("skills/greet")}
	farewell := &computetest.FakeSiteSkill{Name: "farewell", Files: pack.Files.Folder(".claude/skills/farewell")}
	if _, err := site.PutSkills("https://skills.example.com", greet, farewell); err != nil {
		t.Fatal(err)
	}
	review, err := settings.DetectProgramImport(t.Context(), reader, reader, "https://skills.example.com/", sidecar.ProgramImportOptions{})
	if err != nil || len(review.Items) != 2 {
		t.Fatalf("the site reads %v: %v", review, err)
	}
	mismatched := &computetest.FakeSiteSkill{Name: "farewell", Files: farewell.Files, Sha256: strings.Repeat("ab", 32)}
	if _, err := site.PutSkills("https://wrong.example.com", greet, mismatched); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.DetectProgramImport(t.Context(), reader, reader, "https://wrong.example.com/", sidecar.ProgramImportOptions{}); err == nil || !strings.Contains(err.Error(), "farewell") {
		t.Fatalf("a skill whose bytes don't match: %v", err)
	}
	if err := site.Absent("https://empty.example.com/"); err != nil {
		t.Fatal(err)
	}
	if _, err := settings.DetectProgramImport(t.Context(), reader, reader, "https://empty.example.com/", sidecar.ProgramImportOptions{}); !errors.Is(err, sidecar.ErrProgramImportSite) {
		t.Fatalf("a site with no index: %v", err)
	}
	if err := site.Err(); err != nil {
		t.Fatal(err)
	}
}

// A pack asked for wrongly is refused by name.
func TestFakePackRefusesItsArguments(t *testing.T) {
	for _, args := range []*computetest.FakePackArgs{nil, {}, {Markers: "relative"}, {Markers: "/it's"}} {
		if _, err := computetest.NewFakePack(computetest.FakePackStack, args); !errors.Is(err, computetest.ErrFakePackArgs) {
			t.Fatalf("%+v: %v", args, err)
		}
	}
	if _, err := computetest.NewFakePack("unheard-of", &computetest.FakePackArgs{Markers: "/markers"}); !errors.Is(err, computetest.ErrFakePackArgs) {
		t.Fatal(err)
	}
	first, err := newPack(t, computetest.FakePackMarketplace, "/markers").Files.TarGz("a")
	if err != nil {
		t.Fatal(err)
	}
	again, err := newPack(t, computetest.FakePackMarketplace, "/markers").Files.TarGz("a")
	if err != nil || !bytes.Equal(first, again) {
		t.Fatalf("one pack makes two archives: %v", err)
	}
}
