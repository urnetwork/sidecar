//go:build !js

// computetest.FakePack (INTEGRATION.md §10.8 item 15): the skill packs IMP's tests import, each a tree of files made in
// memory, in every form a source can take: a repository's commit (GitFiles), an archive (TarGz, Zip) and a folder on
// disk (WriteTo). pack_fixtures.go lists them, one for each format the import reads (DESIGN-COMPUTE §43.6), and the
// packs a release features or refuses.
//
// Every script in a pack leaves a marker when it runs: a line naming the pack, the script and its arguments, appended to
// a file in the folder the test chose. So "nothing ran" is FakePackMarkers answering none, and a script that was meant to
// run is there with what it was given. The folder's path is in the scripts themselves, since a harness or an enclave
// hands on no variable of the test's; it is part of the tree, so its digests differ from one folder to another and are
// always computed, never written down.
//
// Digest and Folder compute a tree's digests as the device does (program_import_tree.go, program_import_featured_tree.go),
// written again here so a change on one side alone fails.

package computetest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

// A pack asked for in a way no tree has: an empty tree, a path outside it, or a fixture that isn't listed.
var ErrFakePackArgs = errors.New("computetest: a fake pack's arguments")

// One file.
type FakePackFile struct {
	Data       []byte
	Executable bool
}

// A tree's files by path, slashes between folders.
type FakePackFiles map[string]FakePackFile

// A fixture pack.
type FakePack struct {
	// Its fixture's name, and the repository it lives in, `fixtures/<name>` for most.
	Name string
	Repo string
	// What the review calls its format and the harness it picks, as §43.6 orders them; both empty where the import finds
	// nothing it knows.
	Format  string
	Harness string
	Files   FakePackFiles
	// Its scripts, by path, each leaving a marker if it runs.
	Scripts []string
	// What upstream commits next, in order: what an Update's diff shows (IMP-12).
	Upstream []*FakePackCommit
}

// A later commit upstream.
type FakePackCommit struct {
	Message string
	// Files written over the tree, and paths taken out.
	Files   FakePackFiles
	Removes []string
}

// The tree after the first n of its upstream commits.
func (self *FakePack) At(n int) FakePackFiles {
	files := maps.Clone(self.Files)
	for _, commit := range self.Upstream[:min(max(n, 0), len(self.Upstream))] {
		maps.Copy(files, commit.Files)
		for _, name := range commit.Removes {
			delete(files, name)
		}
	}
	return files
}

// The files as a git host's commit takes them: each path's content, and the modes other than 100644.
func (self FakePackFiles) GitFiles() (map[string]string, map[string]string) {
	files, modes := map[string]string{}, map[string]string{}
	for name, file := range self {
		files[name] = string(file.Data)
		if file.Executable {
			modes[name] = "100755"
		}
	}
	return files, modes
}

// A tree's leaf as its digest and the daily scan spell it (QD-1950).
type FakePackLeaf struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Sha256 string `json:"sha256"`
}

// The leaves in path order.
func (self FakePackFiles) Leaves() []FakePackLeaf {
	leaves := []FakePackLeaf{}
	for _, name := range slices.Sorted(maps.Keys(self)) {
		digest := sha256.Sum256(self[name].Data)
		leaves = append(leaves, FakePackLeaf{Path: name, Mode: self[name].mode(), Sha256: hex.EncodeToString(digest[:])})
	}
	return leaves
}

// The file's mode as git spells it.
func (self FakePackFile) mode() string {
	if self.Executable {
		return "100755"
	}
	return "100644"
}

// The tree's digest: SHA-256 over its leaves' canonical JSON, in hex.
func (self FakePackFiles) Digest() (string, error) {
	if len(self) == 0 {
		return "", fmt.Errorf("%w: an empty tree has no digest", ErrFakePackArgs)
	}
	raw, err := json.Marshal(self.Leaves())
	if err != nil {
		return "", err
	}
	canonical, err := sidecar.CanonicalJson(raw)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:]), nil
}

// The files below a folder, by their paths from it.
func (self FakePackFiles) Folder(folder string) FakePackFiles {
	if folder == "." {
		return maps.Clone(self)
	}
	files := FakePackFiles{}
	for name, file := range self {
		if relative, ok := strings.CutPrefix(name, folder+"/"); ok {
			files[relative] = file
		}
	}
	return files
}

// The tree's git object id, in hex.
func (self FakePackFiles) GitTree() (string, error) {
	oid, err := self.gitTree()
	return hex.EncodeToString(oid), err
}

func (self FakePackFiles) gitTree() ([]byte, error) {
	if len(self) == 0 {
		return nil, fmt.Errorf("%w: an empty tree", ErrFakePackArgs)
	}
	type entry struct {
		mode string
		oid  []byte
	}
	entries := map[string]entry{}
	for name, file := range self {
		folder, _, below := strings.Cut(name, "/")
		if !below {
			// git's own blob hash
			digest := sha1.Sum(append(fmt.Appendf(nil, "blob %d\x00", len(file.Data)), file.Data...))
			entries[name] = entry{mode: file.mode(), oid: digest[:]}
			continue
		}
		if _, ok := entries[folder+"/"]; ok {
			continue
		}
		oid, err := self.Folder(folder).gitTree()
		if err != nil {
			return nil, err
		}
		// git sorts a folder as its name with a slash after it
		entries[folder+"/"] = entry{mode: "40000", oid: oid}
	}
	content := []byte{}
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		content = fmt.Appendf(content, "%s %s\x00", entries[name].mode, strings.TrimSuffix(name, "/"))
		content = append(content, entries[name].oid...)
	}
	digest := sha1.Sum(append(fmt.Appendf(nil, "tree %d\x00", len(content)), content...))
	return digest[:], nil
}

// A gzipped tar of the tree under root, a git host's `<name>-<commit>` or empty for a plain archive. The same files make
// the same bytes.
func (self FakePackFiles) TarGz(root string) ([]byte, error) {
	var data bytes.Buffer
	compressed := gzip.NewWriter(&data)
	archive := tar.NewWriter(compressed)
	for _, name := range slices.Sorted(maps.Keys(self)) {
		mode := int64(0o644)
		if self[name].Executable {
			mode = 0o755
		}
		if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: path.Join(root, name), Mode: mode,
			Size: int64(len(self[name].Data)), ModTime: fakePackTime, Format: tar.FormatPAX}); err != nil {
			return nil, err
		}
		if _, err := archive.Write(self[name].Data); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(archive.Close(), compressed.Close()); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

// The files of a gzipped tar, below its one top folder, as a repository's host serves a commit.
func ReadFakePackTarGz(data []byte) (FakePackFiles, error) {
	compressed, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	files := FakePackFiles{}
	archive := tar.NewReader(compressed)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		_, name, _ := strings.Cut(header.Name, "/")
		if header.Typeflag != tar.TypeReg || name == "" {
			continue
		}
		content, err := io.ReadAll(archive)
		if err != nil {
			return nil, err
		}
		files[name] = FakePackFile{Data: content, Executable: header.Mode&0o100 != 0}
	}
}

// The tree as a .zip or .skill.
func (self FakePackFiles) Zip(root string) ([]byte, error) {
	var data bytes.Buffer
	archive := zip.NewWriter(&data)
	for _, name := range slices.Sorted(maps.Keys(self)) {
		header := &zip.FileHeader{Name: path.Join(root, name), Method: zip.Deflate, Modified: fakePackTime}
		header.SetMode(0o644)
		if self[name].Executable {
			header.SetMode(0o755)
		}
		out, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := out.Write(self[name].Data); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

// The time every archived file has.
var fakePackTime = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// The archives the reader refuses (IMP-2 step 6), by what is wrong with each: a path that leaves the archive, and a
// link.
func FakePackBadArchives() (map[string][]byte, error) {
	archives := map[string][]byte{}
	for name, header := range map[string]*tar.Header{
		"dot-dot": {Typeflag: tar.TypeReg, Name: "../skills/out/SKILL.md", Mode: 0o644},
		"link":    {Typeflag: tar.TypeSymlink, Name: "skills/link/SKILL.md", Linkname: "/etc/passwd", Mode: 0o777},
	} {
		var data bytes.Buffer
		compressed := gzip.NewWriter(&data)
		archive := tar.NewWriter(compressed)
		skill := fakeSkill("whole", "A whole skill beside the bad entry.", "Say hello.")
		header.ModTime, header.Format = fakePackTime, tar.FormatPAX
		if err := errors.Join(
			archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "skills/whole/SKILL.md", Mode: 0o644,
				Size: int64(len(skill.Data)), ModTime: fakePackTime, Format: tar.FormatPAX}),
			func() error { _, err := archive.Write(skill.Data); return err }(),
			archive.WriteHeader(header), archive.Close(), compressed.Close()); err != nil {
			return nil, err
		}
		archives[name] = data.Bytes()
	}
	return archives, nil
}

// Writes the tree below directory, which must be there.
func (self FakePackFiles) WriteTo(directory string) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range slices.Sorted(maps.Keys(self)) {
		if !fs.ValidPath(name) {
			return fmt.Errorf("%w: %q", ErrFakePackArgs, name)
		}
		mode := os.FileMode(0o644)
		if self[name].Executable {
			mode = 0o755
		}
		if err := root.MkdirAll(filepath.FromSlash(path.Dir(name)), 0o755); err != nil {
			return err
		}
		if err := root.WriteFile(filepath.FromSlash(name), self[name].Data, mode); err != nil {
			return err
		}
	}
	return nil
}

// A script that ran.
type FakePackMarker struct {
	Pack   string
	Script string
	// Its arguments, one for each run.
	Runs []string
}

// What ran, from the folder of markers the packs were made with; none where nothing did.
func FakePackMarkers(directory string) ([]*FakePackMarker, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	markers := []*FakePackMarker{}
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(directory, entry.Name()))
		if err != nil {
			return nil, err
		}
		lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
		marker := &FakePackMarker{}
		for _, line := range lines {
			fields := strings.SplitN(line, "\t", 3)
			if len(fields) != 3 {
				return nil, fmt.Errorf("%w: marker %s reads %q", ErrFakePackArgs, entry.Name(), line)
			}
			marker.Pack, marker.Script = fields[0], fields[1]
			marker.Runs = append(marker.Runs, fields[2])
		}
		markers = append(markers, marker)
	}
	return markers, nil
}
