//go:build !js

package computetest

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The overlay replaces each declaration the release writes, in this tree as it is, and no other line.
func TestFakeReleaseUrOverlayFindsItsDeclarations(t *testing.T) {
	if _, err := os.Stat(filepath.Join("..", "..", "sidecar.go")); errors.Is(err, os.ErrNotExist) {
		t.Skip("not run: this binary has no source tree beside it")
	}
	directory := t.TempDir()
	replace, err := fakeReleaseOverlay(filepath.Join("..", ".."), directory)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]bool{}
	for _, replacement := range fakeReleaseReplacements {
		files[replacement.file] = true
	}
	// beside the two files it adds
	if len(replace) != len(files)+2 {
		t.Fatalf("the overlay stands for %v", replace)
	}
	for name, stand := range replace {
		source, err := os.ReadFile(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		changed, err := os.ReadFile(stand)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(source, changed) || !bytes.Contains(bytes.ToLower(changed), []byte("computetest")) {
			t.Fatalf("%s is not replaced", name)
		}
	}
	broken := t.TempDir()
	if err := os.WriteFile(filepath.Join(broken, "sidecar.go"), []byte("package sidecar\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := fakeReleaseOverlay(broken, t.TempDir()); !errors.Is(err, ErrFakeReleaseUrSource) {
		t.Fatalf("a source with no version: %v", err)
	}
}

// Program writes the release into the region alone, as a binary spells its version, over whatever an earlier one held;
// a file with no region is refused by name.
func TestFakeReleaseUrIsStamped(t *testing.T) {
	template := bytes.Repeat([]byte{7}, 4096)
	region := make([]byte, fakeReleaseRegionByteCount)
	copy(region, fakeReleaseRegionMagic)
	template = append(append(template, region...), bytes.Repeat([]byte{9}, 4096)...)
	name := filepath.Join(t.TempDir(), "ur")
	if err := os.WriteFile(name, template, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv(FakeReleaseUrVariable, name)
	ur, err := FindFakeReleaseUr()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := NewFakeReleasePair("", 3)
	if err != nil {
		t.Fatal(err)
	}
	spare, err := NewFakeReleasePair("", 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ur.Program(&FakeReleaseUrArgs{Version: "2026.12.10-2", Spare: spare}); !errors.Is(err, ErrFakeReleaseArgs) {
		t.Fatalf("a spare beside no pair: %v", err)
	}
	program, err := ur.Program(&FakeReleaseUrArgs{Version: "2026.12.10-2", Pair: pair, Spare: spare, Featured: &FakeFeaturedRelease{Json: []byte("[]"),
		Identities: map[string]FakeFeaturedIdentity{"stackpack": {Repo: "stackpack/stackpack", Category: "Engineering"}}},
		Harnesses: []string{"claude", "agy"}, GrokTui: true, Models: []byte(`{"version":7}`), Lacks: []string{"implicit_tag_owners"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(program.Ur) != len(template) || !bytes.Equal(program.Ur[:4096], template[:4096]) || !bytes.Equal(program.Ur[len(program.Ur)-4096:], template[len(template)-4096:]) {
		t.Fatal("more than the region changed")
	}
	written := program.Ur[4096+len(fakeReleaseRegionMagic):]
	got := &fakeReleaseRegion{}
	if err := json.Unmarshal(written[8:8+binary.BigEndian.Uint64(written)], got); err != nil {
		t.Fatal(err)
	}
	for index, held := range []*FakeReleasePair{pair, spare} {
		if len(got.Ed25519) != 2 || len(got.Mldsa) != 2 || !bytes.Equal(got.Ed25519[index], held.Keys().Ed25519[0]) || !bytes.Equal(got.Mldsa[index], held.Keys().MlDsa87[0].Bytes()) {
			t.Fatalf("the region holds %d and %d keys, and its key %d is not the pair's", len(got.Ed25519), len(got.Mldsa), index)
		}
	}
	if got.Version != "2026.12.10+2" || string(got.Featured) != "[]" ||
		got.Identities["stackpack"] != "stackpack/stackpack\nEngineering" || len(got.Harnesses) != 2 || got.Harnesses[1] != "agy" || !got.GrokTui || string(got.Models) != `{"version":7}` ||
		len(got.Lacks) != 1 || got.Lacks[0] != "implicit_tag_owners" {
		t.Fatalf("the region holds %+v", got)
	}
	if err := os.WriteFile(name, template[:4096], 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := FindFakeReleaseUr(); !errors.Is(err, ErrFakeReleaseUrAbsent) {
		t.Fatalf("a file with no region: %v", err)
	}
	t.Setenv(FakeReleaseUrVariable, "")
	if _, err := FindFakeReleaseUr(); !errors.Is(err, ErrFakeReleaseUrAbsent) {
		t.Fatalf("no file named: %v", err)
	}
}
