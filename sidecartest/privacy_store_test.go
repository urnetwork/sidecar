// CC5 (§22.7; owner decision 816): AddDirectory over a holder's store, an export, a volume and a backup finds a
// planted canary or hooked key in the forms and views the scan reads and in every name, finds nothing in a clean
// tree, reads the tree again at each scan, and refuses what it cannot read.

package sidecartest

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/urnetwork/sidecar"
)

// Writes body at relativePath under dir, making the directories between.
func writeTestPrivacyFile(t *testing.T, dir string, relativePath string, body []byte) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(relativePath))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The files of a clean test store: §11.4's families under one repo, with the backend's control files and a temp file
// beside them (question storage-plan-store-layout-files), each holding random bytes as a sealed object would.
func testPrivacyStoreFiles(repoKeyId string) []string {
	return []string{
		"format", "lock", "sequence", ".tmp/upload-1",
		"place/" + repoKeyId,
		"repo/" + repoKeyId,
		"head/" + repoKeyId + "/_",
		"log/" + repoKeyId + "/_/00000000000000000001",
		"slot/" + repoKeyId + "/1",
		"seg/" + repoKeyId + "/00000001",
		"seg/" + repoKeyId + "/00000002",
		"migrate/record",
	}
}

// A clean store under <state>/store/<network_id>/, and the files it holds.
func newTestPrivacyStore(t *testing.T) (string, []string) {
	t.Helper()
	store := filepath.Join(t.TempDir(), "store", sidecar.NewId().String())
	// fixed-seed bytes so a failure reproduces; they stand in for ciphertext, which no canary is found in
	random := rand.New(rand.NewChaCha8([32]byte{0x5c}))
	files := testPrivacyStoreFiles(sidecar.EvsKeyId(sidecar.NewId()))
	for index, file := range files {
		body := make([]byte, 64+index*1024)
		for at := range body {
			body[at] = byte(random.Uint32())
		}
		writeTestPrivacyFile(t, store, file, body)
	}
	return store, files
}

// The findings in the item itself rather than a view it opens, which a canary in random bytes may also appear in, and
// whether every finding is in source.
func testPrivacyDirectFindings(findings []*PrivacyFinding, source string) ([]*PrivacyFinding, bool) {
	direct := []*PrivacyFinding{}
	allInSource := 0 < len(findings)
	for _, finding := range findings {
		allInSource = allInSource && finding.Source == source
		if finding.View == "" {
			direct = append(direct, finding)
		}
	}
	return direct, allInSource
}

// Every finding as text, for a failure's message.
func testPrivacyFindingsText(findings []*PrivacyFinding) string {
	lines := []string{}
	for _, finding := range findings {
		lines = append(lines, finding.String())
	}
	return strings.Join(lines, "\n")
}

// A clean store holds no canary and no key, and every file and the names were read.
func TestPrivacyStoreScanFindsNothingInACleanStore(t *testing.T) {
	capture := NewPrivacyCapture()
	capture.CanaryText("path")
	capture.Canary("file contents")
	capture.AddSecret("store key", bytes.Repeat([]byte{0x7e}, 32))
	store, files := newTestPrivacyStore(t)
	capture.AddDirectory(PrivacyClassStore, store)
	if findings := capture.Scan(); len(findings) != 0 {
		t.Errorf("a clean store:\n%s", testPrivacyFindingsText(findings))
	}
	if count := capture.ItemCount(PrivacyClassStore); count != len(files)+1 {
		t.Errorf("%d items read from %d files and their names", count, len(files))
	}
	if count := capture.ItemCount("CC5"); count != len(files)+1 {
		t.Errorf("%d items under CC5", count)
	}
}

// A canary inside a stored object is found, and named by the file it is in.
func TestPrivacyStoreScanFindsAPlantedCanary(t *testing.T) {
	capture := NewPrivacyCapture()
	canary := capture.Canary("file contents")
	store, files := newTestPrivacyStore(t)
	capture.AddDirectory(PrivacyClassStore, store)
	segment := files[slices.IndexFunc(files, func(file string) bool { return strings.HasPrefix(file, "seg/") })]
	body, err := os.ReadFile(filepath.Join(store, filepath.FromSlash(segment)))
	if err != nil {
		t.Fatal(err)
	}
	writeTestPrivacyFile(t, store, segment, slices.Concat(body[:40], canary, body[40:]))
	findings := capture.Scan()
	direct, allInSource := testPrivacyDirectFindings(findings, store+" "+segment)
	if len(direct) != 1 || !allInSource {
		t.Fatalf("%d findings:\n%s", len(findings), testPrivacyFindingsText(findings))
	}
	finding := direct[0]
	if finding.Needle != "file contents" || finding.NeedleKind != privacyNeedleCanary || finding.Class != PrivacyClassStore ||
		finding.Offset != 40 || finding.Form != "raw" {
		t.Errorf("found as %s", finding)
	}
}

// A key testHookSecret handed over is looked for in a store's files as in every capture.
func TestPrivacyStoreScanFindsAHookedKey(t *testing.T) {
	capture := NewPrivacyCapture()
	key := []byte("synthetic-reader-key-of-32-bytes")
	capture.AddSecret("reader key", key)
	store, _ := newTestPrivacyStore(t)
	capture.AddDirectory(PrivacyClassStore, store)
	writeTestPrivacyFile(t, store, "slot/aa/2", hex.AppendEncode([]byte("wrapped:"), key))
	found := false
	for _, finding := range capture.Scan() {
		found = found || (finding.Needle == "reader key" && finding.NeedleKind == privacyNeedleSecret && finding.Form == "hex" &&
			finding.Source == store+" slot/aa/2")
	}
	if !found {
		t.Errorf("the hooked key was not found:\n%s", testPrivacyFindingsText(capture.Scan()))
	}
}

// §22.7's decodings reach a store's files: a canary encoded, compressed or in UTF-16 is found in each.
func TestPrivacyStoreScanFindsEveryForm(t *testing.T) {
	gzipped := func(body []byte) []byte {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		writer.Write(body)
		writer.Close()
		return compressed.Bytes()
	}
	utf16 := func(text string) []byte {
		encoded := []byte{}
		for _, character := range []byte(text) {
			encoded = append(encoded, character, 0)
		}
		return encoded
	}
	cases := []struct {
		name   string
		encode func(body []byte, text string) []byte
	}{
		{name: "raw", encode: func(body []byte, text string) []byte { return body }},
		{name: "hex", encode: func(body []byte, text string) []byte { return []byte(hex.EncodeToString(body)) }},
		{name: "base64", encode: func(body []byte, text string) []byte { return []byte(base64.StdEncoding.EncodeToString(body)) }},
		{name: "text", encode: func(body []byte, text string) []byte { return []byte(text) }},
		{name: "gzip", encode: func(body []byte, text string) []byte { return gzipped(slices.Repeat([]byte(text), 3)) }},
		{name: "utf-16", encode: func(body []byte, text string) []byte { return utf16(text) }},
	}
	for _, c := range cases {
		capture := NewPrivacyCapture()
		text := capture.CanaryText("file name")
		body, err := canaryTextEncoding.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		store, _ := newTestPrivacyStore(t)
		capture.AddDirectory(PrivacyClassStore, store)
		writeTestPrivacyFile(t, store, "seg/bb/00000003", c.encode(body, text))
		found := false
		for _, finding := range capture.Scan() {
			found = found || (finding.Needle == "file name" && finding.Source == store+" seg/bb/00000003")
		}
		if !found {
			t.Errorf("%s: not found:\n%s", c.name, testPrivacyFindingsText(capture.Scan()))
		}
	}
}

// A name is where a path or a label would leak, so the tree's names are read too.
func TestPrivacyStoreScanFindsACanaryInAName(t *testing.T) {
	capture := NewPrivacyCapture()
	text := capture.CanaryText("path")
	store, _ := newTestPrivacyStore(t)
	capture.AddDirectory(PrivacyClassStore, store)
	writeTestPrivacyFile(t, store, "idx/aa/"+text+"/1.e", []byte{0x01})
	found := false
	for _, finding := range capture.Scan() {
		found = found || (finding.Needle == "path" && finding.Class == PrivacyClassStore && finding.Source == "names under "+store)
	}
	if !found {
		t.Errorf("the name was not read:\n%s", testPrivacyFindingsText(capture.Scan()))
	}
}

// A stored object past the scan's chunk streams through it, a needle across the chunk boundary found where it is.
func TestPrivacyStoreScanStreamsALargeObject(t *testing.T) {
	capture := NewPrivacyCapture()
	canary := capture.Canary("file contents")
	store, _ := newTestPrivacyStore(t)
	capture.AddDirectory(PrivacyClassStore, store)
	body := make([]byte, 3*privacyStreamChunkByteCount)
	at := privacyStreamChunkByteCount - len(canary)/2
	copy(body[at:], canary)
	writeTestPrivacyFile(t, store, "seg/cc/00000001", body)
	findings := capture.Scan()
	direct, allInSource := testPrivacyDirectFindings(findings, store+" seg/cc/00000001")
	if len(direct) != 1 || !allInSource || direct[0].Offset != int64(at) {
		t.Errorf("the canary at %d:\n%s", at, testPrivacyFindingsText(findings))
	}
}

// The tree is read at each scan: one that does not exist yet is refused, and once made it is read as it stands.
func TestPrivacyStoreScanReadsTheTreeAtEachScan(t *testing.T) {
	capture := NewPrivacyCapture()
	canary := capture.Canary("file contents")
	store := filepath.Join(t.TempDir(), "store", sidecar.NewId().String())
	capture.AddDirectory(PrivacyClassStore, store)
	findings := capture.Scan()
	if len(findings) != 1 || findings[0].NeedleKind != privacyNeedleRefused || !strings.Contains(findings[0].Form, "could not be read") {
		t.Errorf("a store not made yet:\n%s", testPrivacyFindingsText(findings))
	}
	writeTestPrivacyFile(t, store, "format", []byte{0x01})
	if findings := capture.Scan(); len(findings) != 0 {
		t.Errorf("a store made since:\n%s", testPrivacyFindingsText(findings))
	}
	writeTestPrivacyFile(t, store, "head/aa/_", canary)
	findings = capture.Scan()
	if direct, allInSource := testPrivacyDirectFindings(findings, store+" head/aa/_"); len(direct) != 1 || !allInSource {
		t.Errorf("a canary written since:\n%s", testPrivacyFindingsText(findings))
	}
}

// A tree in use: opening is called with each path as the scan comes to it, before it opens.
type testPrivacyLiveFs struct {
	fs.FS
	opening func(path string)
}

func (self *testPrivacyLiveFs) Open(path string) (fs.File, error) {
	self.opening(path)
	return self.FS.Open(path)
}

// A file gone between the listing and its opening is read where it went, under a name of its own or over a file the scan
// had read by then, and one that is there no more is no finding. A tree whose files go at every listing is refused.
func TestPrivacyStoreScanListsATreeInUseAgain(t *testing.T) {
	cases := []struct {
		name string
		// what the device does to its store as the scan comes to spill/b
		change func(store string) error
		// where the canary that spill/b held is found, empty where it is nowhere
		wantSource string
	}{
		{name: "renamed", wantSource: "spill/c", change: func(store string) error {
			return os.Rename(filepath.Join(store, "spill", "b"), filepath.Join(store, "spill", "c"))
		}},
		{name: "renamed over a file the scan had read", wantSource: "spill/a", change: func(store string) error {
			return os.Rename(filepath.Join(store, "spill", "b"), filepath.Join(store, "spill", "a"))
		}},
		{name: "removed", change: func(store string) error {
			return os.Remove(filepath.Join(store, "spill", "b"))
		}},
		{name: "removed with its directory", change: func(store string) error {
			return os.RemoveAll(filepath.Join(store, "spill"))
		}},
	}
	for _, c := range cases {
		settings := DefaultPrivacyCaptureSettings()
		// one after another, in the listing's order
		settings.ScanItemConcurrency = 1
		capture := NewPrivacyCaptureWithSettings(settings)
		canary := capture.Canary("file contents")
		store, _ := newTestPrivacyStore(t)
		writeTestPrivacyFile(t, store, "spill/a", []byte("the first spill"))
		writeTestPrivacyFile(t, store, "spill/b", canary)
		openCount := 0
		capture.AddFs(PrivacyClassStore, store, &testPrivacyLiveFs{FS: os.DirFS(store), opening: func(path string) {
			if path != "spill/b" {
				return
			}
			openCount += 1
			if openCount == 1 {
				if err := c.change(store); err != nil {
					t.Error(err)
				}
			}
		}})
		findings := capture.Scan()
		if openCount != 1 {
			t.Errorf("%s: the file that went was opened %d times", c.name, openCount)
		}
		if c.wantSource == "" {
			if len(findings) != 0 {
				t.Errorf("%s:\n%s", c.name, testPrivacyFindingsText(findings))
			}
			continue
		}
		if direct, allInSource := testPrivacyDirectFindings(findings, store+" "+c.wantSource); len(direct) != 1 || !allInSource {
			t.Errorf("%s: want the canary in %s:\n%s", c.name, c.wantSource, testPrivacyFindingsText(findings))
		}
	}

	settings := DefaultPrivacyCaptureSettings()
	settings.ScanItemConcurrency, settings.ScanTreeListingCount = 1, 3
	capture := NewPrivacyCaptureWithSettings(settings)
	canary := capture.Canary("file contents")
	store, _ := newTestPrivacyStore(t)
	writeTestPrivacyFile(t, store, "spill/0", canary)
	moveCount := 0
	capture.AddFs(PrivacyClassStore, store, &testPrivacyLiveFs{FS: os.DirFS(store), opening: func(path string) {
		if path != fmt.Sprintf("spill/%d", moveCount) {
			return
		}
		moveCount += 1
		if err := os.Rename(filepath.Join(store, filepath.FromSlash(path)), filepath.Join(store, "spill", strconv.Itoa(moveCount))); err != nil {
			t.Error(err)
		}
	}})
	findings := capture.Scan()
	if len(findings) != 1 || findings[0].NeedleKind != privacyNeedleRefused || findings[0].Source != store+" spill/2" || moveCount != settings.ScanTreeListingCount {
		t.Errorf("a file that moved %d times:\n%s", moveCount, testPrivacyFindingsText(findings))
	}
}

// A symbolic link is not followed, so what it points at is not read, and the scan says so rather than pass.
func TestPrivacyStoreScanRefusesASymbolicLink(t *testing.T) {
	capture := NewPrivacyCapture()
	canary := capture.Canary("file contents")
	store, _ := newTestPrivacyStore(t)
	outside := filepath.Join(t.TempDir(), "plaintext")
	writeTestPrivacyFile(t, filepath.Dir(outside), filepath.Base(outside), canary)
	if err := os.Symlink(outside, filepath.Join(store, "seg", "linked")); err != nil {
		t.Skipf("no symbolic link here: %v", err)
	}
	capture.AddDirectory(PrivacyClassStore, store)
	findings := capture.Scan()
	if len(findings) != 1 || findings[0].NeedleKind != privacyNeedleRefused || findings[0].Source != store+" seg/linked" ||
		!strings.Contains(findings[0].Form, "does not follow") {
		t.Errorf("a link out of the store:\n%s", testPrivacyFindingsText(findings))
	}
}

// A class that names no capture point reads nothing, and the scan says so.
func TestPrivacyStoreRefusesATreeOfNoClass(t *testing.T) {
	capture := NewPrivacyCapture()
	store, _ := newTestPrivacyStore(t)
	capture.AddDirectory("CC9/store", store)
	findings := capture.Scan()
	if len(findings) != 1 || findings[0].NeedleKind != privacyNeedleRefused || !strings.Contains(findings[0].Form, "names no capture point") {
		t.Errorf("a tree of no class:\n%s", testPrivacyFindingsText(findings))
	}
}

// AddFs reads a filesystem that is no directory on disk, a fake one's view.
func TestPrivacyStoreScanReadsAFakeFilesystem(t *testing.T) {
	capture := NewPrivacyCapture()
	canary := capture.Canary("file contents")
	fake := fstest.MapFS{
		"format":            {Data: []byte{0x01}},
		"seg/aa/00000001":   {Data: slices.Concat([]byte{0x00, 0x01}, canary)},
		"head/aa/_":         {Data: []byte{0x02}},
		".tmp/upload-1":     {Data: []byte{0x03}},
		"migrate/record-01": {Data: []byte{0x04}},
	}
	capture.AddFs(PrivacyClassStore, "fake store", fake)
	findings := capture.Scan()
	if direct, allInSource := testPrivacyDirectFindings(findings, "fake store seg/aa/00000001"); len(direct) != 1 || !allInSource || direct[0].Offset != 2 {
		t.Errorf("the fake store:\n%s", testPrivacyFindingsText(findings))
	}
	if count := capture.ItemCount(PrivacyClassStore); count != len(fake)+1 {
		t.Errorf("%d items from %d files", count, len(fake))
	}
}

// Each of CC5's trees reads as its own class: a holder's store, an export, a volume and a backup.
func TestPrivacyStoreEachClassReadsItsTree(t *testing.T) {
	for _, class := range []PrivacyClass{PrivacyClassStore, PrivacyClassExport, PrivacyClassVolume, PrivacyClassBackup} {
		capture := NewPrivacyCapture()
		canary := capture.Canary("file contents")
		tree := t.TempDir()
		capture.AddDirectory(class, tree)
		writeTestPrivacyFile(t, tree, "objects/1", canary)
		findings := capture.Scan()
		direct, allInSource := testPrivacyDirectFindings(findings, tree+" objects/1")
		if len(direct) != 1 || !allInSource || direct[0].Class != class || class.Point() != "CC5" || !slices.Contains(PrivacyClasses(), class) {
			t.Errorf("%s:\n%s", class, testPrivacyFindingsText(findings))
		}
	}
}

// A canary written into a file of a tree its class reads: TestEachCaptureClassNamesItsLeak's leak for CC5's classes.
func leakThroughTree(class PrivacyClass) func(t *testing.T, net *Net, canary string) {
	return func(t *testing.T, net *Net, canary string) {
		tree := t.TempDir()
		net.Capture().AddDirectory(class, tree)
		writeTestPrivacyFile(t, tree, "seg/aa/00000001", []byte(canary))
	}
}
