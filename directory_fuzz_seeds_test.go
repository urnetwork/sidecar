//go:build !js

// FuzzDirectoryDecode's seeds, held to their names: each decodes, or is refused for the reason its name gives. No
// generator writes them, so the ones made from directory_fields_test.go's run and worker are also held to the bytes
// those fixtures marshal to now: a fixture that changes fails here until its seeds are marshaled again.

package sidecar

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Where FuzzDirectoryDecode's seeds are.
const testDirectorySeedsDirectory = "testdata/fuzz/FuzzDirectoryDecode"

// One seed file's selector and bytes, from go's fuzz corpus form: a header, a uint and a []byte, a line each.
func testDirectorySeed(t *testing.T, name string) (uint, []byte) {
	t.Helper()
	content, err := os.ReadFile(testDirectorySeedsDirectory + "/" + name)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(content), "\n"), "\n")
	if len(lines) != 3 || lines[0] != "go test fuzz v1" {
		t.Fatalf("%s is not a corpus file of two values", name)
	}
	number, isUint := strings.CutPrefix(lines[1], "uint(")
	selector, err := strconv.ParseUint(strings.TrimSuffix(number, ")"), 10, 32)
	if !isUint || err != nil {
		t.Fatalf("%s: selector %q: %v", name, lines[1], err)
	}
	quoted, isBytes := strings.CutPrefix(lines[2], "[]byte(")
	data, err := strconv.Unquote(strings.TrimSuffix(quoted, ")"))
	if !isBytes || err != nil {
		t.Fatalf("%s: bytes %q: %v", name, lines[2], err)
	}
	return uint(selector), []byte(data)
}

// Lists every seed in the directory with its selector and, for one that must be refused, words of that refusal. A seed
// the table does not list fails, and so does one it lists that is gone.
func TestDirectoryFuzzSeedsHoldTheirProperties(t *testing.T) {
	seeds := map[string]struct {
		selector uint
		refusal  string
	}{
		"announce-cut":                     {selector: testDirectoryDecodeAnnouncement, refusal: "an announce entry that does not parse"},
		"announce-empty":                   {selector: testDirectoryDecodeAnnouncement, refusal: "kind 0"},
		"announce-private-marker":          {selector: testDirectoryDecodeAnnouncement},
		"announce-repo":                    {selector: testDirectoryDecodeAnnouncement},
		"announce-run":                     {selector: testDirectoryDecodeAnnouncement},
		"announce-title-past-cap":          {selector: testDirectoryDecodeAnnouncement, refusal: "title of 121 bytes"},
		"announce-withdrawal":              {selector: testDirectoryDecodeAnnouncement},
		"announce-worker":                  {selector: testDirectoryDecodeAnnouncement},
		"announce-worker-platform-unknown": {selector: testDirectoryDecodeAnnouncement},
		"decision-denial":                  {selector: testDirectoryDecodeDecision},
		"decision-denial-naming-a-subject": {selector: testDirectoryDecodeDecision, refusal: "naming a statement, subject or expiry"},
		"decision-reach-approval":          {selector: testDirectoryDecodeDecision},
		"decision-repo-approval":           {selector: testDirectoryDecodeDecision},
		"erasure-request":                  {selector: testDirectoryDecodeErasureRequest},
		"erasure-request-no-marker":        {selector: testDirectoryDecodeErasureRequest, refusal: "marker_version 0"},
		"notice-approved":                  {selector: testDirectoryDecodeNotice},
		"notice-pending":                   {selector: testDirectoryDecodeNotice},
		"notice-three-decisions":           {selector: testDirectoryDecodeNotice, refusal: "naming 3 decisions"},
		"request-cut":                      {selector: testDirectoryDecodeRequest, refusal: "a request that does not parse"},
		"request-reach":                    {selector: testDirectoryDecodeRequest},
		"request-reason-past-cap":          {selector: testDirectoryDecodeRequest, refusal: "reason of 513 bytes"},
		"request-repo":                     {selector: testDirectoryDecodeRequest},
	}
	entries, err := os.ReadDir(testDirectorySeedsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if want := slices.Sorted(maps.Keys(seeds)); !slices.Equal(names, want) {
		t.Fatalf("the directory holds the seeds\n%v\nand this test lists\n%v", names, want)
	}
	for _, name := range names {
		want := seeds[name]
		selector, data := testDirectorySeed(t, name)
		if selector != want.selector {
			t.Errorf("%s has selector %d, not %d", name, selector, want.selector)
			continue
		}
		_, _, _, err := testDirectoryDecode(selector, data)
		switch {
		case want.refusal == "" && err != nil:
			t.Errorf("%s is refused: %v", name, err)
		case want.refusal != "" && (!errors.Is(err, ErrDirectoryFormatInvalid) || !strings.Contains(err.Error(), want.refusal)):
			t.Errorf("%s answers %v, not a refusal with %q", name, err, want.refusal)
		}
	}
}

// What each seed made from the run or the worker fixture was made for. announce-run and announce-worker are those
// fixtures' bytes. announce-title-past-cap is the run with a title one byte over its cap. announce-worker-platform-unknown
// is the worker on a platform no release names. announce-cut is the run's first bytes, ending inside its title.
func TestDirectoryFuzzSeedsAreTheirFixtures(t *testing.T) {
	overCap := testDirectoryRunItem()
	overCap.What.Title = strings.Repeat("t", DirectoryRunTitleByteCount+1)
	unknown := testDirectoryWorkerItem()
	unknown.Where.Platform = uint32(DirectoryPlatformWasm) + 1
	for name, want := range map[string]*protocol.Announcement{
		"announce-run":                     testDirectoryRunItem(),
		"announce-title-past-cap":          overCap,
		"announce-worker":                  testDirectoryWorkerItem(),
		"announce-worker-platform-unknown": unknown,
	} {
		if _, data := testDirectorySeed(t, name); !bytes.Equal(data, testDirectoryMarshal(t, want)) {
			t.Errorf("%s is not its fixture's bytes: marshal it again", name)
		}
	}

	// one byte less of title and the run is taken, so the cap is what refuses it
	atCap := proto.Clone(overCap).(*protocol.Announcement)
	atCap.What.Title = strings.Repeat("t", DirectoryRunTitleByteCount)
	if _, err := DirectoryDecodeAnnouncement(testDirectoryMarshal(t, atCap)); err != nil {
		t.Errorf("a title at its cap is refused: %v", err)
	}
	if shown := DirectoryPlatformName(unknown.GetWhere().GetPlatform()); shown != DirectoryPlatformName(uint32(DirectoryPlatformUnknown)) {
		t.Errorf("announce-worker-platform-unknown's platform shows as %s", shown)
	}

	run := testDirectoryMarshal(t, testDirectoryRunItem())
	_, cut := testDirectorySeed(t, "announce-cut")
	title := []byte(testDirectoryRunItem().GetWhat().GetTitle())
	titleStart := bytes.Index(run, title)
	if !bytes.HasPrefix(run, cut) || len(cut) <= titleStart || titleStart+len(title) <= len(cut) {
		t.Errorf("announce-cut is %d bytes, not the run's start cut inside the title at %d to %d", len(cut), titleStart, titleStart+len(title))
	}
}
