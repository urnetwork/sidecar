//go:build !ios_extension && !sidecar_http && !js

// What a rewrite does with the vault's copies of what a Team's record took, and with a value a later scan of earlier
// history meets (DESIGN-COMPUTE §37.9; INTEGRATION.md SCRUB-13 and SCRUB-14), over scrub_rewrite_test.go's world.

package sidecar_test

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Team's record takes an entry of the person's, and their vault keeps a copy that opens it. A copy that opens an entry
// with the value keeps its header alone, and one that opens another stays as it is.
func TestRedactionRewriteOfACopy(t *testing.T) {
	world := newTestTeamWorld(t)
	laptop, phone := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	repo := world.fixture.Repos[world.teamRecordId]
	repo.Depositors = append(repo.Depositors, laptop.sidecarId)
	if err := world.streams.Grant(world.teamRecordId, laptop.sidecarId, sidecartest.RecordStreamsScope{Deposit: true}); err != nil {
		t.Fatal(err)
	}
	world.publish()
	if err := phone.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	copies := []sidecar.Id{}
	for _, project := range []string{"the violet key", "the green door"} {
		runId := sidecar.NewId()
		world.runs.StartRun(runId)
		refs, err := laptop.record.Writer().Append(&sidecar.RecordDraft{Kind: sidecar.RecordKindContext, Source: sidecar.RecordSourceHook, RunId: &runId,
			Body: &protocol.ContextBody{Stage: 1, Harness: "claude-code", Project: project}})
		if err != nil || len(refs) != 3 || refs[2].LogId != world.vaultId {
			t.Fatalf("a run's entries: %+v, %v", refs, err)
		}
		if err := laptop.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
		copies = append(copies, refs[2].EntryId)
	}
	opening := func(device *testShareDevice, entryId sidecar.Id) (*sidecar.RecordOpened, sidecar.RecordEntryState) {
		t.Helper()
		entry := device.shown(entryId)
		body := &protocol.CopyBody{}
		if entry.Kind() != sidecar.RecordKindCopy || proto.Unmarshal(entry.BodyBytes(), body) != nil || len(body.GetEntries()) != 1 {
			t.Fatalf("a copy reads as a %s", entry.Kind())
		}
		opened, err := sidecar.VerifyRecordOpening(body.GetEntries()[0])
		if err != nil {
			t.Fatal(err)
		}
		return opened, entry.State
	}
	before, _ := opening(laptop, copies[0])
	if !bytes.Contains(before.Body, []byte("violet key")) {
		t.Fatal("the vault's copy does not hold what the Team's record took")
	}

	laptop.redact("violet key")
	testShareSettle(4, laptop, phone)
	for _, device := range []*testShareDevice{laptop, phone} {
		opened, state := opening(device, copies[0])
		if state != sidecar.RecordEntryRedacted || len(opened.Salt) != 0 || len(opened.Body) != 0 || !bytes.Equal(opened.SignedBytes, before.SignedBytes) {
			t.Fatalf("the copy of the entry with the value reads %s, its body %q", state, opened.Body)
		}
		if opened, state := opening(device, copies[1]); state != sidecar.RecordEntryLive || !bytes.Contains(opened.Body, []byte("the green door")) {
			t.Fatalf("the copy of another entry reads %s", state)
		}
		// the run's own context and the copy
		if progress := device.progress(); progress == nil || !progress.Done || progress.PlaceCount != 2 || progress.LeftCount != 0 {
			t.Fatalf("the redaction ends as %+v", progress)
		}
	}
	world.requireGone("violet key", laptop, phone)
	testShareAlarms(t, laptop.testRecordDevice, phone.testRecordDevice)
}

// text in base64 twice over, which a release that opens one encoding does not read.
func testShareTwice(text string) string {
	return base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte(text))))
}

// SCRUB-13: a rule update has the desktop meet a private key in earlier history, which its rules redact at once. The
// laptop, which alone may erase, learns that history holds it. While the laptop's release reads less than the desktop's
// the redaction waits, whatever the laptop's own scan says; once it has the release, the key is gone on both.
func TestRedactionFoundByARescan(t *testing.T) {
	world := newTestRecordWorld(t)
	laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil)
	world.admit(laptop.testRecordDevice)
	if err := desktop.list.JoinKeysForTest(laptop.list); err != nil {
		t.Fatal(err)
	}
	private := testSharePrivateKey(7)
	ref := laptop.write(testRecordNote(nil, "winter panel "+testShareTwice(private)))[0]
	rescan := func(device *testShareDevice, depth int) {
		t.Helper()
		if err := device.record.Reader().Sync(t.Context(), world.vaultId); err != nil {
			t.Fatal(err)
		}
		if err := device.share.Rescan(t.Context(), world.vaultId, depth); err != nil {
			t.Fatal(err)
		}
	}
	rescan(laptop, 1)
	rescan(desktop, 1)
	testShareSettle(2, desktop, laptop)
	if count := len(laptop.view().Entries) + len(desktop.view().Entries); count != 0 {
		t.Fatalf("the last release found %d values", count)
	}

	rescan(desktop, sidecar.DefaultScrubSettings().DecodeDepth)
	testShareSettle(4, desktop, laptop)
	for _, device := range []*testShareDevice{desktop, laptop} {
		entry := device.entry(sidecar.RedactionStateRedact)
		if entry.DecidedHow != sidecar.RedactionDecidedRule || !device.view().HistoryRewritePending {
			t.Fatalf("the private key stands as %+v", entry)
		}
		progress := device.progress()
		if progress == nil || progress.Done || len(progress.WaitingFor) != 1 || progress.WaitingFor[0].SidecarId != desktop.sidecarId {
			t.Fatalf("while a device cannot read what another found: %+v", progress)
		}
	}
	if entry := desktop.shown(ref.EntryId); entry.State != sidecar.RecordEntryLive {
		t.Fatalf("the entry reads %s", entry.State)
	}

	rescan(laptop, sidecar.DefaultScrubSettings().DecodeDepth)
	testShareSettle(4, desktop, laptop)
	for _, device := range []*testShareDevice{desktop, laptop} {
		if progress := device.progress(); progress == nil || !progress.Done || progress.PlaceCount != 1 || progress.DeviceCount != 2 {
			t.Fatalf("once both have the release: %+v", progress)
		}
		entry := device.shown(ref.EntryId)
		if note := testShareNote(t, entry); entry.State != sidecar.RecordEntryRedacted || !strings.HasPrefix(note, "winter panel [REDACTED:private-key:") {
			t.Fatalf("the note reads %q", note)
		}
	}
	world.requireGone(testShareTwice(private), laptop, desktop)
	// a pass with nothing new files nothing
	count := len(world.decisions(laptop.sidecarId)) + len(world.decisions(desktop.sidecarId))
	testShareSettle(2, desktop, laptop)
	if after := len(world.decisions(laptop.sidecarId)) + len(world.decisions(desktop.sidecarId)); after != count {
		t.Fatalf("%d decisions became %d", count, after)
	}
	testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice)
}

// A redaction that was done begins again where a later scan meets the value: one the person made, and one a rule made at
// first sight, which no device had looked for in history.
func TestRedactionBeginsAgain(t *testing.T) {
	for name, test := range map[string]struct {
		value   string
		redact  func(device *testShareDevice, value string)
		already int
	}{
		"the person's": {value: testShareToken(9), already: 1, redact: func(device *testShareDevice, value string) { device.redact(value) }},
		"a rule's": {value: testSharePrivateKey(9), redact: func(device *testShareDevice, value string) {
			if sealed := device.seal(value, sidecar.NewId()); strings.Contains(sealed, value) {
				t.Fatal("a private key was sealed as written")
			}
		}},
	} {
		func() {
			defer sidecar.NameTestCaseForTest(t, name)()
			world := newTestRecordWorld(t)
			laptop, desktop := world.shareDevice(1, nil), world.shareDevice(2, nil)
			world.admit(laptop.testRecordDevice)
			if err := desktop.list.JoinKeysForTest(laptop.list); err != nil {
				t.Fatal(err)
			}
			for _, device := range []*testShareDevice{laptop, desktop} {
				if err := device.share.Rescan(t.Context(), world.vaultId, 1); err != nil {
					t.Fatal(err)
				}
			}
			drafts := []*sidecar.RecordDraft{testRecordNote(nil, "autumn panel "+testShareTwice(test.value))}
			if test.already != 0 {
				drafts = append(drafts, testRecordNote(nil, "spring panel "+test.value))
			}
			refs := laptop.write(drafts...)
			test.redact(laptop, test.value)
			testShareSettle(3, laptop, desktop)
			if progress := desktop.progress(); progress == nil || progress.Done != (test.already != 0) || progress.PlaceCount != test.already {
				t.Fatalf("on the last release: %+v", progress)
			}
			for _, device := range []*testShareDevice{laptop, desktop} {
				if err := device.record.Reader().Sync(t.Context(), world.vaultId); err != nil {
					t.Fatal(err)
				}
				if err := device.share.Rescan(t.Context(), world.vaultId, sidecar.DefaultScrubSettings().DecodeDepth); err != nil {
					t.Fatal(err)
				}
			}
			// what it files at one pass it reads at the next
			testShareSettle(2, desktop)
			if progress := desktop.progress(); progress.Done {
				t.Fatalf("a scan met the value again: %+v", progress)
			}
			testShareSettle(4, laptop, desktop)
			for _, device := range []*testShareDevice{laptop, desktop} {
				if progress := device.progress(); !progress.Done || progress.PlaceCount != test.already+1 {
					t.Fatalf("on the new release: %+v", progress)
				}
				if entry := device.shown(refs[0].EntryId); entry.State != sidecar.RecordEntryRedacted {
					t.Fatalf("the note reads %s", entry.State)
				}
			}
			testShareAlarms(t, laptop.testRecordDevice, desktop.testRecordDevice)
		}()
	}
}
