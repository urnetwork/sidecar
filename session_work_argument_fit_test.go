//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The last text is shorter before escaping, but saves 3,800 more bytes than
// an earlier one. The 64th slot must include it to fit the native journal.
func TestSessionNativeMixedWorkFitsByEncodedSavings(t *testing.T) {
	value := sessionWorkEntryFixture("work_items", 1)
	message := value["message"].(map[string]any)
	work := message["content"].([]any)[0].(map[string]any)
	work["id"] = "w1"
	work["arguments"].(map[string]any)["items"] = []any{map[string]any{"id": "x", "name": "sample", "state": "todo"}}
	content := []any{}
	for range 64 {
		content = append(content, map[string]any{"type": "text", "text": strings.Repeat("a", 4000)})
	}
	message["content"] = append(content, map[string]any{"type": "text", "text": strings.Repeat("\"", 3900)}, work)
	original := canonicalSessionWorkFixture(t, value)
	if len(original) != 265765 {
		t.Fatalf("mixed fixture size changed to %d", len(original))
	}
	var legacy []byte
	for _, packed := range []bool{false, true} {
		world := newHarnessRecordTestWorld(t, nil, nil)
		world.sessions.settings.WorkArgumentParts = packed
		node := &SessionNode{Key: "12345678", Type: SessionNodeMessage, Item: original}
		written, err := world.sessions.Journal(t.Context(), &SessionRun{RunId: NewId()}, node)
		if err != nil || len(written) != 1 {
			t.Fatalf("packed %t refused the native work item, %v", packed, err)
		}
		got := written[0]
		if len(got.Item) != 13891 || len(got.Parts) != 64 || got.Parts[0].GetPointer() != "/message/content/64/text" ||
			sessionHasPackedWorkArguments(got.Item) || got.Redactions != 0 {
			t.Fatalf("packed %t wrote %d bytes in %d parts with %d redactions", packed, len(got.Item), len(got.Parts), got.Redactions)
		}
		if !packed {
			legacy = got.Item
		} else if !bytes.Equal(legacy, got.Item) {
			t.Fatal("the small work object changed the native text references")
		}
	}
}

// A part of fixed size always has the same reference length regardless of its digest.
func sessionWorkFitSize(t *testing.T, original []byte, indices ...int) int {
	t.Helper()
	value, err := sessionItemDecode(original)
	if err != nil {
		t.Fatal(err)
	}
	entry := value.(map[string]any)
	content := entry["message"].(map[string]any)["content"].([]any)
	for _, index := range indices {
		block := content[index].(map[string]any)
		field := "text"
		size := 0
		if text, ok := block[field].(string); ok {
			size = len(text)
		} else {
			field = "arguments"
			size = len(canonicalSessionWorkFixture(t, block[field]))
			block["sidecarArgumentsEncoding"] = "json-parts-1"
			entry["sidecarWorkArguments"] = "json-parts-1"
			delete(entry, "type")
		}
		pointer := "/message/content/" + strconv.Itoa(index) + "/" + field
		block[field] = SessionPartRefOf(&protocol.SessionPart{Pointer: pointer, Sha256: make([]byte, 32), Size: uint64(size)})
	}
	return len(canonicalSessionWorkFixture(t, entry))
}

func TestSessionMixedWorkKeepsSuccessfulOrderAndFitsExactPackedCap(t *testing.T) {
	value := sessionWorkEntryFixture("work_items", 500)
	message := value["message"].(map[string]any)
	other := sessionWorkEntryFixture("work_plan", 450)["message"].(map[string]any)["content"].([]any)[0].(map[string]any)
	other["id"] = "work-2"
	message["content"] = append(message["content"].([]any), other,
		map[string]any{"type": "text", "text": strings.Repeat("a", 1000)},
		map[string]any{"type": "text", "text": strings.Repeat("\"", 900)})
	original := canonicalSessionWorkFixture(t, value)
	settings := DefaultRecordBodySettings()
	settings.SessionPartCount = 3
	charges := 0
	cut := func(hold bool) ([]byte, []*sessionPartCut, error) {
		decoded, err := sessionItemDecode(original)
		if err != nil {
			t.Fatal(err)
		}
		charges = 0
		return sessionCutPartsWithWorkArguments(decoded, settings, func(uint64) bool {
			charges++
			return hold
		}, true)
	}
	// Keep the old order whenever it fits, even with a smaller encoding available.
	settings.SessionItemByteCount = sessionWorkFitSize(t, original, 0, 1, 2)
	_, cuts, err := cut(true)
	if err != nil || charges != 3 || len(cuts) != 3 || cuts[2].part.GetPointer() != "/message/content/2/text" {
		t.Fatalf("the successful cut order changed, %v", err)
	}

	// Two calls need two block markers and exactly one entry envelope.
	settings.SessionItemByteCount = sessionWorkFitSize(t, original, 0, 1, 3)
	item, cuts, err := cut(true)
	if err != nil || len(item) != settings.SessionItemByteCount || charges != 3 || len(cuts) != 3 ||
		cuts[2].part.GetPointer() != "/message/content/3/text" || !sessionHasPackedWorkArguments(item) {
		t.Fatalf("expected three exact cuts, got %d bytes and %d charges, %v", len(item), charges, err)
	}
	var parts []*protocol.SessionPart
	held := map[string][]byte{}
	for _, c := range cuts {
		if c.content == nil || c.part.GetMediaType() != sessionPartMediaType {
			t.Fatal("lost packed UTF-8 content")
		}
		data, err := io.ReadAll(io.NewSectionReader(c.content, 0, c.content.Size()))
		if err != nil {
			t.Fatal(err)
		}
		held[c.part.GetPointer()] = data
		parts = append(parts, c.part)
	}
	if err := sessionRequirePackedWorkArguments(item, parts, held); err != nil {
		t.Fatal(err)
	}
	restored, err := SessionItemRestore(item, parts, held)
	if err != nil || !bytes.Equal(restored, original) {
		t.Fatalf("the held parts did not restore the original entry, %v", err)
	}
	_, cuts, err = cut(false)
	if err != nil || charges != 3 || len(cuts) != 3 {
		t.Fatalf("the run-hour check changed, %v", err)
	}
	for _, c := range cuts {
		if c.content != nil || !c.part.GetOmitted() {
			t.Fatal("a denied charge retained a part")
		}
	}
	settings.SessionItemByteCount--
	if _, _, err := cut(true); !errors.Is(err, ErrSessionNodeRefused) || charges != 0 {
		t.Fatalf("a one-byte excess must refuse before charging, %v", err)
	}
	settings.SessionItemByteCount++
	settings.SessionPartCount--
	if _, _, err := cut(true); !errors.Is(err, ErrSessionNodeRefused) || charges != 0 {
		t.Fatalf("a part-count excess must refuse before charging, %v", err)
	}
}

func TestSessionMixedWorkCountsTheFirstEnvelope(t *testing.T) {
	value := sessionWorkEntryFixture("work_items", 10)
	message := value["message"].(map[string]any)
	message["content"] = append(message["content"].([]any), map[string]any{"type": "text", "text": strings.Repeat("a", 472)})
	original := canonicalSessionWorkFixture(t, value)
	settings := DefaultRecordBodySettings()
	settings.SessionPartCount = 1
	settings.SessionItemByteCount = sessionWorkFitSize(t, original, 1)
	if sessionWorkFitSize(t, original, 0) <= settings.SessionItemByteCount {
		t.Fatal("the packed choice must exceed the text-only cap")
	}
	item, cuts, err := sessionCutPartsWithWorkArguments(value, settings, func(uint64) bool { return true }, true)
	if err != nil || len(cuts) != 1 || cuts[0].part.GetPointer() != "/message/content/1/text" ||
		len(item) != settings.SessionItemByteCount || sessionHasPackedWorkArguments(item) {
		t.Fatalf("unnecessary envelope exceeded the single part cap, %v", err)
	}
}
