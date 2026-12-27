//go:build !ios_extension && !sidecar_http && !js

// The check a native turn receipt holds a recorded item to (harness_record.go): the item as its node holds it, each
// large part by its reference (DESIGN-COMPUTE §24.5), is the item the Harness wrote whole, for a text part, a native
// work argument part, and no part; and each way it can fail: an omitted part, a part of other bytes,
// size or pointer, a reference not the part's own, and a change outside any part.

package sidecar

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An assistant entry whose text is long enough to need a part.
func testSessionItemWholeText(text string) map[string]any {
	return map[string]any{
		"type": "message", "id": "a1b2c3d4", "parentId": "e5f6a7b8", "timestamp": "2026-12-16T00:00:00.000Z",
		"message": map[string]any{
			"role":    "assistant",
			"content": []any{map[string]any{"type": "text", "text": text}},
		},
	}
}

// value cut as the journal cuts it, keepWhole answering hold: the recorded item and its parts.
func testSessionItemWholeCut(t *testing.T, value map[string]any, hold bool, workPointers ...string) ([]byte, []*protocol.SessionPart) {
	t.Helper()
	encoded := canonicalSessionWorkFixture(t, value)
	decoded, err := sessionItemDecode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	keepWhole := func(uint64) bool { return hold }
	item, cuts, err := sessionCutParts(decoded, DefaultRecordBodySettings(), keepWhole, workPointers...)
	if err != nil {
		t.Fatal(err)
	}
	parts := []*protocol.SessionPart{}
	for _, cut := range cuts {
		parts = append(parts, cut.part)
	}
	return item, parts
}

// A text part kept whole passes against its uncut item and fails against any other.
func TestSessionItemWholeHoldsATextPartToItsItem(t *testing.T) {
	text := strings.Repeat("The delivery notes are available to the reviewer.\n", 400)
	value := testSessionItemWholeText(text)
	uncut := canonicalSessionWorkFixture(t, value)
	recorded, parts := testSessionItemWholeCut(t, testSessionItemWholeText(text), true)
	if len(parts) != 1 || parts[0].GetPointer() != "/message/content/0/text" || parts[0].GetOmitted() ||
		DefaultRecordBodySettings().SessionItemByteCount < len(recorded) {
		t.Fatalf("the fixture did not cut one whole text part: %d parts", len(parts))
	}
	if !sessionItemWhole(uncut, recorded, parts) {
		t.Fatal("a whole text part did not hold to its own uncut item")
	}

	// the same text, one byte changed at the end: its size holds, its hash does not
	other := canonicalSessionWorkFixture(t, testSessionItemWholeText(text[:len(text)-2]+"!\n"))
	if sessionItemWhole(other, recorded, parts) {
		t.Fatal("a part held to text of other bytes")
	}
	// a longer text: its size does not hold
	if sessionItemWhole(canonicalSessionWorkFixture(t, testSessionItemWholeText(text+"x")), recorded, parts) {
		t.Fatal("a part held to text of another size")
	}
	// the part's own text, but another member changed
	changed := testSessionItemWholeText(text)
	changed["timestamp"] = "2026-12-16T00:00:01.000Z"
	if sessionItemWhole(canonicalSessionWorkFixture(t, changed), recorded, parts) {
		t.Fatal("an item that differs outside its part held")
	}
	// no member at the part's pointer in the uncut item
	moved := testSessionItemWholeText(text)
	block := moved["message"].(map[string]any)["content"].([]any)[0].(map[string]any)
	block["data"] = block["text"]
	delete(block, "text")
	if sessionItemWhole(canonicalSessionWorkFixture(t, moved), recorded, parts) {
		t.Fatal("a part held to an item with nothing at its pointer")
	}

	// a part whose reference in the recorded item is not its own
	forged := proto.CloneOf(parts[0])
	forged.Sha256 = bytes.Repeat([]byte{0x5a}, len(forged.GetSha256()))
	if sessionItemWhole(uncut, recorded, []*protocol.SessionPart{forged}) {
		t.Fatal("a part whose reference is not in its item held")
	}
	// the recorded item with its reference replaced by the text: the part names no reference
	if sessionItemWhole(uncut, uncut, parts) {
		t.Fatal("an uncut item held as its own recorded form beside a part")
	}

	// past the run's budget the part is kept by hash and size only, so the item is not whole
	omittedItem, omitted := testSessionItemWholeCut(t, testSessionItemWholeText(text), false)
	if len(omitted) != 1 || !omitted[0].GetOmitted() {
		t.Fatal("the fixture did not omit its part")
	}
	if sessionItemWhole(uncut, omittedItem, omitted) {
		t.Fatal("an omitted part held")
	}
}

// An omitted part names the text it was cut from by hash and size, and no other text or item.
func TestSessionItemMatchesAnOmittedPart(t *testing.T) {
	text := strings.Repeat("The delivery notes are available to the reviewer.\n", 400)
	recorded, parts := testSessionItemWholeCut(t, testSessionItemWholeText(text), false)
	if len(parts) != 1 || !parts[0].GetOmitted() {
		t.Fatal("the fixture did not omit its part")
	}
	if !sessionItemMatches(canonicalSessionWorkFixture(t, testSessionItemWholeText(text)), recorded, parts) {
		t.Fatal("an omitted part did not match its own text")
	}
	if !parts[0].GetOmitted() {
		t.Fatal("the comparison changed the part it read")
	}
	changed := testSessionItemWholeText(text)
	changed["timestamp"] = "2026-12-16T00:00:01.000Z"
	for name, value := range map[string]map[string]any{
		"text of the same size":  testSessionItemWholeText(text[:len(text)-2] + "!\n"),
		"text of another size":   testSessionItemWholeText(text + "x"),
		"another item around it": changed,
	} {
		if sessionItemMatches(canonicalSessionWorkFixture(t, value), recorded, parts) {
			t.Fatalf("an omitted part matched %s", name)
		}
	}
	// the hash alone, or the size alone, is not enough
	for name, forge := range map[string]func(part *protocol.SessionPart){
		"hash": func(part *protocol.SessionPart) { part.Sha256 = bytes.Repeat([]byte{0x5a}, len(part.GetSha256())) },
		"size": func(part *protocol.SessionPart) { part.Size += 1 },
	} {
		forged := proto.CloneOf(parts[0])
		forge(forged)
		if sessionItemMatches(canonicalSessionWorkFixture(t, testSessionItemWholeText(text)), recorded, []*protocol.SessionPart{forged}) {
			t.Fatalf("an omitted part of another %s matched", name)
		}
	}
}

// With no parts the recorded item is the uncut item, byte for byte.
func TestSessionItemWholeWithoutPartsIsEquality(t *testing.T) {
	value := testSessionItemWholeText("a short answer")
	uncut := canonicalSessionWorkFixture(t, value)
	recorded, parts := testSessionItemWholeCut(t, testSessionItemWholeText("a short answer"), true)
	if len(parts) != 0 || !bytes.Equal(recorded, uncut) || !sessionItemWhole(uncut, recorded, nil) {
		t.Fatal("a small item did not hold as itself")
	}
	if sessionItemWhole(canonicalSessionWorkFixture(t, testSessionItemWholeText("another answer")), recorded, nil) {
		t.Fatal("a small item held to another")
	}
}

// A native work tool's argument object kept as one JSON part holds to its uncut object and to no other.
func TestSessionItemWholeHoldsAWorkArgumentPart(t *testing.T) {
	value := sessionWorkEntryFixture("work_items", 500)
	uncut := canonicalSessionWorkFixture(t, value)
	recorded, parts := testSessionItemWholeCut(t, sessionWorkEntryFixture("work_items", 500), true, sessionWorkArgumentPointers(value)...)
	if len(parts) != 1 || parts[0].GetPointer() != "/message/content/0/arguments" || parts[0].GetOmitted() {
		t.Fatalf("the fixture did not cut one whole argument part: %d parts", len(parts))
	}
	if !sessionItemWhole(uncut, recorded, parts) {
		t.Fatal("a whole argument part did not hold to its own uncut item")
	}
	other := sessionWorkEntryFixture("work_items", 500)
	other["message"].(map[string]any)["content"].([]any)[0].(map[string]any)["arguments"].(map[string]any)["step"] = "verify"
	if sessionItemWhole(canonicalSessionWorkFixture(t, other), recorded, parts) {
		t.Fatal("an argument part held to another object")
	}
}

// An assistant's call of a work tool with itemCount items.
func sessionWorkEntryFixture(toolName string, itemCount int) map[string]any {
	items := make([]any, itemCount)
	for i := range items {
		items[i] = map[string]any{"id": fmt.Sprintf("r%d", i+1), "name": fmt.Sprintf("repository-%d", i+1), "state": "todo"}
	}
	return map[string]any{
		"type": "message", "id": "12345678", "parentId": nil, "timestamp": "2026-12-05T00:00:00.000Z",
		"message": map[string]any{
			"role": "assistant",
			"content": []any{map[string]any{
				"type": "toolCall", "id": "work-1", "name": toolName,
				"arguments": map[string]any{"step": "migrate", "total": itemCount, "items": items},
			}},
		},
	}
}

// value as the record keeps it.
func canonicalSessionWorkFixture(t *testing.T, value any) []byte {
	t.Helper()
	item, err := sessionCanonical(value)
	if err != nil {
		t.Fatal(err)
	}
	return item
}
