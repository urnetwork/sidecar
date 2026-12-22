//go:build !js && !ios_extension && !sidecar_http

// QD-2134. Store the original assistant item and exercise both confirmed
// exports, including a plan carry recorded as a large session part.
package sidecar_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A sealed plan response survives replay. Neither the inline carry nor a
// cut piece or its pointer may accompany the unrelated assistant text.
func TestScrubSessionExportReasoning(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	ordinary := strings.Repeat("ordinary words ", 1600)
	encrypted := strings.Repeat("opaque response ", 1700)
	raw := []byte(`{"type":"reasoning","encrypted_content":"` + encrypted + `","summary":[{"text":"private summary"}]}`)
	carry := base64.StdEncoding.EncodeToString(raw)
	node := testSessionMessage("a", "", "assistant", ordinary)
	extra := `"sidecarPlanReasoning":{"provider":"plan","items":["` + carry + `"]},"nested":{"encrypted_content":"opaque one","EncryptedReasoning":"opaque two"},`
	node.Item = bytes.Replace(node.Item, []byte(`"role":"assistant"`), []byte(extra+`"role":"assistant"`), 1)
	world.journalNodes(run, node)
	nodes, pieces, held := world.stored()
	if len(nodes) != 1 || len(pieces) != 2 {
		t.Fatalf("wanted one item with both large parts, got %d and %d", len(nodes), len(pieces))
	}
	var publicId, privateId string
	for id, piece := range pieces {
		switch string(piece.Content) {
		case ordinary:
			publicId = hex.EncodeToString(id.Bytes())
		case carry:
			privateId = hex.EncodeToString(id.Bytes())
		}
	}
	if publicId == "" || privateId == "" {
		t.Fatal("journal did not retain the exact two parts")
	}
	for _, profile := range []string{"no list", "personal list"} {
		redactor := testSessionExportRedactor(t)
		redactor.SetPiiHashing(false)
		if profile == "personal list" {
			list, err := sidecar.NewRedactionList(nil)
			if err != nil {
				t.Fatal(profile, err)
			}
			redactor.SetList(list, func() bool { return true })
		}
		pi, err := world.record.SessionPiExport().Export(t.Context(), &sidecar.SessionPiExportArgs{
			RunId: run.RunId, Confirmed: true, Redactor: redactor,
		})
		if err != nil {
			t.Fatal(profile, err)
		}
		text := string(bytes.Join(pi.Lines, []byte("\n")))
		if !strings.Contains(text, ordinary) || strings.Contains(text, "sidecarPlanReasoning") ||
			strings.Contains(text, carry) || strings.Contains(text, "opaque") {
			t.Error(profile, "Pi lost text or exposed reasoning")
		}
		exported, err := world.record.Export().Export(t.Context(), &sidecar.RecordExportArgs{
			LogId: world.world.vaultId, RunId: &run.RunId, Format: sidecar.RecordExportFormatJsonl,
			Bodies: true, Confirmed: true, Redactor: redactor,
			Kinds: []sidecar.RecordKind{sidecar.RecordKindSessionEntry, sidecar.RecordKindSessionBlob},
		})
		if err != nil || len(exported.Lines) != 3 {
			t.Fatal(profile, "record export missing", err)
		}
		for _, data := range exported.Lines {
			var line map[string]any
			if err := json.Unmarshal(data, &line); err != nil {
				t.Fatal(profile, err)
			}
			switch line["entry"] {
			case publicId:
				if line["body"] == nil || line["salt"] == nil {
					t.Error(profile, "unrelated piece lost its valid opening")
				}
			case privateId:
				if line["body"] != nil || line["salt"] != nil || line["fields"] != nil || line["entry_version"] != nil {
					t.Error(profile, "private piece survived as body or fields")
				}
			default:
				fields, _ := line["fields"].(map[string]any)
				encoded, _ := fields["item"].(string)
				item, err := hex.DecodeString(encoded)
				if err != nil || len(item) == 0 || bytes.Contains(item, []byte("sidecarPlanReasoning")) ||
					bytes.Contains(item, []byte("opaque")) || fields["item_sha256"] != nil || fields["chain_sha256"] != nil ||
					line["body"] != nil || line["salt"] != nil {
					t.Error(profile, "node retained its old opening or private item")
				}
				if bytes.Contains(data, []byte(privateId)) || bytes.Contains(data, []byte("sidecarPlanReasoning")) ||
					!bytes.Contains(data, []byte(publicId)) {
					t.Error(profile, "wrong detached part references")
				}
			}
		}
	}
	// A direct name or copy is sufficient for an ordinary raw query.
	// Never expose the provider-only item by its node or by a piece id.
	_, reader, _ := world.openOn(t, run.RunId)
	if _, err := reader.Reader().FetchBodies(t.Context(), world.world.vaultId, nil); err != nil {
		t.Fatal(err)
	}
	projection := testRecordProjection(t, reader, 16)
	for _, entry := range held {
		if entry.Kind() != sidecar.RecordKindSessionEntry && entry.Kind() != sidecar.RecordKindSessionBlob {
			continue
		}
		id := hex.EncodeToString(entry.EntryId.Bytes())
		page, err := projection.Query(t.Context(), &sidecar.RecordQueryArgs{EntryId: &entry.EntryId})
		if err != nil || len(page.Rows) != 1 {
			t.Fatal("missing named record", err)
		}
		untrusted := page.Rows[0].Trust == sidecar.RecordTrustUntrusted
		if untrusted {
			if !page.Rows[0].Stub || page.Rows[0].Fields != nil || page.Rows[0].StubReason != sidecar.RecordStubUntrusted {
				t.Fatal("untrusted body reached an ordinary read")
			}
			if _, err := projection.Query(t.Context(), &sidecar.RecordQueryArgs{EntryId: &entry.EntryId, Untrusted: true}); !errors.Is(err, sidecar.ErrRecordProjectionNoTaint) {
				t.Fatal("untrusted named read skipped taint")
			}
		}
		taints := 0
		taint := func() error {
			taints++
			return nil
		}
		page, err = projection.Query(t.Context(), &sidecar.RecordQueryArgs{EntryId: &entry.EntryId, Untrusted: true, Taint: taint})
		if err != nil || len(page.Rows) != 1 || page.Tainted != untrusted {
			t.Fatal("missing named record under authorized taint", err)
		}
		row := page.Rows[0]
		streams, _ := reader.Reader().Streams(world.world.vaultId)
		var byCopy *sidecar.RecordQueryCopy
		for _, stream := range streams {
			if len(entry.Copies) > 0 && stream.StreamSidecarId == entry.Copies[0].StreamSidecarId && stream.RefId != (sidecar.Id{}) {
				byCopy = &sidecar.RecordQueryCopy{RefId: stream.RefId, Path: entry.Copies[0].Path}
				break
			}
		}
		if byCopy == nil {
			t.Fatal("missing synthetic copy")
		}
		copied, err := projection.Query(t.Context(), &sidecar.RecordQueryArgs{Copy: byCopy, Untrusted: true, Taint: taint})
		if err != nil || len(copied.Rows) != 1 || copied.Rows[0].EntryId != entry.EntryId ||
			copied.Rows[0].Stub != row.Stub || !reflect.DeepEqual(copied.Rows[0].Fields, row.Fields) {
			t.Error("named and copy queries returned different projections", err)
		}

		if untrusted && taints != 2 || !untrusted && taints != 0 {
			t.Error("wrong number of taint calls")
		}
		switch id {
		case publicId:
			if row.Stub || row.Fields["content"] != hex.EncodeToString([]byte(ordinary)) {
				t.Errorf("unrelated named piece withheld: %s, %s, %s, %d bytes", row.StubReason, row.Trust, row.State, row.BodyByteCount)
			}
		case privateId:
			if !row.Stub || row.Fields != nil {
				t.Error("private named piece exposed")
			}
		default:
			encoded, _ := row.Fields["item"].(string)
			item, err := hex.DecodeString(encoded)
			if err != nil || len(item) == 0 || bytes.Contains(item, []byte("sidecarPlanReasoning")) ||
				bytes.Contains(item, []byte("opaque")) || row.Fields["item_sha256"] != nil || row.Fields["chain_sha256"] != nil {
				t.Error("named node retained private reasoning or its old opening")
			}
		}
	}
	// A vault does not issue a team disclosure packet. Its own confirmed
	// Open is the operation that would supply an original to that packet.
	for _, entry := range held {
		if entry.Kind() != sidecar.RecordKindSessionEntry && entry.Kind() != sidecar.RecordKindSessionBlob {
			continue
		}
		ids := []sidecar.Id{entry.EntryId}
		out, err := reader.Disclosure().Open(t.Context(), &sidecar.RecordOpenArgs{EntryIds: ids, Confirmed: true})
		if hex.EncodeToString(entry.EntryId.Bytes()) == publicId {
			if err != nil || out == nil {
				t.Fatal("ordinary part refused", err)
			}
			packet, err := sidecar.ParseRecordDisclosurePacket(out.Packet)
			if err != nil || len(packet.Entries) != 1 || !bytes.Equal(packet.Entries[0].Opening.Body, entry.CommittedBody()) {
				t.Error("ordinary opening changed", err)
			}
		} else if !errors.Is(err, sidecar.ErrRecordDisclosureArgs) || out != nil {
			t.Error("a private reasoning opening was available", err)
		}
	}
	view, err := world.record.SessionReader().Open(t.Context(), world.world.vaultId, run.RunId)
	if err != nil || len(view.Nodes) != 1 || view.Nodes[0].Body == nil {
		t.Fatal("missing original", err)
	}
	original := view.Nodes[0]
	replay, err := sidecar.SessionItemRestore(original.Body.Item, original.Body.Parts, original.PartBytes)
	if err != nil || !bytes.Contains(replay, []byte(carry)) || !bytes.Contains(replay, []byte(ordinary)) {
		t.Fatal("export changed sealed replay")
	}
}

// The gateway records a plan's private item under its own name. No export and no shown tree holds it, and the answer
// beside it stays.
func TestScrubSessionExportGatewayReasoning(t *testing.T) {
	world := newTestSessionJournalWorld(t, nil, nil)
	run := testSessionRun()
	carry := base64.StdEncoding.EncodeToString([]byte(`{"type":"reasoning","encrypted_content":"opaque response","summary":[{"text":"private summary"}]}`))
	reasoning := &sidecar.SessionNode{Key: "a", Type: sidecar.SessionNodeMessage,
		Item: []byte(`{"type":"reasoning","id":"rs_a","summary":[],"sidecar_plan_carry":{"provider":"chatgpt","items":["` + carry + `"]}}`)}
	world.journalNodes(run, reasoning, testSessionMessage("b", "a", "assistant", "the visible answer"))
	nodes, _, _ := world.stored()
	kept := 0
	for _, node := range nodes {
		if bytes.Contains(node.GetItem(), []byte(carry)) {
			kept++
		}
	}
	if len(nodes) != 2 || kept != 1 {
		t.Fatalf("the sealed journal holds %d nodes, %d with the private item", len(nodes), kept)
	}
	private := func(text string) bool {
		return strings.Contains(text, "sidecar_plan_carry") || strings.Contains(text, carry)
	}
	pi, err := world.record.SessionPiExport().Export(t.Context(), &sidecar.SessionPiExportArgs{RunId: run.RunId, Confirmed: true, Redactor: testSessionExportRedactor(t)})
	if err != nil {
		t.Fatal(err)
	}
	if text := string(bytes.Join(pi.Lines, []byte("\n"))); private(text) || !strings.Contains(text, "the visible answer") {
		t.Errorf("the Pi export holds the private item or lost the answer: %s", text)
	}
	exported, err := world.record.Export().Export(t.Context(), &sidecar.RecordExportArgs{
		LogId: world.world.vaultId, RunId: &run.RunId, Format: sidecar.RecordExportFormatJsonl, Bodies: true, Confirmed: true,
		Redactor: testSessionExportRedactor(t), Kinds: []sidecar.RecordKind{sidecar.RecordKindSessionEntry, sidecar.RecordKindSessionBlob},
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := ""
	for _, data := range exported.Lines {
		var line struct {
			Body   []byte         `json:"body"`
			Fields map[string]any `json:"fields"`
		}
		if err := json.Unmarshal(data, &line); err != nil {
			t.Fatal(err)
		}
		encoded, _ := line.Fields["item"].(string)
		item, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		lines += string(line.Body) + string(item) + "\n"
	}
	if len(exported.Lines) != 2 || private(lines) || !strings.Contains(lines, "the visible answer") {
		t.Errorf("the record export holds the private item or lost the answer: %q", lines)
	}
	_, _, view := world.openOn(t, run.RunId)
	shown := sidecar.HarnessShowReplyOf(view, &sidecar.HarnessShowParams{Terminal: true}, nil)
	texts := ""
	for _, node := range shown.Nodes {
		texts += node.Item + "\n"
	}
	if len(shown.Nodes) != 2 || private(texts) || !strings.Contains(texts, `"rs_a"`) || !strings.Contains(texts, "the visible answer") {
		t.Errorf("the person's screen shows the private item or lost the rest: %s", texts)
	}
}
