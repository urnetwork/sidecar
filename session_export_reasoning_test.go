//go:build !js && !ios_extension && !sidecar_http

// QD-2134. Store the original assistant item and exercise both confirmed
// exports, including a plan carry recorded as a large session part.
package sidecar_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	nodes, pieces, _ := world.stored()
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
		t.Run(profile, func(t *testing.T) {
			redactor := testSessionExportRedactor(t)
			redactor.SetPiiHashing(false)
			if profile == "personal list" {
				list, err := sidecar.NewRedactionList(nil)
				if err != nil {
					t.Fatal(err)
				}
				redactor.SetList(list, func() bool { return true })
			}
			pi, err := world.record.SessionPiExport().Export(t.Context(), &sidecar.SessionPiExportArgs{
				RunId: run.RunId, Confirmed: true, Redactor: redactor,
			})
			if err != nil {
				t.Fatal(err)
			}
			text := string(bytes.Join(pi.Lines, []byte("\n")))
			if !strings.Contains(text, ordinary) || strings.Contains(text, "sidecarPlanReasoning") ||
				strings.Contains(text, carry) || strings.Contains(text, "opaque") {
				t.Error("Pi lost text or exposed reasoning")
			}
			exported, err := world.record.Export().Export(t.Context(), &sidecar.RecordExportArgs{
				LogId: world.world.vaultId, RunId: &run.RunId, Format: sidecar.RecordExportFormatJsonl,
				Bodies: true, Confirmed: true, Redactor: redactor,
				Kinds: []sidecar.RecordKind{sidecar.RecordKindSessionEntry, sidecar.RecordKindSessionBlob},
			})
			if err != nil || len(exported.Lines) != 3 {
				t.Fatal("record export missing", err)
			}
			for _, data := range exported.Lines {
				var line map[string]any
				if err := json.Unmarshal(data, &line); err != nil {
					t.Fatal(err)
				}
				switch line["entry"] {
				case publicId:
					if line["body"] == nil || line["salt"] == nil {
						t.Error("unrelated piece lost its valid opening")
					}
				case privateId:
					if line["body"] != nil || line["salt"] != nil || line["fields"] != nil || line["entry_version"] != nil {
						t.Error("private piece survived as body or fields")
					}
				default:
					fields, _ := line["fields"].(map[string]any)
					encoded, _ := fields["item"].(string)
					item, err := hex.DecodeString(encoded)
					if err != nil || len(item) == 0 || bytes.Contains(item, []byte("sidecarPlanReasoning")) ||
						bytes.Contains(item, []byte("opaque")) || fields["item_sha256"] != nil || fields["chain_sha256"] != nil ||
						line["body"] != nil || line["salt"] != nil {
						t.Error("node retained its old opening or private item")
					}
					if bytes.Contains(data, []byte(privateId)) || bytes.Contains(data, []byte("sidecarPlanReasoning")) ||
						!bytes.Contains(data, []byte(publicId)) {
						t.Error("wrong detached part references")
					}
				}
			}
		})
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
