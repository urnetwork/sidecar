//go:build !ios_extension && !sidecar_http && !js

// The enrolled file reader must accept the exact output of a separate
// member's export. A received reference has no ordinary runnable graph.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The same archive crosses the enrolled, spilling reader used by T17.
func TestProgramImportStagedReference(t *testing.T) {
	program, settings := testProgramImportDefinition(t)
	data, err := encodeAgentxDefinition(program, time.Time{}, settings)
	if err != nil {
		t.Fatal(err)
	}
	backend, receiver := testAgentxEnrolledHost(t, 0)
	archive, err := receiver.readProgramAgentx(t.Context(), bytes.NewReader(data))
	if err != nil || archive == nil || archive.definition != nil || archive.sourceSha256 != sha256.Sum256(data) {
		t.Fatalf("the recipient could not review the exported reference: %v", err)
	}
	testRequireAgentxStagingEmpty(t, backend)
}

// Build independent sender and recipient worlds. The recipient has no
// installation, provider consent or previous review for this public tree.
func testProgramImportRecipient(t *testing.T) (*testProgramImportWorld, *importRunnerFixture, *ProgramSettings, []byte) {
	t.Helper()
	program, sender := testProgramImportDefinition(t)
	data, err := encodeAgentxDefinition(program, time.Time{}, sender)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestProgramImportWorld(t, nil)
	backend, receiver := testAgentxEnrolledHost(t, 0)
	t.Cleanup(func() { testRequireAgentxStagingEmpty(t, backend) })
	host := &importRunnerFixture{importFixture: testImportFixture(t)}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	world.importer.sources.read = receiver.readProgramAgentx
	world.importer.sources.packs = func() (*ProgramSettings, error) { return settings, nil }
	return world, host, settings, data
}

// T17 must present the recipient's T56 sheet without creating an ordinary
// import token. Only the person's subsequent confirmed Get may write.
func TestProgramImportReferenceReviewAndGet(t *testing.T) {
	world, host, settings, data := testProgramImportRecipient(t)
	ctx := t.Context()
	sheet, err := world.importer.Review(ctx, bytes.NewReader(data), true)
	if err != nil || sheet == nil || sheet.ProgramPackReview == nil {
		t.Fatal("no pack review", err)
	}
	digest := sha256.Sum256(data)
	if sheet.FileKind != ProgramKindImport || sheet.Sha256 != hex.EncodeToString(digest[:]) ||
		sheet.Trusted || sheet.ReviewId != "" || len(sheet.Agents) != 0 || sheet.History.InFile ||
		sheet.Reference == nil || sheet.Name != sheet.Reference.Name || sheet.Reference.Enclave != "" ||
		sheet.Reference.Snapshot != "" || sheet.Reference.Fields == nil || sheet.Reference.Fields.Featured != nil ||
		sheet.Reference.Fields.Harness != "codex" || len(sheet.Items) == 0 ||
		sheet.Offer == nil || sheet.Offer.Provider != "hippius" || sheet.Offer.PricePerHour != 120_000_000 {
		t.Fatal("wrong recipient review")
	}
	raw, err := json.Marshal(sheet)
	var preview ProgramPackReview
	if err != nil || json.Unmarshal(raw, &preview) != nil || preview.Offer == nil || *preview.Offer != *sheet.Offer ||
		preview.Reference == nil || preview.Reference.Fields.GetCommit() != sheet.Reference.Fields.Commit {
		t.Fatal("the app could not read the pack preview at the top level", err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil || len(keys) != 10 || string(keys["review_id"]) != "\"\"" || string(keys["trusted"]) != "false" {
		t.Fatal("mixed ordinary and pack review fields", err)
	}
	for _, key := range []string{"file_kind", "name", "sha256", "reference", "offer", "items", "notices", "setup_host_reasons"} {
		if keys[key] == nil {
			t.Fatal("missing review field", key)
		}
	}
	if _, err := world.importer.Import(ctx, sheet.ReviewId, nil, true); !errors.Is(err, ErrProgramImportReviewExpired) {
		t.Fatal("ordinary Import accepted a reference", err)
	}
	if _, err := settings.GetPack(ctx, preview.Reference, preview.Offer, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal("Get proceeded without the person's confirmation", err)
	}
	if len(world.importer.reviews) != 0 || world.importer.reading != 0 || len(world.store.puts) != 0 ||
		host.resolves != 0 || len(host.requests) == 0 || len(host.disclosures) != 0 || len(host.broker) != 0 || len(host.saved) != 0 {
		t.Fatal("review changed state or resolved the branch")
	}
	state, err := settings.GetPack(ctx, preview.Reference, preview.Offer, true)
	if err != nil || state == nil || state.Phase != "ready" || len(host.disclosures) == 0 ||
		len(host.broker) != 1 || len(host.saved) != 1 || host.resolves != 0 || len(world.store.puts) != 0 {
		t.Fatal("confirmed Get did not use the exact displayed pin", err)
	}
}

// Refuse foreign attachments and noncanonical or ambiguous manifests
// before even opening the recipient's source reader.
func TestProgramImportReferenceSingleCanonicalMember(t *testing.T) {
	world, host, settings, data := testProgramImportRecipient(t)
	ref, err := settings.ReadImportReference(data)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := ref.shareManifest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readAgentxArchive(bytes.NewReader(data), settings); !errors.Is(err, errAgentxRefused) {
		t.Fatal("a graph-only reader admitted a reference", err)
	}
	refuse := func(body []byte, members ...agentxTestMember) {
		t.Helper()
		raw, _ := testAgentxTar(t, members, func([]byte) []byte { return body })
		if sheet, err := world.importer.Review(t.Context(), bytes.NewReader(testAgentxGzip(t, raw)), true); sheet != nil || !errors.Is(err, errAgentxRefused) {
			t.Fatal("accepted extra shared data", err)
		}
	}
	for _, name := range []string{"graph.json", "schedule.json", "sessions/lead.jsonl", "agents/lead.md", "agentx.json"} {
		refuse(manifest, testAgentxFile(name, "{}"))
	}
	refuse(append(bytes.Clone(manifest), ' '))
	refuse(bytes.Replace(manifest, []byte("{"), []byte("{\"trusted\":true,"), 1))
	refuse(bytes.Replace(manifest, []byte("{"), []byte("{\"kind\":\"import\","), 1))
	if len(host.requests) != 0 || len(world.importer.reviews) != 0 || world.importer.reading != 0 {
		t.Fatal("a malformed reference reached the source reader or retained a review")
	}
}

// Change local authority while obtaining an otherwise valid fresh quote.
type testProgramImportChangingOffer struct {
	*importRunnerFixture
	change func()
}

// The signed machine still matches the requested size.
func (self *testProgramImportChangingOffer) EnclaveOffer(ctx context.Context, size string) (*protocol.CanonicalAction, error) {
	action, err := self.importRunnerFixture.EnclaveOffer(ctx, size)
	self.change()
	return action, err
}

// Every read uses the current enrolled recipient and the pinned tree.
// A fresh quote crossing a change in authority must not be shown.
func TestProgramImportReferenceRecipientAuthority(t *testing.T) {
	world, host, settings, data := testProgramImportRecipient(t)
	refuse := func(confirmed bool, want error) {
		t.Helper()
		if sheet, err := world.importer.Review(t.Context(), bytes.NewReader(data), confirmed); sheet != nil || !errors.Is(err, want) {
			t.Fatalf("wanted %v, got %v", want, err)
		}
	}
	refuse(false, ErrProgramConfirmationRequired)
	world.tagged = true
	refuse(true, ErrProgramTaggedSidecar)
	world.tagged = false
	settings.ImportHost = nil
	refuse(true, ErrProgramImportUnavailable)
	settings.ImportHost = host
	world.importer.sources.packs = func() (*ProgramSettings, error) {
		world.vault.memberId = NewId()
		return settings, nil
	}
	refuse(true, ErrProgramVaultUnavailable)
	if len(host.requests) != 0 {
		t.Fatal("a refused caller reached the public reader")
	}
	world.importer.sources.packs = func() (*ProgramSettings, error) { return settings, nil }
	licence := host.files["LICENSE"]
	delete(host.files, "LICENSE")
	refuse(true, ErrProgramImportShared)
	host.files["LICENSE"] = licence
	settings.ImportHost = &testProgramImportChangingOffer{importRunnerFixture: host, change: func() { world.vault.vaultId = NewId() }}
	refuse(true, ErrProgramVaultUnavailable)
	if len(world.importer.reviews) != 0 || world.importer.reading != 0 || len(world.store.puts) != 0 ||
		len(host.disclosures) != 0 || len(host.broker) != 0 || len(host.saved) != 0 || host.resolves != 0 {
		t.Fatal("a refused review changed the recipient's state")
	}
}
