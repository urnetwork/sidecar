//go:build !js && !ios_extension && !sidecar_http

// Definition export against a signed synthetic member scope and a private native store.

package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Supply only synthetic scan forms without starting a service.
type testProgramExportSecrets [][]byte

func (self testProgramExportSecrets) SupportSecrets() [][]byte { return self }

// A signed member and its local store, with synthetic sources for both credential scans.
type testProgramExport struct {
	host    *Sidecar
	net     *testConfigNet
	scope   *MemberTeamScope
	backend *testAgentxStageBackend
	clock   *testEnvelopeClock
	custody *testComputeCustodySource
}

// Copy the signed identity to the native backend before capturing the operation's scope.
func newTestProgramExport(t *testing.T, vault bool, extra testProgramExportSecrets) *testProgramExport {
	t.Helper()
	host, _, net, previous := newTestMemberTeamScope(t)
	if vault {
		testConsentRowsRepo(net, net.owner, "export review vault", protocol.RepoKind_REPO_KIND_VAULT)
	}
	storage, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	backend := &testAgentxStageBackend{osStoreBackend: storage.(*osStoreBackend)}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(net.networkId); err != nil {
		t.Fatal(err)
	}
	encoded, err := previous.keychain.getRecord(memberTeamIdentityRecord)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(encoded)
	secrets := instance.secrets(net.networkId, sidecarCoreSecretsNamespace)
	if err := secrets.Put(sidecarIdentityRecordName, encoded); err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(previous.network); err != nil {
		t.Fatal(err)
	}
	host.instance, host.coreSecrets = instance, secrets
	host.generation.sidecar = host
	host.generation.connectInstanceId = previous.network.ConnectInstanceId
	host.lifecycle = sidecarLifecycle{state: SidecarStateOnline, generation: host.generation.generation}
	clock := newTestEnvelopeClock()
	host.settings.Clock = clock
	scope, err := host.CaptureMemberTeamScope(t.Context(), net.ownerMemberId)
	if err != nil {
		t.Fatal(err)
	}
	components := newSidecarComputeComponents(host, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(supportComponentName, func(*Sidecar) (*SupportClient, error) {
			return &SupportClient{sources: supportClientSources{SupportSources: &SupportSources{Secrets: extra}}}, nil
		}, nil),
	})
	t.Cleanup(components.close)
	host.compute.Store(components)
	custody := &testComputeCustodySource{}
	remove, err := host.RegisterComputeCustody(ComputeCustodyKindConnectionCredential, custody)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)
	return &testProgramExport{host: host, net: net, scope: scope, backend: backend, clock: clock, custody: custody}
}

// Freeze a review without supplying a destination.
func (self *testProgramExport) review(t *testing.T, program *Program) (*programExportReview, *programExportSheet) {
	t.Helper()
	before := self.backend.stageRenames
	review, sheet, err := self.host.reviewProgramExportDefinition(t.Context(), self.scope, program,
		testAgentxWrittenTime(), defaultProgramExportSettings())
	if err != nil || review == nil || sheet == nil || before != self.backend.stageRenames {
		t.Fatalf("review missing or wrote scratch: %v", err)
	}
	return review, sheet
}

// Supply a lease and an unpublished buffer. Check disposal before releasing the lease.
func (self *testProgramExport) write(t *testing.T, review *programExportReview) ([]byte, error) {
	t.Helper()
	release := self.host.instance.Hold()
	defer release()
	keychain := self.scope.keychain
	generation, err := keychain.holdGeneration(0)
	if err != nil {
		t.Fatal(err)
	}
	defer keychain.releaseGeneration(generation)
	stage := testNewAgentxStage(t, self.host.LocalStore(), 0)
	var output bytes.Buffer
	err = review.writePrivate(t.Context(), self.scope, stage, &output)
	path := filepath.Join(self.backend.directory, networkTreeName, self.scope.NetworkId().String(),
		networkScratchName, agentxStagingDirectory, stage.name)
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) || stage.store.touched || len(stage.payloads) != 0 {
		t.Fatalf("retained an export stage: %v", statErr)
	}
	return output.Bytes(), err
}

func TestProgramExportManifestAloneWithoutHistory(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	program.Trusted, program.Favorite = true, true
	program.Agents[0].Spec.Instructions = strings.Repeat("Synthetic instructions.\n", 4096)
	review, sheet := fixture.review(t, program)
	if len(sheet.removedByRule) != 0 || !slices.Equal(sheet.agents, []programExportAgent{
		{name: "beta", model: "model-b"}, {name: "alpha", model: "model-a"},
	}) {
		t.Fatal("the sheet omitted or changed the reviewed models")
	}
	data, err := fixture.write(t, review)
	if err != nil || fixture.backend.stageRenames == 0 {
		t.Fatalf("definition did not pass through sealed staging: %v", err)
	}
	archive := testReadAgentxWrittenDefinition(t, data, nil)
	if archive.definition.Agents[0].Spec.Instructions != program.Agents[0].Spec.Instructions {
		t.Fatal("a clean instruction changed")
	}
	if data, err := fixture.write(t, review); len(data) != 0 || !errors.Is(err, errProgramExportUnavailable) {
		t.Fatal("a review could produce a second archive")
	}
}

func TestProgramExportWritesWhatSheetShowed(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	program.Kind, program.Parent = ProgramKindDerived, &Id{99}
	program.Agents[1].Spec.Budget = &HarnessBudget{Id: Id{72}, RunNanoUsd: 32}
	want, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
	if err != nil {
		t.Fatal(err)
	}
	review, sheet := fixture.review(t, program)
	*program.Parent = Id{50}
	program.Agents[1].Spec.Budget.RunNanoUsd++
	program.Agents[1].Spec.Tools[0] = "other"
	program.Agents[1].Spec.Model = "model-after-review"
	program.Agents[1].Spec.Instructions = "changed"
	program.Edges[0].Kind = ProgramEdgeLaunches
	program.Inputs[0].Prompt = "changed"
	sheet.agents[0].model = "different"
	data, err := fixture.write(t, review)
	if err != nil || !bytes.Equal(data, want) {
		t.Fatalf("the archive changed with a mutable input: %v", err)
	}
}

func TestProgramExportRemovesSecretsAndCounts(t *testing.T) {
	held := []byte("synthetic credential for the export fixture")
	extra := []byte("additional synthetic scan fixture")
	fixture := newTestProgramExport(t, true, testProgramExportSecrets{extra})
	fixture.custody.credentials = [][]byte{held}
	program := testProgramDefinition()
	program.Name = "Name " + string(held)
	program.Description = "Before " + string(extra) + " after"
	program.Source = hex.EncodeToString(held)
	program.Inputs[0].Prompt = base64.RawURLEncoding.EncodeToString(held)
	program.Agents[0].Role = string(held)
	program.Agents[1].Spec.Instructions = "begin\n" + string(held) + "\nend"
	review, sheet := fixture.review(t, program)
	if len(sheet.removedByRule) != 1 || sheet.removedByRule[SecretMatchCredential] != 6 ||
		!fixture.custody.returnedCleared() || program.Name != "Name "+string(held) {
		t.Fatal("review changed its input, retained a scan value or counted incorrectly")
	}
	data, err := fixture.write(t, review)
	if err != nil {
		t.Fatal(err)
	}
	got := testReadAgentxWrittenDefinition(t, data, nil).definition
	if got.Name != "Name [removed]" || got.Description != "Before [removed] after" || got.Source != "[removed]" ||
		got.Inputs[0].Prompt != "[removed]" || got.Agents[0].Role != "[removed]" || got.Agents[1].Spec.Instructions != "begin\n[removed]\nend" {
		t.Fatal("a reviewed text field did not receive the complete replacement")
	}
}

// Exercise all synthetic non-personal secret classes against the record's own expected spans.
func TestProgramExportRemovesRecordPatterns(t *testing.T) {
	matcher := NewSecretMatcher(nil, nil)
	for i, sample := range loadRedactTestCorpus(t).Positives {
		if strings.HasPrefix(sample.Rule, "pii-") {
			continue
		}
		text, start, end := expandRedactTestText(t, sample.Text, uint64(i+1))
		remaining := defaultProgramExportSettings().matchMaxCount
		counts := map[string]int{}
		got, err := programExportText(t.Context(), matcher, text, &remaining, counts)
		if err != nil || strings.Contains(got, text[start:end]) || !strings.Contains(got, "[removed]") || counts[sample.Rule] == 0 {
			t.Errorf("rule %s failed to remove and count the complete span: %v", sample.Rule, err)
		}
	}
	// A short optional header puts the marker before the fallback rule could capture
	// the remaining body. Only the whole-block rule can remove all of this test value.
	program := testProgramDefinition()
	block := "-----BEGIN PRIVATE KEY-----\nNote: [REDACTED:sample]\n" + strings.Repeat("A", 96) + "\n-----END PRIVATE KEY-----"
	program.Agents[0].Spec.Instructions = "before\n" + block + "\nafter"
	fixture := newTestProgramExport(t, true, nil)
	review, sheet := fixture.review(t, program)
	data, err := fixture.write(t, review)
	if err != nil || len(sheet.removedByRule) != 1 || sheet.removedByRule["private-key"] != 1 {
		t.Fatal("a marker hid the surrounding record match")
	}
	got := testReadAgentxWrittenDefinition(t, data, nil).definition
	if got.Agents[0].Spec.Instructions != "before\n[removed]\nafter" {
		t.Fatal("a marker left part of the record match in the archive")
	}
}

// The assignment matches the high-entropy rule first. Its replacement in turn looks like a connection password.
// Only markers written by this pass may be quoted. Retain adjacent literal markers,
// the original classes, and the same output on a second review.
func TestProgramExportCredentialFields(t *testing.T) {
	const synthetic = "Only-Synthetic_Text_54az"
	matcher := NewSecretMatcher(nil, nil)
	input := "literal [removed]\nDB;Password=" + synthetic + ";tail\nmock://worker:" + synthetic + "@db.invalid\nend"
	want := "literal [removed]\nDB;Password=\"[removed]\";tail\nmock://worker:\"[removed]\"@db.invalid\nend"
	remaining := defaultProgramExportSettings().matchMaxCount
	counts := map[string]int{}
	got, err := programExportText(t.Context(), matcher, input, &remaining, counts)
	if err != nil || got != want || matcher.Matches([]byte(got)) || counts["high-entropy"] != 1 || counts["url-credential"] != 1 || len(counts) != 2 {
		t.Fatal("the review did not remove both credential fields and preserve their neighbors and counts")
	}
	before := remaining
	repeated := map[string]int{}
	again, err := programExportText(t.Context(), matcher, got, &remaining, repeated)
	if err != nil || again != want || remaining != before || len(repeated) != 0 {
		t.Fatal("the review changed or recounted its own replacement")
	}
	// An unquoted marker supplied by the author in a sensitive field is still scanned.
	counts = map[string]int{}
	got, err = programExportText(t.Context(), matcher, "Password=[removed];", &remaining, counts)
	if err != nil || got != "Password=\"[removed]\";" || counts["connection-string-password"] != 1 || len(counts) != 1 {
		t.Fatal("a marker supplied by the author bypassed review")
	}
}

// A replacement that creates a held form still blocks release before and after quoting.
func TestProgramExportCredentialFieldRecheck(t *testing.T) {
	for _, held := range []string{"Password=[removed]", "Password=\"[removed]\""} {
		matcher := NewSecretMatcher([][]byte{[]byte(held)}, nil)
		remaining := defaultProgramExportSettings().matchMaxCount
		counts := map[string]int{}
		got, err := programExportText(t.Context(), matcher, "Password=Only-Synthetic_Text_54az;", &remaining, counts)
		if !errors.Is(err, errProgramExportUnavailable) || got != "" || counts["high-entropy"] != 1 {
			t.Fatal("a replacement that contained a held value was returned")
		}
	}
}

// A partial overlap or even an exact marker outside the new replacement must not be rewritten.
func TestProgramExportOnlyGeneratedFields(t *testing.T) {
	matcher := NewSecretMatcher(nil, nil)
	// One short source password would put the new marker exactly at [9,18).
	emitted := []RedactMatch{{Rule: "connection-string-password", Start: 9, End: 16}}
	for _, input := range []string{"Password=TestOnly9;", "Password=[removed]x;", "Password=x[removed];", "Password=[removed]; Pwd=[removed];", "X Password=[removed];"} {
		text, err := programExportQuotedFields(t.Context(), matcher, []byte(input), emitted)
		if !errors.Is(err, errProgramExportUnavailable) || len(text) != 0 {
			t.Fatal("a match other than the exact newly emitted marker authorized a rewrite")
		}
	}
}

func TestProgramExportOverlappingCredentials(t *testing.T) {
	value := "synthetic-overlapping-credential"
	matcher := NewSecretMatcher([][]byte{[]byte(value[:22]), []byte(value[10:])}, nil)
	remaining := 4
	counts := map[string]int{}
	got, err := programExportText(t.Context(), matcher, value+value, &remaining, counts)
	if err != nil || got != "[removed][removed]" || counts[SecretMatchCredential] != 2 || remaining != 0 {
		t.Fatal("overlapping credentials left a fragment or consumed a neighbor")
	}
}

func TestProgramExportReviewExpires(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	review, _ := fixture.review(t, testProgramDefinition())
	fixture.clock.Advance(fixture.host.settings.Program.ReviewTtl)
	if data, err := fixture.write(t, review); len(data) != 0 || !errors.Is(err, errProgramExportUnavailable) {
		t.Fatal("the review was usable at its expiry")
	}
}

func TestProgramExportReviewRequiresReadableVault(t *testing.T) {
	fixture := newTestProgramExport(t, false, nil)
	review, sheet, err := fixture.host.reviewProgramExportDefinition(t.Context(), fixture.scope,
		testProgramDefinition(), testAgentxWrittenTime(), defaultProgramExportSettings())
	if review != nil || sheet != nil || !errors.Is(err, errProgramExportUnavailable) {
		t.Fatal("a signed member with no readable vault received a review")
	}
}

func TestProgramExportReviewRechecksScope(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	review, _ := fixture.review(t, testProgramDefinition())
	fixture.scope.generation.cancel()
	if data, err := fixture.write(t, review); len(data) != 0 || !errors.Is(err, errProgramExportUnavailable) {
		t.Fatal("a withdrawn generation produced output")
	}
}

func TestProgramExportRechecksScanBeforeWrite(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	program.Description = "synthetic later credential"
	review, _ := fixture.review(t, program)
	fixture.custody.credentials = [][]byte{[]byte(program.Description)}
	if data, err := fixture.write(t, review); len(data) != 0 || !errors.Is(err, errProgramExportUnavailable) {
		t.Fatal("a newly sensitive definition was exported or changed without review")
	}
	review, _ = fixture.review(t, testProgramDefinition())
	created, err := testAgentxWrittenTime().MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	fixture.custody.credentials = [][]byte{created}
	if data, err := fixture.write(t, review); len(data) != 0 || err != errProgramExportUnavailable {
		t.Fatal("a newly sensitive timestamp was exported")
	}
}

func TestProgramExportReviewRefusesUnsafeInput(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	canary := "synthetic export canary"
	for _, fault := range []string{"identifier", "created", "path", "budget", "scan", "definition size", "match count", "canceled"} {
		program := testProgramDefinition()
		ctx, cancel := context.WithCancel(t.Context())
		limits := defaultProgramExportSettings()
		fixture.custody.credentials = [][]byte{[]byte(canary)}
		fixture.custody.err = nil
		switch fault {
		case "identifier":
			program.Agents[0].Spec.Model = canary
		case "created":
			created, err := testAgentxWrittenTime().MarshalText()
			if err != nil {
				t.Fatal(err)
			}
			fixture.custody.credentials = [][]byte{created}
		case "path":
			fixture.custody.credentials = [][]byte{[]byte("agents/alpha.json")}
		case "budget":
			program.Agents[0].Spec.Budget = &HarnessBudget{Id: Id{71}, DayNanoUsd: 1122334455667788}
			fixture.custody.credentials = [][]byte{[]byte("1122334455667788")}
		case "scan":
			fixture.custody.err = errors.New(canary)
		case "definition size":
			limits.definitionMaxByteCount = 1
		case "match count":
			limits.matchMaxCount = 1
			program.Description = canary + " " + canary
		case "canceled":
			cancel()
		}
		review, sheet, err := fixture.host.reviewProgramExportDefinition(ctx, fixture.scope, program, testAgentxWrittenTime(), limits)
		cancel()
		if review != nil || sheet != nil || err != errProgramExportUnavailable {
			t.Errorf("%s returned a sheet or exposed an input", fault)
		}
	}
}

func TestProgramExportWithdrawsDuringStaging(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	review, _ := fixture.review(t, testProgramDefinition())
	fixture.backend.afterRename = func(string) error {
		fixture.scope.generation.cancel()
		return nil
	}
	data, err := fixture.write(t, review)
	if len(data) != 0 || !errors.Is(err, errProgramExportUnavailable) || fixture.backend.stageRenames == 0 {
		t.Fatal("the generation was not checked between sealed staging and delivery")
	}
}

func TestProgramExportRefusesUnrelatedStage(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	review, _ := fixture.review(t, testProgramDefinition())
	other, store := testAgentxStageStore(t)
	stage := testNewAgentxStage(t, store, 0)
	var output bytes.Buffer
	err := review.writePrivate(t.Context(), fixture.scope, stage, &output)
	if err != errProgramExportUnavailable || output.Len() != 0 || other.stageRenames != 0 {
		t.Fatal("an unrelated store received a reviewed definition")
	}
}

// Scan the first prompt even when the entry already has instructions.
func TestProgramExportScansStartingPromptAsEntryInstructions(t *testing.T) {
	for _, instructions := range []string{"", "Write a report."} {
		held := []byte("synthetic task credential for the export fixture")
		fixture := newTestProgramExport(t, true, nil)
		fixture.custody.credentials = [][]byte{held}
		program := testProgramDefinition()
		program.Inputs = nil
		program.Agents[1].Spec.Instructions = instructions
		program.startingPrompt = "Use " + string(held) + "\nThen finish."
		review, sheet := fixture.review(t, program)
		if sheet.removedByRule[SecretMatchCredential] != 1 || review.definition.startingPrompt != "" {
			t.Fatal("review omitted or duplicated the prompt")
		}
		data, err := fixture.write(t, review)
		if err != nil {
			t.Fatal(err)
		}
		want := "Use [removed]\nThen finish."
		if instructions != "" {
			want = instructions + "\n\n" + want
		}
		got := testReadAgentxWrittenDefinition(t, data, nil).definition
		if got.Agents[1].Spec.Name != program.Entry || got.Agents[1].Spec.Instructions != want ||
			got.Agents[0].Spec.Instructions != "" || got.startingPrompt != "" || got.Trusted {
			t.Fatal("archive carried text outside the reviewed entry markdown")
		}
	}
}
