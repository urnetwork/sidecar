//go:build !ios_extension && !sidecar_http && !js

// Positive source and approval inputs are entirely synthetic. No provider
// is installed, no live identity used, and no room is ever provisioned.
package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The only methods expected here are metadata reads. Embedded nil
// capabilities make any attempt at a real create or grant fail the test.
type testProgramImportProvisioner struct {
	programImportProvisionSource
	synthetic *testEnclaveLaunch
	image     *programImportImage
}

func (self *testProgramImportProvisioner) importImage() *programImportImage { return self.image }

func (self *testProgramImportProvisioner) Quote(ctx context.Context, review EnclaveLaunchReview) (EnclaveLaunchQuote, error) {
	return self.synthetic.Quote(ctx, review)
}

func TestProgramImportProviderEnrollment(t *testing.T) {
	test := newTestEnclaveLaunch(t, true)
	launch := test.launch
	device := launch.device
	if _, err := enrolledProgramImports(device, launch); !errors.Is(err, ErrEnclaveNoProvider) {
		t.Fatal("generic launch host was eligible", err)
	}
	live := &EnclaveLifecycle{Sidecar: device, Store: launch.store}
	host := &EnclaveProvisioner{device: device, store: launch.store, lifecycle: live, gate: &ComputePolicyGate{}}
	launch.host, launch.lifecycle = host, live
	if _, err := enrolledProgramImports(device, launch); !errors.Is(err, ErrEnclaveNoProvider) {
		t.Fatal("missing source accepted", err)
	}
	source := &testProgramImportProvisioner{synthetic: test, image: &programImportImage{root: ProgramSha256{1}, skills: []string{"writing"}}}
	host.EnclaveProvisionSource = source
	provider, err := enrolledProgramImports(device, launch)
	if err != nil || provider.launcher != launch || provider.host != host || provider.source != source || provider.programImportLiveProvider != source || provider.programImportRuntimeProvider != source {
		t.Fatal("lost enrolled identities", err)
	}
	source.image.skills[0] = "other"
	if !slices.Equal(provider.image.skills, []string{"writing"}) {
		t.Fatal("retained mutable image")
	}
	source.image.skills[0] = "writing"
	fixture := &importRunnerFixture{importFixture: testImportFixture(t)}
	review, err := DefaultProgramSettings().DetectProgramImport(t.Context(), fixture, fixture, "fixtures/folding", ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	detail := review.Reference.detail()
	id := NewEnclaveId()
	spec, err := programImportSpec(id, detail.Import.Size, detail)
	if err != nil || spec.Name == detail.Name || spec.Role != "agents" || spec.Egress != "auto" {
		t.Fatal(spec, err)
	}
	planned, err := launch.plan(t.Context(), spec, id)
	if err != nil {
		t.Fatal(err)
	}
	clear, _, err := planned.actionFields()
	if err != nil || CheckCanonicalActionDetail5(clear, detail) != nil {
		t.Fatal("incompatible import approval", err)
	}
	stored, err := launch.seal(t.Context(), clear, detail)
	if err != nil || bytes.Contains(stored.Bytes, []byte(detail.Import.Source)) || bytes.Contains(stored.Bytes, []byte(detail.Import.Model)) || stored.Action.GetVersion() != 5 {
		t.Fatal("wrong import envelope", err)
	}
	if err = launch.recheck(t.Context(), spec, *planned); err != nil {
		t.Fatal(err)
	}
	test.quote.HourNanoUsd++
	if err = launch.recheck(t.Context(), spec, *planned); !errors.Is(err, ErrEnclaveLaunchChanged) || test.done != nil {
		t.Fatal("stale price", err)
	}
	if _, err = programImportSpec(id, "cpu-1", detail); err == nil {
		t.Fatal("unreviewed shape")
	}
	source.image.root = ProgramSha256{}
	if _, err = enrolledProgramImports(device, launch); !errors.Is(err, ErrEnclaveNoProvider) {
		t.Fatal("unsigned image", err)
	}
}

// Where nobody chose a model, an import and a template start on the first that they may use: past a recommended pair, a plan and a
// model of the device's own, and in the picker's order where the release recommends none.
func TestProgramGatewayModelWithoutAChoice(t *testing.T) {
	entry := func(name string, kind InferCatalogKind) *InferModelsEntry {
		return &InferModelsEntry{Name: name, Names: []string{name}, Signed: true, Tools: true, Kind: kind}
	}
	own, plan, noTools := entry("own", InferCatalogKindLocal), entry("plan", InferCatalogKindPlan), entry("words", InferCatalogKindTee)
	first, second := entry("first", InferCatalogKindTee), entry("second", InferCatalogKindDirect)
	noTools.Tools = false
	listing := &InferModelsListing{Entries: []*InferModelsEntry{own, plan, noTools, first, second}, Picker: &InferPicker{Rows: []*InferPickerRow{
		{Id: "own", Worker: own}, {Id: "plan", Worker: plan}, {Id: "words", Worker: noTools}, {Id: "first", Worker: first, Disabled: "No access"},
		{Id: "second", Worker: second}, {Id: "first+mentor:second", Worker: first, Mentor: second}}}}
	settings := &InferModelsSettings{}
	if name, err := programImportGatewayModel(settings, listing, "build", ""); err != nil || name != "second" {
		t.Fatalf("no recommendation: %q %v", name, err)
	}
	listing.Picker.Rows[3].Disabled = ""
	if name, err := programImportGatewayModel(settings, listing, "build", ""); err != nil || name != "first" {
		t.Fatalf("the picker's order: %q %v", name, err)
	}
	listing.Picker.Recommendations = []string{"first+mentor:second", "own", "second"}
	if name, err := programImportGatewayModel(settings, listing, "build", ""); err != nil || name != "second" {
		t.Fatalf("a recommended pair and the device's own first: %q %v", name, err)
	}
	// what the person chose is never exchanged for another
	for _, chosen := range []*InferModelsSettings{{Default: "own"}, {Picks: map[string]string{"build": "plan"}}, {Picks: map[string]string{"build": "gone"}}} {
		if name, err := programImportGatewayModel(chosen, listing, "build", ""); err == nil {
			t.Fatalf("%+v became %q", chosen, name)
		}
	}
	if name, err := programImportGatewayModel(&InferModelsSettings{Picks: map[string]string{"write": "own"}}, listing, "build", ""); err != nil || name != "second" {
		t.Fatalf("another task's pick: %q %v", name, err)
	}
}

// Check gateway selection against the same model rules for explicit and default names.
func TestProgramImportProviderGateway(t *testing.T) {
	row := &InferModelsEntry{Name: "gateway", Names: []string{"gateway"}, Signed: true, Tools: true, Kind: InferCatalogKindTee}
	listing := &InferModelsListing{Entries: []*InferModelsEntry{row}, Picker: &InferPicker{Rows: []*InferPickerRow{{Id: row.Name, Worker: row}}, Recommendations: []string{row.Name}}}
	settings := &InferModelsSettings{Allow: []string{row.Name}}
	for _, model := range []string{"", row.Name} {
		if got, err := programImportGatewayModel(settings, listing, "build", model); err != nil || got != row.Name {
			t.Fatal(got, err)
		}
	}
	deny := func(reason string) {
		t.Helper()
		if _, err := programImportGatewayModel(settings, listing, "build", ""); err == nil {
			t.Fatal(reason)
		}
		// named, the model is what is refused: no file of the pack changed
		if _, err := programImportGatewayModel(settings, listing, "build", row.Name); settings.Allow != nil && len(settings.Allow) == 0 {
			if !errors.Is(err, ErrProgramImportUnavailable) {
				t.Fatalf("%s: %v", reason, err)
			}
		} else if settings.Picks == nil && err != ErrProgramImportModel {
			t.Fatalf("%s, named: %v", reason, err)
		}
	}
	settings.Allow = []string{"other", "gat*ay"}
	if got, err := programImportGatewayModel(settings, listing, "build", ""); err != nil || got != row.Name {
		t.Fatal("matching allow glob", got, err)
	}
	settings.Allow = []string{"gate*z"}
	deny("nonmatching allow glob")
	if _, err := programImportGatewayModel(settings, listing, "build", row.Name); err == nil {
		t.Fatal("an explicit name bypassed the allow list")
	}
	settings.Allow = []string{}
	deny("explicit zero allowed")
	settings.Allow = nil
	if got, err := programImportGatewayModel(settings, listing, "build", row.Name); err != nil || got != row.Name {
		t.Fatal("no allow restriction", got, err)
	}
	settings.Picks = map[string]string{"build": "gateway+mentor:second"}
	deny("substituted pair")
	settings.Picks = nil
	row.Kind = InferCatalogKindPlan
	deny("personal credential")
	row.Kind = InferCatalogKindLocal
	deny("local model")
	row.Kind = InferCatalogKindDirect
	row.Tier, settings.Tiers = ModelTierNotPrivate, []ModelTier{ModelTierEnterprise, ModelTierLight}
	deny("wrong trust label")
	settings.Tiers = nil
	row.Signed = false
	deny("unsigned model")
	row.Signed = true
	row.Tools = false
	deny("tools missing")
	row.Tools = true
	row.Unavailable = "blocked"
	deny("held model")
}

func TestProgramImportProviderDisclosure(t *testing.T) {
	id := "import:enclave"
	verdict := ComputeDisclosureVerdict{Id: id, Asks: true, Covered: true, Version: 2, Acknowledged: 2, Scope: ComputeDisclosureScopePerson}
	if !programImportDisclosure(id, &verdict) {
		t.Fatal("current personal notice")
	}
	if programImportDisclosure("enclave:"+EnclaveProviderCathedral, &verdict) {
		t.Fatal("notices interchanged")
	}
	verdict.Acknowledged = 1
	if programImportDisclosure(id, &verdict) {
		t.Fatal("old personal notice")
	}
	verdict.Acknowledged = 2
	verdict.Covered = false
	if programImportDisclosure(id, &verdict) {
		t.Fatal("withdrawn notice")
	}
	attempt := &programImportAttempt{canonical: []byte("private")}
	effect := &programImportEffect{attempt: attempt}
	if _, err := effect.Run(t.Context(), make([]byte, 32)); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("missing approval spend", err)
	}
	spend := &ApprovalSpend{ApprovalId: NewId(), Decisions: [][]byte{{1}}, Action: []byte("another")}
	if _, err := effect.Run(withApprovalSpend(t.Context(), spend), make([]byte, 32)); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("different approval spend", err)
	}
}

// The reviewed tree and executable bits are checked again on entry to
// the guest. A change cannot turn on a command or give it extra access.
func TestProgramImportProviderGuest(t *testing.T) {
	tree := importTree{"setup": {data: []byte("fixture"), executable: true}, "info": {data: []byte("data")}}
	digest, err := tree.digest()
	if err != nil {
		t.Fatal(err)
	}
	fields := &protocol.ImportFields{TreeSha256: digest[:], SetupHosts: []string{"registry.example"}, On: []string{"setup"}, Env: []*protocol.ImportEnv{{Name: "DO_NOT_TRACK", Value: "1"}}}
	request := &ProgramImportSetup{Script: "./setup", Executable: []string{"setup"}, Environment: programImportEnvironment(fields),
		Network: &ProgramImportNetwork{allowed: slices.Clone(fields.SetupHosts)}, Pack: map[string][]byte{"setup": tree["setup"].data, "info": tree["info"].data}}
	if !programImportSetupMatches(request, fields) {
		t.Fatal("reviewed setup refused")
	}
	request.Script = "./info"
	if programImportSetupMatches(request, fields) {
		t.Fatal("substituted command")
	}
	request.Script = "./setup"
	request.Network.allowed = append(request.Network.allowed, "other.example")
	if programImportSetupMatches(request, fields) {
		t.Fatal("extra host")
	}
	request.Network.allowed = fields.SetupHosts
	request.Environment["EXTRA"] = "value"
	if programImportSetupMatches(request, fields) {
		t.Fatal("extra environment")
	}
	delete(request.Environment, "EXTRA")
	request.Executable = append(request.Executable, "info")
	if programImportSetupMatches(request, fields) {
		t.Fatal("executable bit changed")
	}
	request.Executable = request.Executable[:1]
	request.Pack["info"] = []byte("mutated")
	if programImportSetupMatches(request, fields) {
		t.Fatal("changed tree")
	}
	guest := &programImportGuest{}
	const repo = "https://a.test/team/repo.git"
	if target, err := programImportRepositoryURL(repo); err != nil || target.Host != "a.test" || target.Path != "/team/repo" {
		t.Fatal("invalid guest repository fixture", err)
	}
	if _, err = guest.ResolvePublicRef(t.Context(), repo, "main"); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal("guest branch resolution", err)
	}
}

func TestProgramImportProviderBilling(t *testing.T) {
	settings := DefaultProgramSettings()
	host := &importRunnerFixture{importFixture: testImportFixture(t)}
	review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	prior := NewId()
	state, err := settings.GetProgramImport(programImportBillingContext(t.Context(), prior), host, host, review.Reference)
	if err != nil || state.billingAgentId == (Id{}) || state.billingAgentId == prior || state.programId == state.billingAgentId {
		t.Fatal("new subject", err)
	}
	state.installedEntryId = NewId()
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{prior.String(), state.installedEntryId.String(), state.billingAgentId.String(), state.Seal.String(), `"seal"`} {
		if strings.Contains(string(data), private) {
			t.Fatal("exposed private installation metadata")
		}
	}
	settings, _, name := testImportUpdate(t)
	change, err := settings.ReviewPackUpdate(t.Context(), name, nil)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := settings.UpdatePack(programImportBillingContext(t.Context(), prior), name, nil, change.Digest, true, true)
	if err != nil || changed.billingAgentId != prior {
		t.Fatal("lost update subject", err)
	}
}

func TestProgramImportProviderRollback(t *testing.T) {
	owner := &programImportOwner{}
	cleaned := 0
	state := &ProgramImportProgress{rollback: func(ctx context.Context) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cleaned++
		return nil
	}}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	state.installedEntryId = NewId()
	if err := owner.rollbackImport(ctx, state); err == nil || cleaned != 0 {
		t.Fatal("rolled back published entry")
	}
	state.installedEntryId = Id{}
	if err := owner.rollbackImport(ctx, state); err != nil || cleaned != 1 || state.rollback != nil {
		t.Fatal("provisional cleanup", err)
	}
	if err := owner.rollbackImport(ctx, state); err == nil || cleaned != 1 {
		t.Fatal("replayed cleanup")
	}
}
