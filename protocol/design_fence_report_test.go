// How the fence test reports what it finds of compute's wire (S-GOV-8; the owner's answer of 2026-12-02, QD-1677:
// "Report, reconcile once"). During the draft, what differed between compute's wire and DESIGN-COMPUTE.md's fences, or
// the compute entries design_unfenced_test.go holds, was reported with t.Log and a summary and failed nothing, and so was
// what reading and joining DESIGN-COMPUTE.md's fences found. DESIGN.md's and RECORD.md's own fences, and the rest of
// design_unfenced_test.go, failed throughout, and wire_lock_test.go's freeze of released numbers was never touched.
//
// compute-amendments-fold (QD-1483) was the one reconciliation. On 2026-12-15 the owner had it fold
// DESIGN-COMPUTE-AMENDMENTS.md into DESIGN-COMPUTE.md before the compute draft's end (QD-1834); the amendments held no
// fence, compute's code and DESIGN-COMPUTE.md's fences then differed in nothing, and the fold turned
// testComputeFencesReportOnly off, so a compute difference now fails as any other does. The reporting mode stays,
// tested below, for the mode's own checks.

package protocol

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

// Off since compute-amendments-fold (QD-1483, QD-1834), the one reconciliation, found code and DESIGN-COMPUTE.md's
// fences agreeing on 2026-12-15: a compute difference fails. It was on during the draft (S-GOV-8, QD-1677), compute's
// differences going to the log with a summary; nothing turns it on again.
const testComputeFencesReportOnly = false

// The files compute's areas alone write (CONTRACTS C-36 and the compute plans): what one declares that no fence writes,
// and a rule of a file's own it breaks, is compute's wire. A declaration a fence of DESIGN.md or RECORD.md writes stays
// that document's wherever it sits, which is why exit_addresses.proto, whose messages DESIGN.md §6.11 fences, is not
// here; no such fence places one in these files today. program.proto is PROG's (DESIGN-COMPUTE §29), listed before it
// exists.
var testComputeProtoFiles = []string{
	"protocol/attest.proto",
	"protocol/compute.proto",
	"protocol/compute_disclosure.proto",
	"protocol/enclave.proto",
	"protocol/harness.proto",
	"protocol/infer.proto",
	"protocol/listeners.proto",
	"protocol/program.proto",
	"protocol/support.proto",
	"protocol/websearch.proto",
}

// Marks compute's wire among what design_unfenced_test.go writes itself (ownNames, each declaration by its name and each
// addition as Message.member): each of its declarations in one of computeFiles whole, and each of entryNames, a
// declaration whole or a Message.field or Enum.VALUE alone. Answers each entry name it cannot mark: one naming a
// declaration or member that design_unfenced_test.go does not write, a member its declaration does not hold, or a name
// listed twice. What a fence of the design writes is never marked here, so a difference in it fails whatever the mode.
func testMarkComputeWire(fences *testFences, ownNames map[string]bool, entryNames []string, computeFiles []string) []string {
	findings := []string{}
	for name := range ownNames {
		if message := fences.messages[name]; message != nil && slices.Contains(computeFiles, message.path) {
			message.computeWire = true
		}
		if enum := fences.enums[name]; enum != nil && slices.Contains(computeFiles, enum.path) {
			enum.computeWire = true
		}
	}
	listed := map[string]bool{}
	for _, entryName := range entryNames {
		if listed[entryName] {
			findings = append(findings, fmt.Sprintf("testComputeEntryNames names %s twice", entryName))
			continue
		}
		listed[entryName] = true
		declaration, member, isMember := strings.Cut(entryName, ".")
		message, enum := fences.messages[declaration], fences.enums[declaration]
		// a member is design_unfenced_test.go's where its declaration is, or where one of its additions wrote it
		own := ownNames[declaration] || (isMember && ownNames[entryName])
		marked := false
		switch {
		case !own:
		case !isMember && message != nil:
			message.computeWire, marked = true, true
		case !isMember && enum != nil:
			enum.computeWire, marked = true, true
		case message != nil:
			index := slices.IndexFunc(message.fields, func(field testFenceField) bool { return field.name == member })
			if 0 <= index {
				message.fields[index].computeWire, marked = true, true
			}
		case enum != nil:
			if _, ok := enum.values[member]; ok {
				if enum.computeValues == nil {
					enum.computeValues = map[string]bool{}
				}
				enum.computeValues[member], marked = true, true
			}
		}
		if !marked {
			findings = append(findings, fmt.Sprintf(
				"testComputeEntryNames names %s, which design_unfenced_test.go does not write", entryName,
			))
		}
	}
	return findings
}

// Where the fence test's findings go: a *testing.T, or a recorder that a test of the reporting reads.
type testFenceReporter interface {
	Helper()
	Error(arguments ...any)
	Log(arguments ...any)
}

// Fails each of differences, and each of computeFindings too unless reportOnly; with reportOnly each of those goes to
// the log instead, and a summary after them names the one reconciliation. Then lists what DESIGN-COMPUTE.md writes and
// no file declares yet, which is never a difference.
func testReportWireFindings(
	reporter testFenceReporter, differences []string, computeFindings []string, unbuilt []string, reportOnly bool,
) {
	reporter.Helper()
	for _, difference := range differences {
		reporter.Error(difference)
	}
	for _, finding := range computeFindings {
		if reportOnly {
			reporter.Log("compute, reported during the draft: " + finding)
		} else {
			reporter.Error(finding)
		}
	}
	if reportOnly && 0 < len(computeFindings) {
		reporter.Log(fmt.Sprintf(
			"S-GOV-8 (QD-1677): %d findings of compute's wire against DESIGN-COMPUTE.md's fences and "+
				"design_unfenced_test.go's compute entries are reported above and fail nothing during the draft; "+
				"compute-amendments-fold (QD-1483) is the one reconciliation, and it turns testComputeFencesReportOnly off",
			len(computeFindings),
		))
	}
	if 0 < len(unbuilt) {
		reporter.Log(fmt.Sprintf(
			"DESIGN-COMPUTE.md writes %d declarations, fields and values no file declares yet: %s",
			len(unbuilt), strings.Join(unbuilt, ", "),
		))
	}
}

// A reporter that keeps what it is given.
type testFenceRecorder struct {
	errors []string
	logs   []string
}

// Nothing: a recorder has no caller's line to report.
func (self *testFenceRecorder) Helper() {}

// Keeps a failure.
func (self *testFenceRecorder) Error(arguments ...any) {
	self.errors = append(self.errors, fmt.Sprint(arguments...))
}

// Keeps a log line.
func (self *testFenceRecorder) Log(arguments ...any) {
	self.logs = append(self.logs, fmt.Sprint(arguments...))
}

// During the draft a compute finding is logged with one summary naming the fold, and fails nothing, while every other
// difference fails; with the mode off, as the fold leaves it, both fail and no summary is written; with no compute
// finding there is no summary either.
func TestComputeDifferencesAreReportedDuringTheDraft(t *testing.T) {
	differences := []string{"Planted.kept is 2, and its fence writes 1"}
	computeFindings := []string{
		"PlantedCompute.kept is 2, and its fence writes 1",
		"a DESIGN-COMPUTE.md fence writes PlantedUnplaced, and testComputeFencePlacements does not place it",
	}
	unbuilt := []string{"message PlantedUnbuilt"}
	summarized := func(logs []string) bool {
		return slices.ContainsFunc(logs, func(log string) bool {
			return strings.Contains(log, "S-GOV-8 (QD-1677): 2 findings") &&
				strings.Contains(log, "compute-amendments-fold (QD-1483) is the one reconciliation")
		})
	}

	draft := &testFenceRecorder{}
	testReportWireFindings(draft, differences, computeFindings, unbuilt, true)
	if !slices.Equal(draft.errors, differences) {
		t.Errorf("the draft failed %v", draft.errors)
	}
	for _, finding := range computeFindings {
		if !testHasDifference(draft.logs, finding) {
			t.Errorf("the draft did not log %q: %v", finding, draft.logs)
		}
	}
	if !summarized(draft.logs) || !testHasDifference(draft.logs, "message PlantedUnbuilt") {
		t.Errorf("the draft's logs: %v", draft.logs)
	}

	folded := &testFenceRecorder{}
	testReportWireFindings(folded, differences, computeFindings, unbuilt, false)
	if !slices.Equal(folded.errors, slices.Concat(differences, computeFindings)) {
		t.Errorf("after the fold, failed %v", folded.errors)
	}
	if summarized(folded.logs) || testHasDifference(folded.logs, "PlantedCompute") {
		t.Errorf("after the fold, logged %v", folded.logs)
	}

	quiet := &testFenceRecorder{}
	testReportWireFindings(quiet, differences, []string{}, []string{}, true)
	if !slices.Equal(quiet.errors, differences) || len(quiet.logs) != 0 {
		t.Errorf("no compute finding: failed %v, logged %v", quiet.errors, quiet.logs)
	}
}

// The marking's own checks, on fences planted for it: a compute file's declaration is compute's whole, a listed
// declaration whole and a listed member alone, where design_unfenced_test.go writes it, and one the design fences in a
// compute file is not, its fence's document deciding before its file; a name it does not write, a member its
// declaration does not hold, and a name listed twice is a finding, and marks nothing.
func TestComputeWireMarksOnlyWhatDesignUnfencedWrites(t *testing.T) {
	planted := func() *testFences {
		return &testFences{
			messages: map[string]*testFenceMessage{
				"PlantedShared": {path: "protocol/record.proto", fields: []testFenceField{
					{name: "kept", number: 1, typeName: "uint32"}, {name: "counted", number: 2, typeName: "uint32"},
				}},
				"PlantedOwnFile": {path: "protocol/infer.proto", fields: []testFenceField{{name: "kept", number: 1, typeName: "uint32"}}},
				"PlantedDesign": {path: "protocol/record.proto", fields: []testFenceField{
					{name: "written", number: 1, typeName: "uint32"}, {name: "added", number: 2, typeName: "uint32"},
				}},
				"PlantedDesignInComputeFile": {path: "protocol/infer.proto", fields: []testFenceField{
					{name: "written", number: 1, typeName: "uint32"},
				}},
			},
			enums: map[string]*testFenceEnum{
				"PlantedEnum": {path: "protocol/record.proto", values: map[string]int32{"PLANTED_NONE": 0}},
				"PlantedDesignEnum": {path: "protocol/record.proto", values: map[string]int32{
					"PLANTED_DESIGN_NONE": 0, "PLANTED_DESIGN_ADDED": 1,
				}},
			},
		}
	}
	ownNames := map[string]bool{
		"PlantedShared": true, "PlantedOwnFile": true, "PlantedEnum": true, "PlantedDesign.added": true,
		"PlantedDesignEnum.PLANTED_DESIGN_ADDED": true,
	}
	computeFiles := []string{"protocol/infer.proto"}
	fences := planted()
	findings := testMarkComputeWire(fences, ownNames, []string{
		"PlantedShared.counted", "PlantedEnum", "PlantedDesign.added", "PlantedDesignEnum.PLANTED_DESIGN_ADDED",
	}, computeFiles)
	if len(findings) != 0 {
		t.Fatalf("findings: %v", findings)
	}
	shared, design := fences.messages["PlantedShared"], fences.messages["PlantedDesign"]
	if !fences.messages["PlantedOwnFile"].computeWire || shared.computeWire || shared.fields[0].computeWire || !shared.fields[1].computeWire {
		t.Errorf("a compute file's declaration and a shared one's member: %+v, %+v", fences.messages["PlantedOwnFile"], shared)
	}
	if fences.messages["PlantedDesignInComputeFile"].computeWire {
		t.Errorf("what the design fences in a compute file: %+v", fences.messages["PlantedDesignInComputeFile"])
	}
	if design.computeWire || design.fields[0].computeWire || !design.fields[1].computeWire {
		t.Errorf("an addition to the design's declaration: %+v", design)
	}
	designEnum := fences.enums["PlantedDesignEnum"]
	if !fences.enums["PlantedEnum"].computeWire || designEnum.computeWire || designEnum.computeValues["PLANTED_DESIGN_NONE"] || !designEnum.computeValues["PLANTED_DESIGN_ADDED"] {
		t.Errorf("an enum: %+v, %+v", fences.enums["PlantedEnum"], designEnum)
	}

	for _, entryNames := range [][]string{
		{"PlantedDesign"},
		{"PlantedDesign.written"},
		{"PlantedDesignEnum.PLANTED_DESIGN_NONE"},
		{"PlantedShared.missing"},
		{"PlantedEnum.PLANTED_MISSING"},
		{"PlantedMissing"},
		{"PlantedMissing.kept"},
		{"PlantedEnum", "PlantedEnum"},
	} {
		fences := planted()
		findings := testMarkComputeWire(fences, ownNames, entryNames, []string{})
		design, designEnum := fences.messages["PlantedDesign"], fences.enums["PlantedDesignEnum"]
		if len(findings) != 1 || design.computeWire || design.fields[0].computeWire || designEnum.computeValues["PLANTED_DESIGN_NONE"] {
			t.Errorf("%v: %v, %+v, %+v", entryNames, findings, design, designEnum)
		}
	}
}

// What reading DESIGN-COMPUTE.md's fences finds is a compute finding, and the reading goes on: a declaration the
// placements do not place is read with no file, and one written twice is said so.
func TestComputeFenceReadingFindingsAreCompute(t *testing.T) {
	compute := &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{}}
	testParseComputeFence(t, compute, `
// record.proto
message PlantedUnplaced { uint32 kept = 1; }
message SessionPart { string pointer = 1; }
message SessionPart { string again = 1; }
enum ApprovalChannel { /* DESIGN's 0-3 */ APPROVAL_CHANNEL_AUTO = 4; }
`)
	for _, want := range []string{
		"a DESIGN-COMPUTE.md fence writes PlantedUnplaced, and testComputeFencePlacements does not place it",
		"DESIGN-COMPUTE.md: message SessionPart is written twice",
	} {
		if !slices.Contains(compute.computeFindings, want) {
			t.Errorf("wanted %q: %v", want, compute.computeFindings)
		}
	}
	if len(compute.computeFindings) != 2 {
		t.Errorf("findings: %v", compute.computeFindings)
	}
	unplaced, written, channel := compute.messages["PlantedUnplaced"], compute.messages["SessionPart"], compute.enums["ApprovalChannel"]
	if unplaced == nil || unplaced.path != "" || written == nil || written.fields[0].name != "again" || channel == nil || channel.values["APPROVAL_CHANNEL_AUTO"] != 4 {
		t.Errorf("read %+v, %+v and %+v", unplaced, written, channel)
	}
}

// Each kind of compute difference a compute task can make, planted in a copy of the package, is a compute difference
// alone, which the draft reports, and fails nothing; beside each, the same kind of change to what DESIGN.md or RECORD.md
// fences, or to the rest of design_unfenced_test.go, is a difference that fails, and adds no compute difference. A
// fence's document decides before its file: what DESIGN.md fences in a compute area's file stays DESIGN.md's.
func TestComputeDifferencesAreReportedAndTheRestFail(t *testing.T) {
	const (
		record = "protocol/record.proto"
		infer  = "protocol/infer.proto"
		auth   = "protocol/bridge/auth.proto"
	)
	renumber := func(path string, message string, field string, number int32) func(fileProtos testFileProtos) {
		return func(fileProtos testFileProtos) {
			testPlantedField(t, testPlantedMessage(t, fileProtos, path, message), field).Number = proto.Int32(number)
		}
	}
	renumberValue := func(path string, enum string, value string, number int32) func(fileProtos testFileProtos) {
		return func(fileProtos testFileProtos) {
			for _, declared := range fileProtos[path].GetEnumType() {
				if declared.GetName() != enum {
					continue
				}
				for _, declaredValue := range declared.GetValue() {
					if declaredValue.GetName() == value {
						declaredValue.Number = proto.Int32(number)
						return
					}
				}
			}
			t.Fatalf("%s has no %s.%s", path, enum, value)
		}
	}
	addField := func(path string, message string, number int32) func(fileProtos testFileProtos) {
		return func(fileProtos testFileProtos) {
			planted := testPlantedMessage(t, fileProtos, path, message)
			planted.Field = append(planted.Field, testNewField("stray", number, descriptorpb.FieldDescriptorProto_TYPE_BYTES))
		}
	}
	addMessage := func(path string) func(fileProtos testFileProtos) {
		return func(fileProtos testFileProtos) {
			file := fileProtos[path]
			file.MessageType = append(file.MessageType, &descriptorpb.DescriptorProto{Name: proto.String("Stray")})
		}
	}
	cases := []struct {
		name    string
		want    string
		compute bool
		mutate  func(fileProtos testFileProtos)
	}{
		// compute's wire
		{
			name: "a message DESIGN-COMPUTE.md alone fences, renumbered", compute: true,
			want: "AttestationResult.provider is 31, and its fence writes 1", mutate: renumber("protocol/attest.proto", "AttestationResult", "provider", 31),
		},
		{
			name: "one it places in record.proto, renumbered", compute: true,
			want: "SessionPart.pointer is 11, and its fence writes 1", mutate: renumber(record, "SessionPart", "pointer", 11),
		},
		{
			name: "an extension's field, renumbered", compute: true,
			want: "ModelCallBody.route is 22, and its fence writes 12", mutate: renumber(record, "ModelCallBody", "route", 22),
		},
		{
			name: "an extension's value, renumbered", compute: true,
			want:   "ApprovalChannel.APPROVAL_CHANNEL_AUTO is 9, and its fence writes 4",
			mutate: renumberValue(record, "ApprovalChannel", "APPROVAL_CHANNEL_AUTO", 9),
		},
		{
			name: "a catalog field in the original interactive model, renumbered", compute: true,
			want: "InferCatalogModel.provider is 31, and its fence writes 1", mutate: renumber(infer, "InferCatalogModel", "provider", 31),
		},
		{
			name: "a catalog tier moved on the model", compute: true,
			want: "InferCatalogModel.tiers is 31, and its fence writes 25", mutate: renumber(infer, "InferCatalogModel", "tiers", 31),
		},
		{
			name: "a catalog completion window renumbered", compute: true,
			want: "InferCatalogTier.window_seconds is 7, and its fence writes 2", mutate: renumber(infer, "InferCatalogTier", "window_seconds", 7),
		},
		{
			name: "the network residency field renumbered",
			want: "AclComputeRows.residency is 11, and its fence writes 10", mutate: renumber("protocol/acl.proto", "AclComputeRows", "residency", 11),
		},
		{
			name: "a field added to the catalog model", compute: true,
			want: "InferCatalogModel.stray is declared and not written", mutate: addField(infer, "InferCatalogModel", 99),
		},
		{
			name: "a compute file's message dropped", compute: true,
			want: "message InferDisputeAnswer is written and no file declares it",
			mutate: func(fileProtos testFileProtos) {
				file := fileProtos[infer]
				file.MessageType = slices.DeleteFunc(file.MessageType, func(message *descriptorpb.DescriptorProto) bool {
					return message.GetName() == "InferDisputeAnswer"
				})
			},
		},
		{
			name: "a message no fence writes, in a compute file", compute: true,
			want: "protocol/infer.proto declares message Stray", mutate: addMessage(infer),
		},
		{
			name: "a compute file's option", compute: true,
			want: "protocol/infer.proto sets options",
			mutate: func(fileProtos testFileProtos) {
				fileProtos[infer].Options.JavaPackage = proto.String("stray")
			},
		},
		{
			name: "a listed declaration in a shared file, renumbered", compute: true,
			want: "TagClaimRow.tag_id is 11, and its fence writes 1", mutate: renumber(auth, "TagClaimRow", "tag_id", 11),
		},
		{
			name: "a listed field of a shared declaration, renumbered", compute: true,
			want: "EvsProvenance.limited_use is 16, and its fence writes 6", mutate: renumber("protocol/evs.proto", "EvsProvenance", "limited_use", 16),
		},
		{
			name: "a listed field of a bridge row, renumbered", compute: true,
			want:   "BridgeRuleSubject.listener is 18, and its fence writes 8",
			mutate: renumber("protocol/bridge/bridge.proto", "BridgeRuleSubject", "listener", 18),
		},
		{
			name: "a listed addition, renumbered", compute: true,
			want: "SessionEntryBody.program_id is 23, and its fence writes 13", mutate: renumber(record, "SessionEntryBody", "program_id", 23),
		},
		{
			name: "a folded key purpose, renumbered",
			want: "KeyPurpose.KEY_PURPOSE_SSH is 9, and its fence writes 3", mutate: renumberValue(auth, "KeyPurpose", "KEY_PURPOSE_SSH", 9),
		},
		{
			name: "a listed enum in record.proto, renumbered", compute: true,
			want: "AutoReason.AUTO_REASON_CLEAN is 19, and its fence writes 1", mutate: renumberValue(record, "AutoReason", "AUTO_REASON_CLEAN", 19),
		},
		// what DESIGN.md, RECORD.md and the rest of design_unfenced_test.go hold, beside each
		{
			name: "an extended message's own field, renumbered",
			want: "ModelCallBody.provider is 21, and its fence writes 2", mutate: renumber(record, "ModelCallBody", "provider", 21),
		},
		{
			name: "a field added to an extended message",
			want: "ModelCallBody.stray is declared and not written", mutate: addField(record, "ModelCallBody", 99),
		},
		{
			name:   "an extended enum's own value, renumbered",
			want:   "ApprovalChannel.APPROVAL_CHANNEL_HARNESS is 8, and its fence writes 3",
			mutate: renumberValue(record, "ApprovalChannel", "APPROVAL_CHANNEL_HARNESS", 8),
		},
		{
			name: "an unlisted declaration beside a listed one",
			want: "SidecarIdentityBinding.network_id is 11, and its fence writes 1", mutate: renumber(auth, "SidecarIdentityBinding", "network_id", 11),
		},
		{
			name: "an unlisted field beside a listed one",
			want: "EvsProvenance.tainted is 12, and its fence writes 2", mutate: renumber("protocol/evs.proto", "EvsProvenance", "tainted", 12),
		},
		{
			name:   "a bridge row's unlisted field",
			want:   "BridgeRuleSubject.dial is 15, and its fence writes 5",
			mutate: renumber("protocol/bridge/bridge.proto", "BridgeRuleSubject", "dial", 15),
		},
		{
			name: "the enclave field folded into the design fence",
			want: "IndexerSet.enclave_id is 17, and its fence writes 7", mutate: renumber("protocol/config.proto", "IndexerSet", "enclave_id", 17),
		},
		{
			name: "the existing field beside the folded field",
			want: "IndexerSet.retire is 14, and its fence writes 4", mutate: renumber("protocol/config.proto", "IndexerSet", "retire", 14),
		},
		{
			name:   "a folded audience value",
			want:   "AclAudience.ACL_AUDIENCE_ACCOUNTS is 9, and its fence writes 5",
			mutate: renumberValue("protocol/acl.proto", "AclAudience", "ACL_AUDIENCE_ACCOUNTS", 9),
		},
		{
			name: "an unlisted declaration in record.proto",
			want: "CanonicalActionDetail.cidrs is 11, and its fence writes 1", mutate: renumber(record, "CanonicalActionDetail", "cidrs", 11),
		},
		{
			name: "a message no fence writes, in another file",
			want: "protocol/push.proto declares message Stray", mutate: addMessage("protocol/push.proto"),
		},
		{
			name:   "what DESIGN.md fences in a compute area's file",
			want:   "ExitAddressesResult.public_addresses is 12, and its fence writes 2",
			mutate: renumber("protocol/exit_addresses.proto", "ExitAddressesResult", "public_addresses", 12),
		},
	}
	fences := testReadFences(t)
	// The rebuild alone must fail nothing, and the compute differences the tree may hold during the draft are each
	// case's baseline, so a case is read by what it adds.
	controlDifferences, controlComputeDifferences, _ := testWireReport(fences, testPlantedFiles(t, func(testFileProtos) {}))
	if len(controlDifferences) != 0 {
		t.Fatalf("the unplanted copy differs: %v", controlDifferences)
	}
	control := slices.Sorted(slices.Values(controlComputeDifferences))
	for _, c := range cases {
		differences, computeDifferences, _ := testWireReport(fences, testPlantedFiles(t, c.mutate))
		if c.compute {
			if !testHasDifference(computeDifferences, c.want) || len(differences) != 0 {
				t.Errorf("%s: wanted %q a compute difference alone, found %v and %v", c.name, c.want, computeDifferences, differences)
			}
			continue
		}
		if !testHasDifference(differences, c.want) || !slices.Equal(slices.Sorted(slices.Values(computeDifferences)), control) {
			t.Errorf("%s: wanted %q a difference alone, found %v and %v", c.name, c.want, differences, computeDifferences)
		}
	}
}

// On the real fences the marking keeps the two halves apart. Nothing DESIGN.md or RECORD.md fences is compute's, not a
// declaration whole nor a field or value its fence writes, so a difference in it fails whatever the mode; and every
// declaration only DESIGN-COMPUTE.md fences, or design_unfenced_test.go writes in a compute file, is compute's whole,
// as is every field and value DESIGN-COMPUTE.md adds to another document's declaration. It names no declaration, so a
// compute task that adds, moves or drops one changes nothing here, and each kind it checks must be present, so no check
// passes on nothing.
func TestComputeWireIsMarkedApartOnTheRealFences(t *testing.T) {
	fences := testReadFences(t)
	design := &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{}}
	testParseFences(t, design, testReadDesign(t))
	testParseFences(t, design, testReadRecordMd(t))
	designFieldCount, designValueCount := 0, 0
	for name, written := range design.messages {
		message := fences.messages[name]
		if message == nil {
			t.Errorf("%s, which the design fences, is not read", name)
			continue
		}
		if message.computeWire {
			t.Errorf("%s, which the design fences, is compute's whole", name)
		}
		for _, field := range message.fields {
			if !slices.ContainsFunc(written.fields, func(want testFenceField) bool { return want.name == field.name }) {
				continue
			}
			designFieldCount++
			if field.computeWire {
				t.Errorf("%s.%s, which the design fences, is compute's", name, field.name)
			}
		}
	}
	for name, written := range design.enums {
		enum := fences.enums[name]
		if enum == nil {
			t.Errorf("%s, which the design fences, is not read", name)
			continue
		}
		if enum.computeWire {
			t.Errorf("%s, which the design fences, is compute's whole", name)
		}
		for value := range written.values {
			designValueCount++
			if enum.computeValues[value] {
				t.Errorf("%s.%s, which the design fences, is compute's", name, value)
			}
		}
	}
	computeOnlyCount, computeFileCount, extensionCount := 0, 0, 0
	for name, message := range fences.messages {
		switch {
		case message.compute:
			computeOnlyCount++
			if !message.computeWire {
				t.Errorf("%s, which DESIGN-COMPUTE.md alone fences, is not compute's", name)
			}
		case design.messages[name] == nil && slices.Contains(testComputeProtoFiles, message.path):
			computeFileCount++
			if !message.computeWire {
				t.Errorf("%s, in %s, is not compute's", name, message.path)
			}
		}
		for _, field := range message.fields {
			if field.extension {
				extensionCount++
				if !field.computeWire {
					t.Errorf("%s.%s, which DESIGN-COMPUTE.md adds, is not compute's", name, field.name)
				}
			}
		}
	}
	for name, enum := range fences.enums {
		switch {
		case enum.compute:
			computeOnlyCount++
			if !enum.computeWire {
				t.Errorf("%s, which DESIGN-COMPUTE.md alone fences, is not compute's", name)
			}
		case design.enums[name] == nil && slices.Contains(testComputeProtoFiles, enum.path):
			computeFileCount++
			if !enum.computeWire {
				t.Errorf("%s, in %s, is not compute's", name, enum.path)
			}
		}
		for value := range enum.extensionValues {
			extensionCount++
			if !enum.computeValues[value] {
				t.Errorf("%s.%s, which DESIGN-COMPUTE.md adds, is not compute's", name, value)
			}
		}
	}
	if designFieldCount == 0 || designValueCount == 0 || computeOnlyCount == 0 || computeFileCount == 0 || extensionCount == 0 {
		t.Errorf(
			"checked %d of the design's fields, %d of its values, %d declarations DESIGN-COMPUTE.md alone fences, "+
				"%d of compute's files and %d extensions: a kind with none checks nothing",
			designFieldCount, designValueCount, computeOnlyCount, computeFileCount, extensionCount,
		)
	}
}
