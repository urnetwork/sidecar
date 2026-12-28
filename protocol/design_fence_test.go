// Every fenced proto block in DESIGN.md, RECORD.md and DESIGN-COMPUTE.md, and what the design writes any other way, read
// against what this package registers, so a wire that leaves the design fails here. testWireReport says exactly what is held. Whatever the
// package declares beyond the fences is written out in testUnfencedFence, with where the design writes it, which is
// where a reviewer reads what this repository added to the design's wire, and a field an owner's answer adds to a
// fenced message before design-records folds it in is in testFenceAdditions, with the question that holds the answer,
// as one it takes out, its number reserved, is in testFenceReservations, and an enum value it takes out in
// testFenceValueReservations. What a folded DESIGN-SECOND-PASS.md entry writes ahead of the second pass's
// implementation (QD-1838) is in testSecondPassFields and testSecondPassMessages, held to its fence and undeclared.
//
// DESIGN-COMPUTE.md's fences (CARCH-M11-04) name no file as DESIGN.md's do, and the plan moved some of their messages
// (CONTRACTS C-36), so testComputeFencePlacements places each declaration; three extend a declaration DESIGN.md or
// RECORD.md writes, adding fields or values to it. Their wire lands with each compute area's task, so what they write
// and no file declares yet, a whole message or enum or an extension's field or value, is reported as unbuilt rather
// than as a mismatch; a compute message a file declares is compared whole, as any.
//
// During the draft, what this found of compute's wire was reported and never failed (S-GOV-8, the owner's answer of
// 2026-12-02, QD-1677): a difference between a declaration and DESIGN-COMPUTE.md's fences or design_unfenced_test.go's
// compute entries, and what reading and joining DESIGN-COMPUTE.md's fences found, each went to t.Log beside a summary.
// compute-amendments-fold (QD-1483, QD-1834) was the one reconciliation of compute's code and fences, and since it
// testComputeFencesReportOnly (design_fence_report_test.go) is off, so those fail as DESIGN.md's and RECORD.md's own
// fences always have; wire_lock_test.go's freeze of released numbers is not touched, and testMarkComputeWire still
// says whose wire a declaration is.

package protocol

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

// Where DESIGN.md is from this directory. A release branch keeps it at the repository's top, beside
// the module moved into v2026/ (§4.9), so there it sits one directory further up.
var testDesignPaths = []string{"../DESIGN.md", "../../DESIGN.md"}

// Where RECORD.md is from this directory, which writes record.proto's entry bodies as its own fences (§16.8's kinds
// row). It sits beside the module, and the second path serves a tree that moves it as DESIGN.md moves.
var testRecordMdPaths = []string{"../RECORD.md", "../../RECORD.md"}

// Where DESIGN-COMPUTE.md is from this directory, which writes compute's wire as fences of its own. It sits beside
// DESIGN.md, and the second path serves a release branch, as testDesignPaths' does.
var testComputeDesignPaths = []string{"../DESIGN-COMPUTE.md", "../../DESIGN-COMPUTE.md"}

// Where a DESIGN-COMPUTE.md fence's declaration goes: the file the plan places it in, since the fences name none in
// the form DESIGN.md's do, and whether the fence extends a declaration another document writes, adding to it.
type testComputeFencePlacement struct {
	path    string
	extends bool
}

// Every declaration DESIGN-COMPUTE.md's fences write, with where it goes. Each fence's own words name its file where it
// names one (attest.proto, record.proto); the design's compute.proto header and search messages go where CONTRACTS C-36
// moved them, infer.proto and websearch.proto, so BAL's compute.proto declares neither. A declaration a fence writes
// that is not here stops the test, so a new fence is placed when it is written.
var testComputeFencePlacements = map[string]testComputeFencePlacement{
	// §5.8, ATTEST-M11-01
	"AttestationResult": {path: "protocol/attest.proto"},
	// §57.9, an agents' enclave's ask about git on an outside host
	"GitHostRequest":  {path: "protocol/git_host.proto"},
	"GitHostRead":     {path: "protocol/git_host.proto"},
	"GitHostSign":     {path: "protocol/git_host.proto"},
	"GitHostAllow":    {path: "protocol/git_host.proto"},
	"GitHostApproval": {path: "protocol/git_host.proto"},
	"GitHostResult":   {path: "protocol/git_host.proto"},
	"GitHostSetUp":    {path: "protocol/git_host.proto"},
	// §6.6's header, INFER's (C-36)
	"ComputeInferHeader": {path: "protocol/infer.proto"},
	// §6.6.1, the catalog and its published tiers (QD-2125).
	"InferCatalogModel": {path: "protocol/infer.proto"},
	"InferCatalogTier":  {path: "protocol/infer.proto"},
	// the reason a model of the catalog cannot be chosen now, a field of InferCatalogModel (§4.3, E7)
	"InferCatalogUnavailable": {path: "protocol/infer.proto"},
	// §6.8's fields 11-15 on RECORD.md section 12's body: INFER-M11-07's 11-14, CTXH-M11-01's 15 (C-26)
	"ModelCallBody": {path: "protocol/record.proto", extends: true},
	// §21.5's payment, SRCH-M13-01's (C-36)
	"ComputeSearchAuthorizeRequest": {path: "protocol/websearch.proto"},
	"SearchPayee":                   {path: "protocol/websearch.proto"},
	"SearchOutcomes":                {path: "protocol/websearch.proto"},
	"SearchEngineOutcomes":          {path: "protocol/websearch.proto"},
	"ComputeSearchAuthorization":    {path: "protocol/websearch.proto"},
	// §24.4's session entries and ModelCallBody's context, CTXH-M11-01's (C-26)
	"SessionEntryBody": {path: "protocol/record.proto"},
	"SessionPart":      {path: "protocol/record.proto"},
	"SessionBlobBody":  {path: "protocol/record.proto"},
	"CallContext":      {path: "protocol/record.proto"},
	// §27.9's version 3 of DESIGN §16.8's ApprovalDecision and channel 4, and the auto_verdict entry, SAFE's (C-26)
	"ApprovalDecision": {path: "protocol/record.proto", extends: true},
	"AutoVerdict":      {path: "protocol/record.proto"},
	"ApprovalChannel":  {path: "protocol/record.proto", extends: true},
	"AutoVerdictBody":  {path: "protocol/record.proto"},
	"AutoInput":        {path: "protocol/record.proto"},
	// §28.12's kind 30 support_message, whose body RECORD.md section 6.4 takes beside the other kinds' (support-skill)
	"SupportMessageBody": {path: "protocol/record.proto"},
	// §29.13's sealed program definition and per-agent selection.
	"ProgramBody":      {path: "protocol/program.proto"},
	"ProgramAgentBody": {path: "protocol/program.proto"},
}

// A fence's block comments, which DESIGN-COMPUTE.md's use (ApprovalChannel's /* DESIGN's 0-3 */) and DESIGN.md's do not.
var testFenceBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

// Written so a fence's string, identifier, number and punctuation each stay one token.
var testFenceToken = regexp.MustCompile(`"[^"]*"|[A-Za-z_][A-Za-z0-9_.]*|0x[0-9A-Fa-f]+|[0-9]+|[{};=,<>]`)

// The file a fence's comment names, compute_disclosure.proto's underscore among its letters.
var testFenceFile = regexp.MustCompile(`sidecar/protocol/[a-z_/]*[a-z]+\.proto`)

// The opening of a message or enum, and its name.
var testFenceDeclaration = regexp.MustCompile(`\b(?:message|enum)\s+([A-Za-z_][A-Za-z0-9_]*)`)

// Where a fence that names no file belongs, by its first declaration: the section's own wire for §6, §11 and §17, and
// the plans' names for socket, tls, smtp and mail, which §4.4's tree does not list.
var testFirstDeclarationFiles = map[string]string{
	"Envelope":         "protocol/envelope.proto",
	"StreamOpen":       "protocol/stream.proto",
	"SocketHint":       "protocol/socket.proto",
	"SocketTicket":     "protocol/socket.proto",
	"EvsHead":          "protocol/evs.proto",
	"TlsEdgeOpen":      "protocol/tls.proto",
	"SmtpPreamble":     "protocol/smtp.proto",
	"MailIngress":      "protocol/mail.proto",
	"MailAuthEvidence": "protocol/mail.proto",
	"BridgeRows":       "protocol/bridge/bridge.proto",
	"WindowDelegation": "protocol/bridge/bridge.proto",
	// RECORD.md's fences after its first name no file, and each is record.proto's.
	"RecordDepositBatch": "protocol/record.proto",
	"LedgerScopeBody":    "protocol/record.proto",
	"LogSettingsBody":    "protocol/record.proto",
	"DisclosurePacket":   "protocol/record.proto",
	"AttestationBody":    "protocol/record.proto",
	"ModelManifest":      "protocol/record.proto",
	"RunCostBody":        "protocol/record.proto",
}

// A field as a fence writes it. A map's typeName reads map<key,value>.
type testFenceField struct {
	name     string
	number   int32
	typeName string
	repeated bool
	optional bool
	// a DESIGN-COMPUTE.md fence adds it to a message another document writes, so it is unbuilt until declared
	extension bool
	// compute's wire in a declaration that is not (testMarkComputeWire): an extension's field, or one of
	// design_unfenced_test.go's compute entries, so the draft reports a difference in it rather than failing
	computeWire bool
}

// QD-2147 reserves exactly the two synthetic markers for the authenticated
// signer decision. A new optional declaration elsewhere still fails.
func testFenceSignerPresence(path string, message string, field testFenceField) bool {
	return path == "protocol/websearch.proto" && (message == "SearchSignerOperatorStop" || message == "SearchSignerOperatorAnswer") &&
		field.name == "revision" && field.number == 1 && field.typeName == "int64" && !field.repeated
}

// A message as a fence writes it, with the file that fence places it in.
type testFenceMessage struct {
	path            string
	fields          []testFenceField
	reservedNumbers []int32
	reservedNames   []string
	// An implementation track that has yet to declare this exact DESIGN.md message.
	pendingTrack string
	// A folded DESIGN-SECOND-PASS.md entry whose implementation has yet to declare this message (testSecondPassMessages).
	pendingEntry string
	// only DESIGN-COMPUTE.md's fences write it, so it is unbuilt until a file declares it
	compute bool
	// compute's wire whole (testMarkComputeWire): DESIGN-COMPUTE.md's fences alone write it, or design_unfenced_test.go
	// holds it for compute, so the draft reports a difference in it rather than failing
	computeWire bool
}

// An enum as a fence writes it, with the file that fence places it in.
type testFenceEnum struct {
	path            string
	values          map[string]int32
	reservedNumbers []int32
	reservedNames   []string
	// only DESIGN-COMPUTE.md's fences write it, so it is unbuilt until a file declares it
	compute bool
	// the values a DESIGN-COMPUTE.md fence adds to an enum another document writes, each unbuilt until declared
	extensionValues map[string]bool
	// compute's wire whole, as testFenceMessage's
	computeWire bool
	// compute's values in an enum that is not: an extension's, or design_unfenced_test.go's compute entries
	computeValues map[string]bool
}

// Every declaration the fences write, by name.
type testFences struct {
	messages map[string]*testFenceMessage
	enums    map[string]*testFenceEnum
	// what reading and joining DESIGN-COMPUTE.md's fences, and marking design_unfenced_test.go's compute entries,
	// found: compute's, so reported during the draft beside testWireReport's compute differences
	computeFindings []string
}

// Reads a `reserved` statement's numbers and names, leaving tokens at the one after its semicolon.
func testParseReserved(t *testing.T, tokens []string) (rest []string, numbers []int32, names []string) {
	for tokens[0] != ";" {
		token := tokens[0]
		tokens = tokens[1:]
		switch {
		case token == ",":
		case token == "to":
			upper := testParseNumber(t, tokens[0])
			tokens = tokens[1:]
			for number := numbers[len(numbers)-1] + 1; number <= upper; number++ {
				numbers = append(numbers, number)
			}
		case strings.HasPrefix(token, `"`):
			names = append(names, strings.Trim(token, `"`))
		default:
			numbers = append(numbers, testParseNumber(t, token))
		}
	}
	return tokens[1:], numbers, names
}

// A fence's number, decimal or hex.
func testParseNumber(t *testing.T, token string) int32 {
	number, err := strconv.ParseInt(token, 0, 32)
	if err != nil {
		t.Fatalf("number %q: %v", token, err)
	}
	return int32(number)
}

// One fence's messages and enums, read into fences. Fences hold no nesting, oneof or option inside a body, so
// anything else stops the test rather than being skipped. A declaration sits in the file the nearest comment at or
// above it names; failing that, the first file the fence names, and failing that testFirstDeclarationFiles.
func testParseFence(t *testing.T, fences *testFences, fence string) {
	var source strings.Builder
	declarationPaths := map[string]string{}
	firstDeclaration := ""
	firstPath := ""
	path := ""
	for line := range strings.SplitSeq(fence, "\n") {
		code, comment, _ := strings.Cut(line, "//")
		source.WriteString(code + "\n")
		if file := testFenceFile.FindString(comment); file != "" {
			path = strings.TrimPrefix(file, "sidecar/")
			if firstPath == "" {
				firstPath = path
			}
		}
		for _, declaration := range testFenceDeclaration.FindAllStringSubmatch(code, -1) {
			declarationPaths[declaration[1]] = path
			if firstDeclaration == "" {
				firstDeclaration = declaration[1]
			}
		}
	}
	if firstPath == "" {
		firstPath = testFirstDeclarationFiles[firstDeclaration]
	}
	if firstPath == "" {
		t.Fatalf("the fence opening with %s names no file, and testFirstDeclarationFiles does not place it", firstDeclaration)
	}
	testParseFenceSource(t, fences, source.String(), func(name string) string {
		if declarationPaths[name] != "" {
			return declarationPaths[name]
		}
		return firstPath
	}, func(finding string) {
		t.Error(finding)
	})
}

// One DESIGN-COMPUTE.md fence's messages and enums, read into fences, each in the file testComputeFencePlacements gives
// it. Its comments, block comments among them, are no part of its wire. A declaration the placements do not place, and
// one written twice, is a compute finding (testFences.computeFindings), reported during the draft: the unplaced one is
// read with no file, so where a file declares it the comparison says so, and the test goes on to DESIGN.md's fences.
func testParseComputeFence(t *testing.T, fences *testFences, fence string) {
	var source strings.Builder
	for line := range strings.SplitSeq(testFenceBlockComment.ReplaceAllString(fence, " "), "\n") {
		code, _, _ := strings.Cut(line, "//")
		source.WriteString(code + "\n")
	}
	testParseFenceSource(t, fences, source.String(), func(name string) string {
		placement, ok := testComputeFencePlacements[name]
		if !ok {
			fences.computeFindings = append(fences.computeFindings, fmt.Sprintf(
				"a DESIGN-COMPUTE.md fence writes %s, and testComputeFencePlacements does not place it", name,
			))
		}
		return placement.path
	}, func(finding string) {
		fences.computeFindings = append(fences.computeFindings, "DESIGN-COMPUTE.md: "+finding)
	})
}

// A fence's code, its comments gone, read into fences, each declaration in the file pathOf gives it. A declaration
// fences already holds goes to twice, and the later one replaces it.
func testParseFenceSource(
	t *testing.T, fences *testFences, source string, pathOf func(name string) string, twice func(finding string),
) {
	tokens := testFenceToken.FindAllString(source, -1)
	for len(tokens) > 0 {
		switch tokens[0] {
		case "syntax", "package", "import", "option":
			end := slices.Index(tokens, ";")
			tokens = tokens[end+1:]
		case "message":
			name := tokens[1]
			if fences.messages[name] != nil {
				twice(fmt.Sprintf("message %s is written twice", name))
			}
			message := &testFenceMessage{path: pathOf(name)}
			fences.messages[name] = message
			tokens = tokens[3:]
			for tokens[0] != "}" {
				if tokens[0] == "reserved" {
					var numbers []int32
					var names []string
					tokens, numbers, names = testParseReserved(t, tokens[1:])
					message.reservedNumbers = append(message.reservedNumbers, numbers...)
					message.reservedNames = append(message.reservedNames, names...)
					continue
				}
				field := testFenceField{}
				switch tokens[0] {
				case "repeated":
					field.repeated = true
					tokens = tokens[1:]
				case "optional":
					field.optional = true
					tokens = tokens[1:]
				}
				field.typeName = tokens[0]
				tokens = tokens[1:]
				if field.typeName == "map" {
					field.typeName = "map<" + tokens[1] + "," + tokens[3] + ">"
					tokens = tokens[5:]
				}
				field.name = tokens[0]
				if tokens[1] != "=" || tokens[3] != ";" {
					t.Fatalf("%s.%s: unexpected %v", name, field.name, tokens[:4])
				}
				field.number = testParseNumber(t, tokens[2])
				tokens = tokens[4:]
				message.fields = append(message.fields, field)
			}
			tokens = tokens[1:]
		case "enum":
			name := tokens[1]
			if fences.enums[name] != nil {
				twice(fmt.Sprintf("enum %s is written twice", name))
			}
			enum := &testFenceEnum{path: pathOf(name), values: map[string]int32{}}
			fences.enums[name] = enum
			tokens = tokens[3:]
			for tokens[0] != "}" {
				if tokens[0] == "reserved" {
					var numbers []int32
					var names []string
					tokens, numbers, names = testParseReserved(t, tokens[1:])
					enum.reservedNumbers = append(enum.reservedNumbers, numbers...)
					enum.reservedNames = append(enum.reservedNames, names...)
					continue
				}
				if tokens[1] != "=" || tokens[3] != ";" {
					t.Fatalf("%s.%s: unexpected %v", name, tokens[0], tokens[:4])
				}
				enum.values[tokens[0]] = testParseNumber(t, tokens[2])
				tokens = tokens[4:]
			}
			tokens = tokens[1:]
		default:
			t.Fatalf("a fence holds %q where a declaration should start", tokens[0])
		}
	}
}

// DESIGN.md's bytes, from beside the module or, on a release branch, from one directory further up.
func testReadDesign(t testing.TB) []byte {
	design, err := os.ReadFile(testDesignPaths[0])
	if errors.Is(err, os.ErrNotExist) {
		design, err = os.ReadFile(testDesignPaths[1])
	}
	if err != nil {
		t.Fatalf("this test needs the design beside the module: %v", err)
	}
	return design
}

// DESIGN-COMPUTE.md's bytes, from the first of testComputeDesignPaths that holds it.
func testReadComputeDesign(t testing.TB) []byte {
	design, err := os.ReadFile(testComputeDesignPaths[0])
	if errors.Is(err, os.ErrNotExist) {
		design, err = os.ReadFile(testComputeDesignPaths[1])
	}
	if err != nil {
		t.Fatalf("this test needs DESIGN-COMPUTE.md beside the module: %v", err)
	}
	return design
}

// RECORD.md's bytes, from the first of testRecordMdPaths that holds it.
func testReadRecordMd(t testing.TB) []byte {
	recordMd, err := os.ReadFile(testRecordMdPaths[0])
	if errors.Is(err, os.ErrNotExist) {
		recordMd, err = os.ReadFile(testRecordMdPaths[1])
	}
	if err != nil {
		t.Fatalf("this test needs RECORD.md beside the module: %v", err)
	}
	return recordMd
}

// Each fenced proto block in a document, read into fences, and how many there were.
func testParseFences(t *testing.T, fences *testFences, document []byte) int {
	return testParseFencesWith(t, fences, document, testParseFence)
}

// testParseFences with parse reading each fence.
func testParseFencesWith(t *testing.T, fences *testFences, document []byte, parse func(t *testing.T, fences *testFences, fence string)) int {
	var fence *strings.Builder
	count := 0
	for line := range strings.SplitSeq(string(document), "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case fence == nil && trimmed == "```proto":
			fence = &strings.Builder{}
		case fence != nil && trimmed == "```":
			parse(t, fences, fence.String())
			fence = nil
			count++
		case fence != nil:
			fence.WriteString(line + "\n")
		}
	}
	return count
}

// Every fenced proto block in DESIGN.md and RECORD.md, then testUnfencedFence, read into one set of declarations,
// with testFenceAdditions' fields, testFenceReservedAdditions' numbers and testFenceValueAdditions' values joining the
// fences they extend and testFenceReservations' fields and testFenceValueReservations' values leaving theirs. A
// declaration that later gains a fence is then written twice, which says to take it out of testUnfencedFence, and an
// added field, number or value the design comes to write, or a reserved one it comes to reserve, fails until its line
// leaves its list. What reading and joining DESIGN-COMPUTE.md's fences finds, and what marking design_unfenced_test.go's
// compute entries finds (testMarkComputeWire), is compute's, kept in computeFindings for TestDeclarationsMatchTheirFences
// to report (S-GOV-8).
func testReadFences(t *testing.T) *testFences {
	fences := &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{}}
	count := testParseFences(t, fences, testReadDesign(t))
	// A parser that found nothing would pass everything below.
	if count < 27 || len(fences.messages) < 120 {
		t.Fatalf("found %d fences and %d messages, too few to have read the design", count, len(fences.messages))
	}
	designMessageCount := len(fences.messages)
	recordMdCount := testParseFences(t, fences, testReadRecordMd(t))
	if recordMdCount < 8 || len(fences.messages)-designMessageCount < 40 {
		t.Fatalf("found %d fences and %d messages in RECORD.md, too few to have read it", recordMdCount, len(fences.messages)-designMessageCount)
	}
	computeFences := &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{}}
	computeCount := testParseFencesWith(t, computeFences, testReadComputeDesign(t), testParseComputeFence)
	if computeCount < 7 || len(computeFences.messages) < 15 {
		t.Fatalf("found %d fences and %d messages in DESIGN-COMPUTE.md, too few to have read it", computeCount, len(computeFences.messages))
	}
	fences.computeFindings = slices.Concat(
		computeFences.computeFindings, testJoinComputeFences(fences, computeFences, testComputeFencePlacements),
	)
	// what design_unfenced_test.go writes itself, a declaration by its name and an addition as Message.member, which
	// alone testComputeEntryNames may mark
	ownNames := map[string]bool{}
	designMessages, designEnums := maps.Clone(fences.messages), maps.Clone(fences.enums)
	testParseFence(t, fences, testUnfencedFence)
	for name, message := range fences.messages {
		if designMessages[name] != message {
			ownNames[name] = true
		}
	}
	for name, enum := range fences.enums {
		if designEnums[name] != enum {
			ownNames[name] = true
		}
	}
	for _, rename := range testFenceRenames {
		message := fences.messages[rename.message]
		if message == nil {
			t.Errorf("%s renames %s by %s, and no fence writes that message", rename.message, rename.from, rename.question)
			continue
		}
		index := slices.IndexFunc(message.fields, func(field testFenceField) bool {
			return field.name == rename.from && field.number == rename.number
		})
		if index < 0 {
			t.Errorf("the design no longer writes %s.%s at %d: drop its line from testFenceRenames (%s)", rename.message, rename.from, rename.number, rename.question)
			continue
		}
		message.fields[index].name = rename.to
	}
	for _, addition := range testFenceAdditions {
		message := fences.messages[addition.message]
		if message == nil {
			t.Errorf("%s gains %s by %s, and no fence writes that message", addition.message, addition.field.name, addition.question)
			continue
		}
		written := slices.ContainsFunc(message.fields, func(field testFenceField) bool {
			return field.name == addition.field.name || field.number == addition.field.number
		})
		if written || slices.Contains(message.reservedNumbers, addition.field.number) {
			t.Errorf("the design now writes %s.%s or its number %d: drop its line from testFenceAdditions (%s)", addition.message, addition.field.name, addition.field.number, addition.question)
			continue
		}
		message.fields = append(message.fields, addition.field)
		ownNames[addition.message+"."+addition.field.name] = true
	}
	for _, finding := range testApplyReservedAdditions(fences, testFenceReservedAdditions) {
		t.Error(finding)
	}
	for _, finding := range testApplyEnumReservedAdditions(fences, testFenceEnumReservedAdditions) {
		t.Error(finding)
	}
	for _, addition := range testFenceValueAdditions {
		findings := testApplyValueAdditions(fences, []testFenceValueAddition{addition})
		for _, finding := range findings {
			t.Error(finding)
		}
		if len(findings) == 0 {
			ownNames[addition.enum+"."+addition.name] = true
		}
	}
	for _, finding := range testApplyReservations(fences, testFenceReservations) {
		t.Error(finding)
	}
	for _, finding := range testApplyValueReservations(fences, testFenceValueReservations) {
		t.Error(finding)
	}
	fences.computeFindings = append(
		fences.computeFindings, testMarkComputeWire(fences, ownNames, testComputeEntryNames, testComputeProtoFiles)...,
	)
	return fences
}

// Joins compute's declarations to fences. One only DESIGN-COMPUTE.md writes joins whole, marked compute; one its
// placement marks as extending adds its fields, values and reservations to the fence that writes the rest, each field
// and value marked an extension. Either is compute's wire, so marked so (S-GOV-8), and an extended declaration's own
// fields and values stay its document's. Answers what cannot join: a declaration another document writes that is not
// marked as extended, an extension of what no other fence writes, one placed in another file than its base, and a
// field or value the base already writes or reserves, by name or number.
func testJoinComputeFences(fences *testFences, compute *testFences, placements map[string]testComputeFencePlacement) []string {
	findings := []string{}
	for _, name := range slices.Sorted(maps.Keys(compute.messages)) {
		message := compute.messages[name]
		base := fences.messages[name]
		switch {
		case base == nil && placements[name].extends:
			findings = append(findings, fmt.Sprintf("DESIGN-COMPUTE.md extends message %s, which no other fence writes", name))
		case base == nil:
			message.compute = true
			message.computeWire = true
			fences.messages[name] = message
		case !placements[name].extends:
			findings = append(findings, fmt.Sprintf("message %s is written twice: by DESIGN-COMPUTE.md, and by DESIGN.md or RECORD.md", name))
		case base.path != message.path:
			findings = append(findings, fmt.Sprintf("DESIGN-COMPUTE.md extends %s in %s, and its fence puts it in %s", name, message.path, base.path))
		default:
			for _, field := range message.fields {
				taken := slices.ContainsFunc(base.fields, func(written testFenceField) bool {
					return written.name == field.name || written.number == field.number
				})
				if taken || slices.Contains(base.reservedNumbers, field.number) {
					findings = append(findings, fmt.Sprintf("DESIGN-COMPUTE.md adds %s.%s at %d, which its fence already writes or reserves", name, field.name, field.number))
					continue
				}
				field.extension = true
				field.computeWire = true
				base.fields = append(base.fields, field)
			}
			base.reservedNumbers = append(base.reservedNumbers, message.reservedNumbers...)
			base.reservedNames = append(base.reservedNames, message.reservedNames...)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(compute.enums)) {
		enum := compute.enums[name]
		base := fences.enums[name]
		switch {
		case base == nil && placements[name].extends:
			findings = append(findings, fmt.Sprintf("DESIGN-COMPUTE.md extends enum %s, which no other fence writes", name))
		case base == nil:
			enum.compute = true
			enum.computeWire = true
			fences.enums[name] = enum
		case !placements[name].extends:
			findings = append(findings, fmt.Sprintf("enum %s is written twice: by DESIGN-COMPUTE.md, and by DESIGN.md or RECORD.md", name))
		case base.path != enum.path:
			findings = append(findings, fmt.Sprintf("DESIGN-COMPUTE.md extends %s in %s, and its fence puts it in %s", name, enum.path, base.path))
		default:
			if base.extensionValues == nil {
				base.extensionValues = map[string]bool{}
			}
			if base.computeValues == nil {
				base.computeValues = map[string]bool{}
			}
			for _, valueName := range slices.Sorted(maps.Keys(enum.values)) {
				number := enum.values[valueName]
				_, taken := base.values[valueName]
				for _, written := range base.values {
					taken = taken || written == number
				}
				if taken || slices.Contains(base.reservedNumbers, number) {
					findings = append(findings, fmt.Sprintf("DESIGN-COMPUTE.md adds %s.%s at %d, which its fence already writes or reserves", name, valueName, number))
					continue
				}
				base.values[valueName] = number
				base.extensionValues[valueName] = true
				base.computeValues[valueName] = true
			}
			base.reservedNumbers = append(base.reservedNumbers, enum.reservedNumbers...)
			base.reservedNames = append(base.reservedNames, enum.reservedNames...)
		}
	}
	return findings
}

// Joins each number to the reservations of the message it extends, and says which cannot join: a message no fence
// writes, or a number its fence now writes as a field or reserves itself, whose line should leave the list.
func testApplyReservedAdditions(fences *testFences, additions []testFenceReservedAddition) []string {
	findings := []string{}
	for _, addition := range additions {
		message := fences.messages[addition.message]
		if message == nil {
			findings = append(findings, fmt.Sprintf("%s reserves %v by %s, and no fence writes that message", addition.message, addition.numbers, addition.question))
			continue
		}
		for _, number := range addition.numbers {
			written := slices.ContainsFunc(message.fields, func(field testFenceField) bool { return field.number == number })
			if written || slices.Contains(message.reservedNumbers, number) {
				findings = append(findings, fmt.Sprintf("the design now writes or reserves %s's %d: drop it from testFenceReservedAdditions (%s)", addition.message, number, addition.question))
				continue
			}
			message.reservedNumbers = append(message.reservedNumbers, number)
		}
	}
	return findings
}

// The reserved-number list's own checks, on fences planted for it: a number joins the reservations, and one the fence
// already writes as a field or reserves, or a message no fence writes, is a finding rather than a second copy.
func TestFenceReservedAdditionsJoinOnlyWhatTheDesignLeavesOut(t *testing.T) {
	planted := func() *testFences {
		return &testFences{enums: map[string]*testFenceEnum{}, messages: map[string]*testFenceMessage{
			"Planted": {
				path:            "protocol/types.proto",
				fields:          []testFenceField{{name: "kept", number: 1, typeName: "uint32"}},
				reservedNumbers: []int32{9},
			},
		}}
	}
	fences := planted()
	findings := testApplyReservedAdditions(fences, []testFenceReservedAddition{{message: "Planted", numbers: []int32{2, 3}, question: "q"}})
	if message := fences.messages["Planted"]; len(findings) != 0 || !slices.Equal(message.reservedNumbers, []int32{9, 2, 3}) {
		t.Errorf("new numbers: %v, %+v", findings, message)
	}
	for _, addition := range []testFenceReservedAddition{
		{message: "Planted", numbers: []int32{1}, question: "q"},
		{message: "Planted", numbers: []int32{9}, question: "q"},
		{message: "Unwritten", numbers: []int32{2}, question: "q"},
	} {
		if findings := testApplyReservedAdditions(planted(), []testFenceReservedAddition{addition}); len(findings) != 1 {
			t.Errorf("%s %v: %v", addition.message, addition.numbers, findings)
		}
	}
}

// Joins each number to the reservations of the enum it extends, and says which cannot join: an enum no fence writes, or
// a number its fence now writes as a value or reserves itself, whose line should leave the list.
func testApplyEnumReservedAdditions(fences *testFences, additions []testFenceEnumReservedAddition) []string {
	findings := []string{}
	for _, addition := range additions {
		enum := fences.enums[addition.enum]
		if enum == nil {
			findings = append(findings, fmt.Sprintf("%s reserves %v by %s, and no fence writes that enum", addition.enum, addition.numbers, addition.question))
			continue
		}
		for _, number := range addition.numbers {
			written := slices.Contains(slices.Collect(maps.Values(enum.values)), number)
			if written || slices.Contains(enum.reservedNumbers, number) {
				findings = append(findings, fmt.Sprintf("the design now writes or reserves %s's %d: drop it from testFenceEnumReservedAdditions (%s)", addition.enum, number, addition.question))
				continue
			}
			enum.reservedNumbers = append(enum.reservedNumbers, number)
		}
	}
	return findings
}

// The enum reserved-number list's own checks, on fences planted for it: a number joins the reservations, and one the
// fence already writes as a value or reserves, or an enum no fence writes, is a finding rather than a second copy.
func TestFenceEnumReservedAdditionsJoinOnlyWhatTheDesignLeavesOut(t *testing.T) {
	planted := func() *testFences {
		return &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{
			"Planted": {path: "protocol/types.proto", values: map[string]int32{"PLANTED_NONE": 0, "PLANTED_KEPT": 1}, reservedNumbers: []int32{9}},
		}}
	}
	fences := planted()
	findings := testApplyEnumReservedAdditions(fences, []testFenceEnumReservedAddition{{enum: "Planted", numbers: []int32{2, 3}, question: "q"}})
	if enum := fences.enums["Planted"]; len(findings) != 0 || !slices.Equal(enum.reservedNumbers, []int32{9, 2, 3}) || len(enum.values) != 2 {
		t.Errorf("new numbers: %v, %+v", findings, enum)
	}
	for _, addition := range []testFenceEnumReservedAddition{
		{enum: "Planted", numbers: []int32{1}, question: "q"},
		{enum: "Planted", numbers: []int32{9}, question: "q"},
		{enum: "Unwritten", numbers: []int32{2}, question: "q"},
	} {
		if findings := testApplyEnumReservedAdditions(planted(), []testFenceEnumReservedAddition{addition}); len(findings) != 1 {
			t.Errorf("%s %v: %v", addition.enum, addition.numbers, findings)
		}
	}
}

// Takes each field out of the fence that writes it and reserves its number there, and says which cannot leave: a
// message no fence writes, a field its fence no longer writes at that number, or a number the design now reserves
// itself, whose line should leave the list.
func testApplyReservations(fences *testFences, reservations []testFenceReservation) []string {
	findings := []string{}
	for _, reservation := range reservations {
		message := fences.messages[reservation.message]
		if message == nil {
			findings = append(findings, fmt.Sprintf("%s loses %s by %s, and no fence writes that message", reservation.message, reservation.name, reservation.question))
			continue
		}
		index := slices.IndexFunc(message.fields, func(field testFenceField) bool {
			return field.name == reservation.name && field.number == reservation.number
		})
		if index < 0 || slices.Contains(message.reservedNumbers, reservation.number) {
			findings = append(findings, fmt.Sprintf("the design no longer writes %s.%s at %d, or reserves it: drop its line from testFenceReservations (%s)", reservation.message, reservation.name, reservation.number, reservation.question))
			continue
		}
		message.fields = slices.Delete(message.fields, index, index+1)
		message.reservedNumbers = append(message.reservedNumbers, reservation.number)
	}
	return findings
}

// The reservation list's own checks, on fences planted for it: a written field leaves and its number is reserved, and
// a field the fence does not write, a number it already reserves, or a message no fence writes is a finding.
func TestFenceReservationsTakeOnlyWhatTheDesignWrites(t *testing.T) {
	planted := func() *testFences {
		return &testFences{enums: map[string]*testFenceEnum{}, messages: map[string]*testFenceMessage{
			"Planted": {
				path:            "protocol/types.proto",
				fields:          []testFenceField{{name: "kept", number: 1, typeName: "uint32"}, {name: "leaving", number: 2, typeName: "uint32"}},
				reservedNumbers: []int32{9},
			},
		}}
	}
	fences := planted()
	findings := testApplyReservations(fences, []testFenceReservation{{message: "Planted", name: "leaving", number: 2, question: "q"}})
	message := fences.messages["Planted"]
	if len(findings) != 0 || len(message.fields) != 1 || message.fields[0].name != "kept" || !slices.Equal(message.reservedNumbers, []int32{9, 2}) {
		t.Errorf("a written field: %v, %+v", findings, message)
	}
	for _, reservation := range []testFenceReservation{
		{message: "Planted", name: "unwritten", number: 3, question: "q"},
		{message: "Planted", name: "leaving", number: 4, question: "q"},
		{message: "Planted", name: "kept", number: 9, question: "q"},
		{message: "Unwritten", name: "leaving", number: 2, question: "q"},
	} {
		if findings := testApplyReservations(planted(), []testFenceReservation{reservation}); len(findings) != 1 {
			t.Errorf("%s.%s at %d: %v", reservation.message, reservation.name, reservation.number, findings)
		}
	}
}

// Takes each value out of the enum fence that writes it and reserves its number there, and says which cannot leave:
// an enum no fence writes, a value its fence no longer writes at that number, or a number the design now reserves
// itself, whose line should leave the list.
func testApplyValueReservations(fences *testFences, reservations []testFenceValueReservation) []string {
	findings := []string{}
	for _, reservation := range reservations {
		enum := fences.enums[reservation.enum]
		if enum == nil {
			findings = append(findings, fmt.Sprintf("%s loses %s by %s, and no fence writes that enum", reservation.enum, reservation.name, reservation.question))
			continue
		}
		number, written := enum.values[reservation.name]
		if !written || number != reservation.number || slices.Contains(enum.reservedNumbers, reservation.number) {
			findings = append(findings, fmt.Sprintf("the design no longer writes %s.%s at %d, or reserves it: drop its line from testFenceValueReservations (%s)", reservation.enum, reservation.name, reservation.number, reservation.question))
			continue
		}
		delete(enum.values, reservation.name)
		enum.reservedNumbers = append(enum.reservedNumbers, reservation.number)
	}
	return findings
}

// The value reservation list's own checks, on fences planted for it: a written value leaves and its number is
// reserved, and a value the fence does not write, one it writes at another number, a number it already reserves, or an
// enum no fence writes is a finding.
func TestFenceValueReservationsTakeOnlyWhatTheDesignWrites(t *testing.T) {
	planted := func() *testFences {
		return &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{
			"Planted": {path: "protocol/types.proto", values: map[string]int32{"PLANTED_NONE": 0, "PLANTED_KEPT": 1, "PLANTED_LEAVING": 2}, reservedNumbers: []int32{9}},
		}}
	}
	fences := planted()
	findings := testApplyValueReservations(fences, []testFenceValueReservation{{enum: "Planted", name: "PLANTED_LEAVING", number: 2, question: "q"}})
	enum := fences.enums["Planted"]
	if _, written := enum.values["PLANTED_LEAVING"]; len(findings) != 0 || written || len(enum.values) != 2 || !slices.Equal(enum.reservedNumbers, []int32{9, 2}) {
		t.Errorf("a written value: %v, %+v", findings, enum)
	}
	for _, reservation := range []testFenceValueReservation{
		{enum: "Planted", name: "PLANTED_UNWRITTEN", number: 3, question: "q"},
		{enum: "Planted", name: "PLANTED_LEAVING", number: 4, question: "q"},
		{enum: "Planted", name: "PLANTED_KEPT", number: 9, question: "q"},
		{enum: "Unwritten", name: "UNWRITTEN_LEAVING", number: 2, question: "q"},
	} {
		if findings := testApplyValueReservations(planted(), []testFenceValueReservation{reservation}); len(findings) != 1 {
			t.Errorf("%s.%s at %d: %v", reservation.enum, reservation.name, reservation.number, findings)
		}
	}
}

// Joins each value to the enum it extends, and says which cannot join: an enum no fence writes, or a
// value or number the design now writes itself, whose line should leave the list.
func testApplyValueAdditions(fences *testFences, additions []testFenceValueAddition) []string {
	findings := []string{}
	for _, addition := range additions {
		enum := fences.enums[addition.enum]
		if enum == nil {
			findings = append(findings, fmt.Sprintf("%s gains %s by %s, and no fence writes that enum", addition.enum, addition.name, addition.question))
			continue
		}
		_, written := enum.values[addition.name]
		for _, number := range enum.values {
			written = written || number == addition.number
		}
		if written || slices.Contains(enum.reservedNumbers, addition.number) {
			findings = append(findings, fmt.Sprintf("the design now writes %s.%s or its number %#x: drop its line from testFenceValueAdditions (%s)", addition.enum, addition.name, addition.number, addition.question))
			continue
		}
		enum.values[addition.name] = addition.number
	}
	return findings
}

// The value list's own checks, on fences planted for it: a value joins, and a value or number already
// written, or an enum no fence writes, is a finding rather than a second copy.
func TestFenceValueAdditionsJoinOnlyWhatTheDesignLeavesOut(t *testing.T) {
	planted := func() *testFences {
		return &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{
			"Planted": {path: "protocol/types.proto", values: map[string]int32{"PLANTED_NONE": 0, "PLANTED_ONE": 1}, reservedNumbers: []int32{9}},
		}}
	}
	fences := planted()
	if findings := testApplyValueAdditions(fences, []testFenceValueAddition{{enum: "Planted", name: "PLANTED_TWO", number: 2, question: "q"}}); len(findings) != 0 || fences.enums["Planted"].values["PLANTED_TWO"] != 2 {
		t.Errorf("a new value: %v", findings)
	}
	for _, addition := range []testFenceValueAddition{
		{enum: "Planted", name: "PLANTED_ONE", number: 3, question: "q"},
		{enum: "Planted", name: "PLANTED_THREE", number: 1, question: "q"},
		{enum: "Planted", name: "PLANTED_NINE", number: 9, question: "q"},
		{enum: "Unwritten", name: "UNWRITTEN_ONE", number: 1, question: "q"},
	} {
		if findings := testApplyValueAdditions(planted(), []testFenceValueAddition{addition}); len(findings) != 1 {
			t.Errorf("%s.%s: %v", addition.enum, addition.name, findings)
		}
	}
}

// A message's reserved ranges, each number written out.
func testReservedNumbers(ranges protoreflect.FieldRanges) []int32 {
	numbers := []int32{}
	for i := range ranges.Len() {
		for number := ranges.Get(i)[0]; number < ranges.Get(i)[1]; number++ {
			numbers = append(numbers, int32(number))
		}
	}
	return numbers
}

// An enum's reserved ranges, each number written out.
func testEnumReservedNumbers(ranges protoreflect.EnumRanges) []int32 {
	numbers := []int32{}
	for i := range ranges.Len() {
		// An enum range's end is inclusive, where a message's is not.
		for number := ranges.Get(i)[0]; number <= ranges.Get(i)[1]; number++ {
			numbers = append(numbers, int32(number))
		}
	}
	return numbers
}

// A sorted copy, never nil, so slices.Equal compares two empty lists alike.
func testSorted(numbers []int32) []int32 {
	sorted := slices.Clone(numbers)
	if sorted == nil {
		sorted = []int32{}
	}
	slices.Sort(sorted)
	return sorted
}

// How files differ from fences, in both directions, over every file of the package, so nothing a file adds goes
// unread. A declaration matches its fence in the file that holds it, each field's number, name, type and cardinality,
// each enum value and each reservation. The only oneofs are the synthetic presence markers of fields explicitly
// fenced as optional. A map entry is the only permitted nested declaration. The comparison still rejects options
// and extensions, which can change an encoding without touching a number. A file holds no service, no extension and no
// option but go_package, which a release rewrites. Comments, declaration order, imports and JSON names are not
// compared: none reaches the wire. SignedType's fence is its zero value and a comment, because owners add values with
// their formats (§6.11), so its values need only be contained, and signed_registry_test.go holds the rest. These are
// testWireReport's differences that fail whatever the draft's mode: what DESIGN.md's and RECORD.md's fences, and the
// rest of design_unfenced_test.go, hold.
func testWireDifferences(fences *testFences, files *protoregistry.Files) []string {
	differences, _, _ := testWireReport(fences, files)
	return differences
}

// testWireDifferences, with compute's wire apart (S-GOV-8): what differs in a declaration, field or value marked
// compute's (testMarkComputeWire, testJoinComputeFences), and in a file of testComputeProtoFiles what no fence writes
// and what breaks a file's own rule, goes to computeDifferences, which the draft reports rather than fails. A fence's
// document decides before its file: a declaration DESIGN.md or RECORD.md fences is theirs wherever it is placed, and
// an extended one's own fields and values, a field it declares and no fence writes, and its reservations and options
// stay its document's. What DESIGN-COMPUTE.md writes and no file declares yet is apart again: a message or enum only
// its fences write, and a field or value they add to another document's, each unbuilt until the task that adds it
// lands. A compute message a file declares is compared whole, as any, and so is the rest of an extended one.
func testWireReport(
	fences *testFences, files *protoregistry.Files,
) (differences []string, computeDifferences []string, unbuilt []string) {
	fences, differences = testOwner821WireFences(fences)
	fences, secondPassFindings := testSecondPassWireFences(fences, testSecondPassFields, testSecondPassMessages)
	differences = append(differences, secondPassFindings...)
	computeDifferences = []string{}
	unbuilt = []string{}
	// compute says the finding is about compute's wire
	report := func(compute bool, format string, arguments ...any) {
		if compute {
			computeDifferences = append(computeDifferences, fmt.Sprintf(format, arguments...))
		} else {
			differences = append(differences, fmt.Sprintf(format, arguments...))
		}
	}
	computeFiles := map[string]bool{}
	for _, path := range testComputeProtoFiles {
		computeFiles[path] = true
	}
	typeName := func(field protoreflect.FieldDescriptor) string {
		switch field.Kind() {
		case protoreflect.MessageKind, protoreflect.GroupKind:
			return string(field.Message().Name())
		case protoreflect.EnumKind:
			return string(field.Enum().Name())
		}
		return field.Kind().String()
	}
	compareReserved := func(
		name string, compute bool, numbers []int32, names protoreflect.Names, wantNumbers []int32, wantNames []string,
	) {
		if !slices.Equal(testSorted(numbers), testSorted(wantNumbers)) {
			report(compute, "%s reserves %v, and its fence %v", name, numbers, wantNumbers)
		}
		if names.Len() != len(wantNames) {
			report(compute, "%s reserves %d names, and its fence %d", name, names.Len(), len(wantNames))
		}
		for _, wantName := range wantNames {
			if !names.Has(protoreflect.Name(wantName)) {
				report(compute, "%s does not reserve %s", name, wantName)
			}
		}
	}
	compareMessage := func(name string, fence *testFenceMessage, message protoreflect.MessageDescriptor) {
		fields := message.Fields()
		written := map[protoreflect.Name]bool{}
		for _, want := range fence.fields {
			compute := fence.computeWire || want.computeWire
			written[protoreflect.Name(want.name)] = true
			field := fields.ByName(protoreflect.Name(want.name))
			if field == nil && want.extension {
				unbuilt = append(unbuilt, name+"."+want.name)
				continue
			}
			if field == nil {
				report(compute, "%s.%s is written and not declared", name, want.name)
				continue
			}
			if int32(field.Number()) != want.number {
				report(compute, "%s.%s is %d, and its fence writes %d", name, want.name, field.Number(), want.number)
			}
			got := typeName(field)
			if field.IsMap() {
				got = "map<" + typeName(field.MapKey()) + "," + typeName(field.MapValue()) + ">"
			}
			if got != want.typeName {
				report(compute, "%s.%s is %s, and its fence writes %s", name, want.name, got, want.typeName)
			}
			if field.IsList() != want.repeated {
				report(compute, "%s.%s repeated is %t, and its fence writes %t", name, want.name, field.IsList(), want.repeated)
			}
			presence := testFenceSignerPresence(fence.path, name, want)
			if want.optional != presence {
				report(compute, "%s.%s has an unauthorized optional declaration or lost a required one", name, want.name)
			}
			if presence {
				marker := field.ContainingOneof()
				if !field.HasOptionalKeyword() || !field.HasPresence() || marker == nil || !marker.IsSynthetic() {
					report(compute, "%s.%s lost its optional presence", name, want.name)
				}
			} else if field.HasOptionalKeyword() {
				report(compute, "%s.%s is optional, which changes its encoding", name, want.name)
			}
			if proto.Size(field.Options()) != 0 {
				report(compute, "%s.%s sets options: %v", name, want.name, field.Options())
			}
		}
		for i := range fields.Len() {
			if !written[fields.Get(i).Name()] {
				report(fence.computeWire, "%s.%s is declared and not written", name, fields.Get(i).Name())
			}
		}
		compareReserved(
			name, fence.computeWire, testReservedNumbers(message.ReservedRanges()), message.ReservedNames(),
			fence.reservedNumbers, fence.reservedNames,
		)
		if proto.Size(message.Options()) != 0 {
			report(fence.computeWire, "%s sets options: %v", name, message.Options())
		}
		for i := range message.Oneofs().Len() {
			oneof := message.Oneofs().Get(i)
			if !oneof.IsSynthetic() || oneof.Fields().Len() != 1 || !slices.ContainsFunc(fence.fields, func(field testFenceField) bool {
				return field.optional && testFenceSignerPresence(fence.path, name, field) && field.name == string(oneof.Fields().Get(0).Name())
			}) {
				report(fence.computeWire, "%s holds a oneof", name)
			}
		}
		nested := message.Messages()
		for i := range nested.Len() {
			if !nested.Get(i).IsMapEntry() {
				report(fence.computeWire, "%s nests message %s", name, nested.Get(i).Name())
			}
		}
		if message.Enums().Len() != 0 {
			report(fence.computeWire, "%s nests enum %s", name, message.Enums().Get(0).Name())
		}
		if message.Extensions().Len() != 0 || message.ExtensionRanges().Len() != 0 {
			report(fence.computeWire, "%s holds an extension", name)
		}
	}
	compareEnum := func(name string, fence *testFenceEnum, enum protoreflect.EnumDescriptor) {
		values := enum.Values()
		for valueName, number := range fence.values {
			compute := fence.computeWire || fence.computeValues[valueName]
			value := values.ByName(protoreflect.Name(valueName))
			if value == nil && fence.extensionValues[valueName] {
				unbuilt = append(unbuilt, name+"."+valueName)
				continue
			}
			if value == nil {
				report(compute, "%s.%s is written and not declared", name, valueName)
				continue
			}
			if int32(value.Number()) != number {
				report(compute, "%s.%s is %d, and its fence writes %d", name, valueName, value.Number(), number)
			}
		}
		for i := range values.Len() {
			value := values.Get(i)
			_, ok := fence.values[string(value.Name())]
			if !ok && name != "SignedType" {
				report(fence.computeWire, "%s.%s is declared and not written", name, value.Name())
			}
			if proto.Size(value.Options()) != 0 {
				compute := fence.computeWire || (ok && fence.computeValues[string(value.Name())])
				report(compute, "%s.%s sets options: %v", name, value.Name(), value.Options())
			}
		}
		compareReserved(
			name, fence.computeWire, testEnumReservedNumbers(enum.ReservedRanges()), enum.ReservedNames(),
			fence.reservedNumbers, fence.reservedNames,
		)
		if proto.Size(enum.Options()) != 0 {
			report(fence.computeWire, "%s sets options: %v", name, enum.Options())
		}
	}

	declared := map[string]bool{}
	files.RangeFilesByPackage(testProtoPackage, func(file protoreflect.FileDescriptor) bool {
		path := file.Path()
		computeFile := computeFiles[path]
		if file.Services().Len() != 0 {
			report(computeFile, "%s declares service %s", path, file.Services().Get(0).Name())
		}
		if file.Extensions().Len() != 0 {
			report(computeFile, "%s declares extension %s", path, file.Extensions().Get(0).Name())
		}
		options := proto.Clone(file.Options()).(*descriptorpb.FileOptions)
		options.GoPackage = nil
		if proto.Size(options) != 0 {
			report(computeFile, "%s sets options: %v", path, options)
		}
		messages := file.Messages()
		for i := range messages.Len() {
			message := messages.Get(i)
			name := string(message.Name())
			declared[name] = true
			fence := fences.messages[name]
			if fence == nil {
				report(computeFile, "%s declares message %s, which no fence writes: add it to testUnfencedFence", path, name)
				continue
			}
			if fence.path != path {
				report(fence.computeWire, "%s is in %s, and its fence puts it in %s", name, path, fence.path)
			}
			compareMessage(name, fence, message)
		}
		enums := file.Enums()
		for i := range enums.Len() {
			enum := enums.Get(i)
			name := string(enum.Name())
			declared[name] = true
			fence := fences.enums[name]
			if fence == nil {
				report(computeFile, "%s declares enum %s, which no fence writes: add it to testUnfencedFence", path, name)
				continue
			}
			if fence.path != path {
				report(fence.computeWire, "%s is in %s, and its fence puts it in %s", name, path, fence.path)
			}
			compareEnum(name, fence, enum)
		}
		return true
	})
	for _, name := range slices.Sorted(maps.Keys(fences.messages)) {
		fence := fences.messages[name]
		switch {
		case fence.pendingTrack != "":
			// A pending core name must stay absent in every file, including compute's report-only files.
			fullName := protoreflect.FullName(testProtoPackage).Append(protoreflect.Name(name))
			if _, err := files.FindDescriptorByName(fullName); err == nil {
				report(false, "%s is declared while its owner decision 821 entry is pending (%s)", fullName, fence.pendingTrack)
			}
		case fence.pendingEntry != "":
			// A message a folded second-pass entry writes stays absent until its implementation declares it.
			fullName := protoreflect.FullName(testProtoPackage).Append(protoreflect.Name(name))
			if _, err := files.FindDescriptorByName(fullName); err == nil {
				report(false, "%s is declared while its second-pass %s is pending: drop its line from testSecondPassMessages", fullName, fence.pendingEntry)
			}
		case declared[name]:
		case fence.compute:
			unbuilt = append(unbuilt, "message "+name)
		default:
			report(fence.computeWire, "message %s is written and no file declares it", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(fences.enums)) {
		switch {
		case declared[name]:
		case fences.enums[name].compute:
			unbuilt = append(unbuilt, "enum "+name)
		default:
			report(fences.enums[name].computeWire, "enum %s is written and no file declares it", name)
		}
	}
	slices.Sort(unbuilt)
	return differences, computeDifferences, unbuilt
}

// §4.9, and the rule that numbers stay as written. What DESIGN-COMPUTE.md writes and no file declares yet is listed,
// never a mismatch, until its task lands (CARCH-M11-04). What differs of compute's wire, from DESIGN-COMPUTE.md's
// fences or design_unfenced_test.go's compute entries, and what reading those fences finds, fails too since
// compute-amendments-fold (QD-1483, QD-1834) turned testComputeFencesReportOnly off; during the draft it was reported
// with t.Log and a summary (S-GOV-8, QD-1677). DESIGN.md's and RECORD.md's own fences fail throughout.
func TestDeclarationsMatchTheirFences(t *testing.T) {
	fences := testReadFences(t)
	differences, computeDifferences, unbuilt := testWireReport(fences, protoregistry.GlobalFiles)
	t.Log("owner decision 821: newer fields, field names and SSH algorithms await the implementation tracks named in design_unfenced_test.go")
	testReportWireFindings(
		t, differences, slices.Concat(fences.computeFindings, computeDifferences), unbuilt, testComputeFencesReportOnly,
	)
}

// The package's files as descriptors, by path, for a test to plant faults in.
type testFileProtos map[string]*descriptorpb.FileDescriptorProto

// The package rebuilt after mutate, as protoc would have registered it: a test plants in this copy what must never
// reach the real files, because a check that passes them says nothing about what it would catch.
func testPlantedFiles(t testing.TB, mutate func(fileProtos testFileProtos)) *protoregistry.Files {
	fileProtos := testFileProtos{}
	protoregistry.GlobalFiles.RangeFilesByPackage(testProtoPackage, func(file protoreflect.FileDescriptor) bool {
		fileProtos[file.Path()] = protodesc.ToFileDescriptorProto(file)
		return true
	})
	mutate(fileProtos)
	files, err := protodesc.NewFiles(&descriptorpb.FileDescriptorSet{File: slices.Collect(maps.Values(fileProtos))})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// A planted file's message, to change in place.
func testPlantedMessage(t testing.TB, fileProtos testFileProtos, path string, name string) *descriptorpb.DescriptorProto {
	for _, message := range fileProtos[path].GetMessageType() {
		if message.GetName() == name {
			return message
		}
	}
	t.Fatalf("%s has no message %s", path, name)
	return nil
}

// A planted message's field, to change in place.
func testPlantedField(t testing.TB, message *descriptorpb.DescriptorProto, name string) *descriptorpb.FieldDescriptorProto {
	for _, field := range message.GetField() {
		if field.GetName() == name {
			return field
		}
	}
	t.Fatalf("%s has no field %s", message.GetName(), name)
	return nil
}

// A singular field to plant.
func testNewField(
	name string, number int32, kind descriptorpb.FieldDescriptorProto_Type,
) *descriptorpb.FieldDescriptorProto {
	return &descriptorpb.FieldDescriptorProto{
		Name:   proto.String(name),
		Number: proto.Int32(number),
		Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
		Type:   kind.Enum(),
	}
}

// Whether a check found what a plant should make it find.
func testHasDifference(differences []string, want string) bool {
	return slices.ContainsFunc(differences, func(difference string) bool {
		return strings.Contains(difference, want)
	})
}

// Each fault a review planted by hand, and its neighbours, so what the comparison reads stays what its comment says:
// fields of a declaration no fence writes, a fenced field's encoding, nesting, placement, and the reverse walk.
func TestWireDifferencesCatchPlantedFaults(t *testing.T) {
	const (
		gkm = "protocol/gkm.proto"
		evs = "protocol/evs.proto"
	)
	bytesKind := descriptorpb.FieldDescriptorProto_TYPE_BYTES
	optional := func(message *descriptorpb.DescriptorProto, name string) {
		field := testPlantedField(t, message, name)
		field.Proto3Optional = proto.Bool(true)
		field.OneofIndex = proto.Int32(int32(len(message.OneofDecl)))
		message.OneofDecl = append(message.OneofDecl, &descriptorpb.OneofDescriptorProto{Name: proto.String("_" + name)})
	}
	dropField := func(message *descriptorpb.DescriptorProto, name string) {
		message.Field = slices.DeleteFunc(message.Field, func(field *descriptorpb.FieldDescriptorProto) bool {
			return field.GetName() == name
		})
	}
	nestedEnum := &descriptorpb.EnumDescriptorProto{
		Name:  proto.String("Stray"),
		Value: []*descriptorpb.EnumValueDescriptorProto{{Name: proto.String("STRAY_NONE"), Number: proto.Int32(0)}},
	}
	cases := []struct {
		name   string
		want   string
		mutate func(fileProtos testFileProtos)
		// the owner decision 821 lines the case reads in place of testOwner821Fields; nil keeps that list
		owner821 []testOwner821Field
	}{
		{
			name: "ReaderKey's numbers swapped",
			want: "ReaderKey.sidecar_id is 2",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, gkm, "ReaderKey")
				testPlantedField(t, message, "sidecar_id").Number = proto.Int32(2)
				testPlantedField(t, message, "xwing_public_key").Number = proto.Int32(1)
			},
		},
		{
			name: "ReaderKey.not_after narrowed to uint32, which cannot hold ms",
			want: "ReaderKey.not_after is uint32",
			mutate: func(fileProtos testFileProtos) {
				field := testPlantedField(t, testPlantedMessage(t, fileProtos, gkm, "ReaderKey"), "not_after")
				field.Type = descriptorpb.FieldDescriptorProto_TYPE_UINT32.Enum()
			},
		},
		{
			name: "a plaintext field added to ReaderKey",
			want: "ReaderKey.plaintext_name is declared and not written",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, gkm, "ReaderKey")
				message.Field = append(message.Field, testNewField("plaintext_name", 4, bytesKind))
			},
		},
		{
			name: "GroupForm.previous_group_id deleted",
			want: "GroupForm.previous_group_id is written and not declared",
			mutate: func(fileProtos testFileProtos) {
				dropField(testPlantedMessage(t, fileProtos, gkm, "GroupForm"), "previous_group_id")
			},
		},
		{
			name: "EvsHeadChanged.push_id renumbered",
			want: "EvsHeadChanged.push_id is 9",
			mutate: func(fileProtos testFileProtos) {
				testPlantedField(t, testPlantedMessage(t, fileProtos, evs, "EvsHeadChanged"), "push_id").Number = proto.Int32(9)
			},
		},
		{
			name: "DmarcResult.result dropped",
			want: "DmarcResult.result is written and not declared",
			mutate: func(fileProtos testFileProtos) {
				dropField(testPlantedMessage(t, fileProtos, "protocol/mail.proto", "DmarcResult"), "result")
			},
		},
		{
			name: "a field added to a row in a file the old walk never read",
			want: "MemberRow.note is declared and not written",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, "protocol/bridge/auth.proto", "MemberRow")
				message.Field = append(message.Field, testNewField("note", 5, descriptorpb.FieldDescriptorProto_TYPE_STRING))
			},
		},
		{
			name: "a value added to GkmHintKind",
			want: "GkmHintKind.GKM_HINT_STRAY is declared and not written",
			mutate: func(fileProtos testFileProtos) {
				for _, enum := range fileProtos[gkm].EnumType {
					if enum.GetName() == "GkmHintKind" {
						enum.Value = append(enum.Value, &descriptorpb.EnumValueDescriptorProto{
							Name:   proto.String("GKM_HINT_STRAY"),
							Number: proto.Int32(6),
						})
					}
				}
			},
		},
		{
			name: "EvsDropPath.map_parts unpacked, which changes that field's encoding",
			want: "EvsDropPath.map_parts sets options",
			mutate: func(fileProtos testFileProtos) {
				field := testPlantedField(t, testPlantedMessage(t, fileProtos, evs, "EvsDropPath"), "map_parts")
				field.Options = &descriptorpb.FieldOptions{Packed: proto.Bool(false)}
			},
		},
		{
			name: "RecordHeader.tainted made optional",
			want: "RecordHeader.tainted is optional",
			mutate: func(fileProtos testFileProtos) {
				optional(testPlantedMessage(t, fileProtos, "protocol/record.proto", "RecordHeader"), "tainted")
			},
		},
		{
			name: "DirectoryCard.seq made optional",
			want: "DirectoryCard.seq is optional",
			mutate: func(fileProtos testFileProtos) {
				optional(testPlantedMessage(t, fileProtos, "protocol/directory.proto", "DirectoryCard"), "seq")
			},
		},
		{
			name: "renumbering the current field despite a planned owner decision 821 rename",
			want: "SidecarRow.identity_key_sha256 is 115, and its fence writes 16",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, "protocol/bridge/auth.proto", "SidecarRow")
				testPlantedField(t, message, "identity_key_sha256").Number = proto.Int32(115)
			},
		},
		{
			// SignedSocketTicket.mac is declared since sig-tickets, so its old line stands in for one left behind
			name:   "declaring a planned owner decision 821 field with its exception still listed",
			want:   "SignedSocketTicket.mac is declared and not written",
			mutate: func(fileProtos testFileProtos) {},
			owner821: []testOwner821Field{
				{"SignedSocketTicket", testFenceField{name: "mac", number: 4, typeName: "bytes"}, "", "sig-tickets"},
			},
		},
		{
			name: "renumbering a field of the session proof (sig-session-proof)",
			want: "SessionProof.exporter is 6, and its fence writes 5",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, "protocol/envelope.proto", "SessionProof")
				testPlantedField(t, message, "exporter").Number = proto.Int32(6)
			},
		},
		{
			name: "HelloResult without the session proof Hello carries",
			want: "HelloResult.session_proof is written and not declared",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, "protocol/envelope.proto", "HelloResult")
				message.Field = slices.DeleteFunc(message.Field, func(field *descriptorpb.FieldDescriptorProto) bool {
					return field.GetName() == "session_proof"
				})
			},
		},
		{
			name: "a transcript without its file links",
			want: "TranscriptBody.links is written and not declared",
			mutate: func(fileProtos testFileProtos) {
				dropField(testPlantedMessage(t, fileProtos, "protocol/record.proto", "TranscriptBody"), "links")
			},
		},
		{
			name: "a renumbered file id on the declared link",
			want: "FileLink.file_id is 15, and its fence writes 10",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, "protocol/record.proto", "FileLink")
				testPlantedField(t, message, "file_id").Number = proto.Int32(15)
			},
		},
		{
			name: "a message nested in SocketTicket",
			want: "SocketTicket nests message Stray",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, "protocol/socket.proto", "SocketTicket")
				message.NestedType = []*descriptorpb.DescriptorProto{{Name: proto.String("Stray")}}
			},
		},
		{
			name: "an enum nested in EvsPlace",
			want: "EvsPlace nests enum Stray",
			mutate: func(fileProtos testFileProtos) {
				testPlantedMessage(t, fileProtos, evs, "EvsPlace").EnumType = []*descriptorpb.EnumDescriptorProto{nestedEnum}
			},
		},
		{
			name: "fenced KeyDelivery moved out of gkm.proto",
			want: "KeyDelivery is in protocol/evs.proto, and its fence puts it in protocol/gkm.proto",
			mutate: func(fileProtos testFileProtos) {
				gkmFile, evsFile := fileProtos[gkm], fileProtos[evs]
				evsFile.MessageType = append(evsFile.MessageType, testPlantedMessage(t, fileProtos, gkm, "KeyDelivery"))
				gkmFile.MessageType = slices.DeleteFunc(gkmFile.MessageType, func(message *descriptorpb.DescriptorProto) bool {
					return message.GetName() == "KeyDelivery"
				})
				gkmFile.Dependency = append(gkmFile.Dependency, evs)
			},
		},
		{
			name: "a stray message in a file the old walk never read",
			want: "protocol/push.proto declares message Stray",
			mutate: func(fileProtos testFileProtos) {
				file := fileProtos["protocol/push.proto"]
				file.MessageType = append(file.MessageType, &descriptorpb.DescriptorProto{Name: proto.String("Stray")})
			},
		},
		{
			name: "a stray enum in a file the old walk never read",
			want: "protocol/types.proto declares enum Stray",
			mutate: func(fileProtos testFileProtos) {
				file := fileProtos["protocol/types.proto"]
				file.EnumType = append(file.EnumType, nestedEnum)
			},
		},
		{
			name: "a service",
			want: "protocol/stream.proto declares service Stray",
			mutate: func(fileProtos testFileProtos) {
				fileProtos["protocol/stream.proto"].Service = []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Stray")}}
			},
		},
		{
			name: "a file option",
			want: "protocol/tls.proto sets options",
			mutate: func(fileProtos testFileProtos) {
				fileProtos["protocol/tls.proto"].Options.JavaPackage = proto.String("stray")
			},
		},
		{
			name: "a message option",
			want: "SmtpProof sets options",
			mutate: func(fileProtos testFileProtos) {
				message := testPlantedMessage(t, fileProtos, "protocol/smtp.proto", "SmtpProof")
				message.Options = &descriptorpb.MessageOptions{Deprecated: proto.Bool(true)}
			},
		},
		{
			name: "an enum value option",
			want: "EvsPushFlag.EVS_PUSH_FORCE sets options",
			mutate: func(fileProtos testFileProtos) {
				for _, enum := range fileProtos[evs].EnumType {
					if enum.GetName() == "EvsPushFlag" {
						enum.Value[1].Options = &descriptorpb.EnumValueOptions{Deprecated: proto.Bool(true)}
					}
				}
			},
		},
	}
	fences := testReadFences(t)
	// The rebuild alone must differ in nothing, or every case below would pass for the wrong reason.
	control := testPlantedFiles(t, func(testFileProtos) {})
	if differences := testWireDifferences(fences, control); len(differences) != 0 {
		t.Fatalf("the unplanted copy differs: %v", differences)
	}
	// Both declarations shipped together. Put their old exceptions back on a private copy of the fences,
	// leaving the descriptors well formed and the real exception lists untouched.
	pending, findings := testSecondPassWireFences(fences, []testSecondPassField{
		{message: "TranscriptBody", future: testFenceField{name: "links", number: 5, typeName: "FileLink", repeated: true}, entry: "entry 9"},
	}, []testSecondPassMessage{
		{name: "FileLink", path: "protocol/record.proto", entry: "entry 9"},
	})
	if len(findings) != 0 {
		t.Fatalf("planting entry 9 exceptions: %v", findings)
	}
	differences := testWireDifferences(pending, control)
	for _, want := range []string{
		"TranscriptBody.links is declared and not written",
		"urnetwork.sidecar.FileLink is declared while its second-pass entry 9 is pending",
	} {
		if !testHasDifference(differences, want) {
			t.Errorf("entry 9 exceptions: wanted %q, found %v", want, differences)
		}
	}
	owner821 := testOwner821Fields
	defer func() { testOwner821Fields = owner821 }()
	for _, c := range cases {
		testOwner821Fields = owner821
		if c.owner821 != nil {
			testOwner821Fields = c.owner821
		}
		differences := testWireDifferences(fences, testPlantedFiles(t, c.mutate))
		testOwner821Fields = owner821
		if !testHasDifference(differences, c.want) {
			t.Errorf("%s: wanted %q, found %v", c.name, c.want, differences)
		}
	}
}

// The field lists the design writes for what it fences nowhere (§10.5, §10.14, §11.10), which a descriptor must keep
// name for name, its numbers following the order written. testUnfencedFence holds their types.
func TestWrittenFieldListsMatchTheirMessages(t *testing.T) {
	design := testReadDesign(t)
	cases := []struct {
		name   string
		list   string
		fields []string
		// the fields' numbers where they don't count from 1 without a gap
		numbers []protoreflect.FieldNumber
	}{
		{
			name:   "ReaderKey",
			list:   "purpose reader-key, {sidecar_id, xwing_public_key, not_after}",
			fields: []string{"sidecar_id", "xwing_public_key", "not_after"},
		},
		{
			name:   "GkmHint",
			list:   "GkmHint{group_id, kind, recipient}",
			fields: []string{"group_id", "kind", "recipient"},
			// 2 was an MLS group's epoch (owner decision 1598)
			numbers: []protoreflect.FieldNumber{1, 3, 4},
		},
		{
			name:   "EvsHeadChanged",
			list:   "EvsHeadChanged{ref_id, version, chain, push_id}",
			fields: []string{"ref_id", "version", "chain", "push_id"},
		},
	}
	for _, c := range cases {
		if !strings.Contains(string(design), c.list) {
			t.Errorf("the design no longer writes %q", c.list)
		}
		fields := testMessage(t, c.name).Fields()
		if fields.Len() != len(c.fields) {
			t.Errorf("%s has %d fields, and the design lists %d", c.name, fields.Len(), len(c.fields))
			continue
		}
		for i, want := range c.fields {
			number := protoreflect.FieldNumber(i + 1)
			if c.numbers != nil {
				number = c.numbers[i]
			}
			if field := fields.ByNumber(number); field == nil || string(field.Name()) != want {
				t.Errorf("%s's field %d should be %s, the order the design writes", c.name, number, want)
			}
		}
	}
}

// DESIGN-COMPUTE.md's fences, read and placed (CARCH-M11-04): each declaration in the file testComputeFencePlacements
// gives it, the placements naming nothing the fences do not write, and the three extensions joined to the fences they
// extend, their own fields and values marked.
func TestComputeFencesAreReadAndPlaced(t *testing.T) {
	fences := testReadFences(t)
	for name, placement := range testComputeFencePlacements {
		message, enum := fences.messages[name], fences.enums[name]
		switch {
		case message != nil:
			if message.path != placement.path || message.compute == placement.extends {
				t.Errorf("%s is in %s, compute %t; placed in %s, extending %t", name, message.path, message.compute, placement.path, placement.extends)
			}
		case enum != nil:
			if enum.path != placement.path || enum.compute == placement.extends {
				t.Errorf("%s is in %s, compute %t; placed in %s, extending %t", name, enum.path, enum.compute, placement.path, placement.extends)
			}
		default:
			t.Errorf("testComputeFencePlacements places %s, which no fence writes", name)
		}
	}
	extensionNumbers := func(name string) []int32 {
		numbers := []int32{}
		for _, field := range fences.messages[name].fields {
			if field.extension {
				numbers = append(numbers, field.number)
			}
		}
		return testSorted(numbers)
	}
	if got := extensionNumbers("ModelCallBody"); !slices.Equal(got, []int32{11, 12, 13, 14, 15, 16, 17}) {
		t.Errorf("ModelCallBody's extension fields are %v", got)
	}
	if got := extensionNumbers("ApprovalDecision"); !slices.Equal(got, []int32{15, 16}) {
		t.Errorf("ApprovalDecision's extension fields are %v", got)
	}
	channels := fences.enums["ApprovalChannel"]
	if channels.values["APPROVAL_CHANNEL_AUTO"] != 4 || !channels.extensionValues["APPROVAL_CHANNEL_AUTO"] || channels.extensionValues["APPROVAL_CHANNEL_HARNESS"] {
		t.Errorf("ApprovalChannel: %v, extending %v", channels.values, channels.extensionValues)
	}
	if header := fences.messages["ComputeInferHeader"]; len(header.fields) != 9 || header.path != "protocol/infer.proto" {
		t.Errorf("ComputeInferHeader: %+v", header)
	}
}

// What a compute fence writes and no file declares is unbuilt, never a difference: a compute-only message, and a field a
// fence adds to a declared message; the same field without its mark is a difference, so the mark is what spares it.
func TestComputeFencesUnbuiltAreNoMismatch(t *testing.T) {
	plant := func(extension bool) *testFences {
		fences := testReadFences(t)
		fences.messages["PlantedCompute"] = &testFenceMessage{
			path: "protocol/types.proto", compute: true,
			fields: []testFenceField{{name: "planted", number: 1, typeName: "uint32"}},
		}
		readerKey := fences.messages["ReaderKey"]
		readerKey.fields = append(readerKey.fields, testFenceField{name: "planted_extension", number: 99, typeName: "bytes", extension: extension})
		return fences
	}
	differences, computeDifferences, unbuilt := testWireReport(plant(true), protoregistry.GlobalFiles)
	if len(differences) != 0 {
		t.Errorf("differences: %v", differences)
	}
	// the tree's own compute differences, which the draft allows, are no concern here: only the planted ones
	for _, want := range []string{"PlantedCompute", "planted_extension"} {
		if testHasDifference(computeDifferences, want) {
			t.Errorf("%s is a compute difference: %v", want, computeDifferences)
		}
	}
	for _, want := range []string{"message PlantedCompute", "ReaderKey.planted_extension"} {
		if !slices.Contains(unbuilt, want) {
			t.Errorf("%s is not unbuilt: %v", want, unbuilt)
		}
	}
	differences, _, _ = testWireReport(plant(false), protoregistry.GlobalFiles)
	if !testHasDifference(differences, "ReaderKey.planted_extension is written and not declared") {
		t.Errorf("an unmarked field passed: %v", differences)
	}
}

// A descriptor type for a fence's scalar type name.
func testScalarFieldType(t testing.TB, typeName string) descriptorpb.FieldDescriptorProto_Type {
	types := map[string]descriptorpb.FieldDescriptorProto_Type{
		"bool": descriptorpb.FieldDescriptorProto_TYPE_BOOL, "bytes": descriptorpb.FieldDescriptorProto_TYPE_BYTES,
		"string": descriptorpb.FieldDescriptorProto_TYPE_STRING, "uint32": descriptorpb.FieldDescriptorProto_TYPE_UINT32,
		"uint64": descriptorpb.FieldDescriptorProto_TYPE_UINT64, "int64": descriptorpb.FieldDescriptorProto_TYPE_INT64,
		"int32": descriptorpb.FieldDescriptorProto_TYPE_INT32,
	}
	fieldType, ok := types[typeName]
	if !ok {
		t.Fatalf("no scalar type %s", typeName)
	}
	return fieldType
}

// Once a file declares a compute message as its fence writes it, it is compared whole: built as written it differs in
// nothing and is no longer unbuilt, and a planted number change in the copy is found, for a compute-only message and
// for an extension's field alike, as a compute difference, which the draft reports and the fold's mode fails
// (S-GOV-8), and never as one of the differences that fail whatever the mode. The copy declares what the real files do
// not yet, and changes what they do.
func TestComputeFenceCatchesAPlantedNumberChange(t *testing.T) {
	fences := testReadFences(t)
	header := fences.messages["ComputeInferHeader"]
	route := slices.IndexFunc(fences.messages["ModelCallBody"].fields, func(field testFenceField) bool { return field.name == "route" })
	if route < 0 {
		t.Fatal("ModelCallBody's fences write no route")
	}
	routeField := fences.messages["ModelCallBody"].fields[route]
	plant := func(headerModelNumber int32, routeNumber int32) *protoregistry.Files {
		return testPlantedFiles(t, func(fileProtos testFileProtos) {
			var message *descriptorpb.DescriptorProto
			if file := fileProtos[header.path]; file != nil {
				// infer.proto stands with the catalog's messages (INFER-M12-01) before the header joins it (INFER-M15-02)
				index := slices.IndexFunc(file.GetMessageType(), func(declared *descriptorpb.DescriptorProto) bool {
					return declared.GetName() == "ComputeInferHeader"
				})
				if index < 0 {
					message = &descriptorpb.DescriptorProto{Name: proto.String("ComputeInferHeader")}
					file.MessageType = append(file.MessageType, message)
				} else {
					message = file.GetMessageType()[index]
				}
			} else {
				message = &descriptorpb.DescriptorProto{Name: proto.String("ComputeInferHeader")}
				// as protoc registers a file of this package, go_package and all
				options := proto.Clone(fileProtos["protocol/types.proto"].GetOptions()).(*descriptorpb.FileOptions)
				fileProtos[header.path] = &descriptorpb.FileDescriptorProto{
					Name: proto.String(header.path), Package: proto.String(testProtoPackage), Syntax: proto.String("proto3"),
					Options: options, MessageType: []*descriptorpb.DescriptorProto{message},
				}
			}
			message.Field = nil
			for _, field := range header.fields {
				number := field.number
				if field.name == "model" {
					number = headerModelNumber
				}
				message.Field = append(message.Field, testNewField(field.name, number, testScalarFieldType(t, field.typeName)))
			}
			modelCall := testPlantedMessage(t, fileProtos, "protocol/record.proto", "ModelCallBody")
			modelCall.Field = slices.DeleteFunc(modelCall.Field, func(field *descriptorpb.FieldDescriptorProto) bool {
				return field.GetName() == routeField.name
			})
			modelCall.Field = append(modelCall.Field, testNewField(routeField.name, routeNumber, testScalarFieldType(t, routeField.typeName)))
		})
	}

	differences, computeDifferences, unbuilt := testWireReport(fences, plant(2, routeField.number))
	for _, difference := range slices.Concat(differences, computeDifferences) {
		if strings.Contains(difference, "ComputeInferHeader") || strings.Contains(difference, "ModelCallBody.route") {
			t.Errorf("declared as written, and still: %s", difference)
		}
	}
	if slices.Contains(unbuilt, "message ComputeInferHeader") || slices.Contains(unbuilt, "ModelCallBody.route") {
		t.Errorf("declared, and still unbuilt: %v", unbuilt)
	}

	differences, computeDifferences, _ = testWireReport(fences, plant(19, 22))
	for _, want := range []string{"ComputeInferHeader.model is 19, and its fence writes 2", "ModelCallBody.route is 22, and its fence writes 12"} {
		if !testHasDifference(computeDifferences, want) || testHasDifference(differences, want) {
			t.Errorf("wanted %q a compute difference alone, found %v and %v", want, computeDifferences, differences)
		}
	}
}

// The join's own checks, on fences planted for it: what it cannot join is a finding, never a quiet second copy.
func TestComputeFenceJoinRefusesWhatItCannotJoin(t *testing.T) {
	base := func() *testFences {
		return &testFences{
			messages: map[string]*testFenceMessage{
				"Kept": {path: "protocol/record.proto", fields: []testFenceField{{name: "kept", number: 1, typeName: "uint32"}}, reservedNumbers: []int32{9}},
			},
			enums: map[string]*testFenceEnum{
				"KeptEnum": {path: "protocol/record.proto", values: map[string]int32{"KEPT_NONE": 0}},
			},
		}
	}
	extending := map[string]testComputeFencePlacement{
		"Kept": {path: "protocol/record.proto", extends: true}, "KeptEnum": {path: "protocol/record.proto", extends: true},
		"Missing": {path: "protocol/record.proto", extends: true},
	}
	writing := map[string]testComputeFencePlacement{"Kept": {path: "protocol/record.proto"}, "Fresh": {path: "protocol/infer.proto"}}
	cases := []struct {
		name       string
		compute    *testFences
		placements map[string]testComputeFencePlacement
		findings   int
	}{
		{
			name: "a message written twice",
			compute: &testFences{enums: map[string]*testFenceEnum{}, messages: map[string]*testFenceMessage{
				"Kept": {path: "protocol/record.proto", fields: []testFenceField{{name: "added", number: 2, typeName: "uint32"}}},
			}},
			placements: writing, findings: 1,
		},
		{
			name: "an extension of nothing",
			compute: &testFences{enums: map[string]*testFenceEnum{}, messages: map[string]*testFenceMessage{
				"Missing": {path: "protocol/record.proto", fields: []testFenceField{{name: "added", number: 2, typeName: "uint32"}}},
			}},
			placements: extending, findings: 1,
		},
		{
			name: "an extension elsewhere",
			compute: &testFences{enums: map[string]*testFenceEnum{}, messages: map[string]*testFenceMessage{
				"Kept": {path: "protocol/infer.proto", fields: []testFenceField{{name: "added", number: 2, typeName: "uint32"}}},
			}},
			placements: extending, findings: 1,
		},
		{
			name: "an extension's name, number and reserved number taken, beside one that joins",
			compute: &testFences{enums: map[string]*testFenceEnum{}, messages: map[string]*testFenceMessage{
				"Kept": {path: "protocol/record.proto", fields: []testFenceField{
					{name: "kept", number: 2, typeName: "uint32"}, {name: "again", number: 1, typeName: "uint32"},
					{name: "reserved", number: 9, typeName: "uint32"}, {name: "added", number: 3, typeName: "uint32"},
				}},
			}},
			placements: extending, findings: 3,
		},
		{
			name: "an enum extension's value taken, beside one that joins",
			compute: &testFences{messages: map[string]*testFenceMessage{}, enums: map[string]*testFenceEnum{
				"KeptEnum": {path: "protocol/record.proto", values: map[string]int32{"KEPT_NONE": 0, "KEPT_AGAIN": 0, "KEPT_ADDED": 1}},
			}},
			placements: extending, findings: 2,
		},
	}
	for _, c := range cases {
		if findings := testJoinComputeFences(base(), c.compute, c.placements); len(findings) != c.findings {
			t.Errorf("%s: %d findings, want %d: %v", c.name, len(findings), c.findings, findings)
		}
	}
	// what joins: a fresh message whole, marked compute; an extension's free field and value, marked
	fences := base()
	compute := &testFences{
		messages: map[string]*testFenceMessage{
			"Fresh": {path: "protocol/infer.proto", fields: []testFenceField{{name: "fresh", number: 1, typeName: "uint32"}}},
			"Kept":  {path: "protocol/record.proto", fields: []testFenceField{{name: "added", number: 3, typeName: "uint32"}}},
		},
		enums: map[string]*testFenceEnum{"KeptEnum": {path: "protocol/record.proto", values: map[string]int32{"KEPT_ADDED": 1}}},
	}
	placements := map[string]testComputeFencePlacement{
		"Fresh": {path: "protocol/infer.proto"}, "Kept": {path: "protocol/record.proto", extends: true},
		"KeptEnum": {path: "protocol/record.proto", extends: true},
	}
	if findings := testJoinComputeFences(fences, compute, placements); len(findings) != 0 {
		t.Fatalf("findings: %v", findings)
	}
	kept := fences.messages["Kept"]
	if !fences.messages["Fresh"].compute || kept.compute || len(kept.fields) != 2 || !kept.fields[1].extension || kept.fields[0].extension {
		t.Errorf("joined %+v and %+v", fences.messages["Fresh"], kept)
	}
	if enum := fences.enums["KeptEnum"]; enum.values["KEPT_ADDED"] != 1 || !enum.extensionValues["KEPT_ADDED"] || enum.extensionValues["KEPT_NONE"] {
		t.Errorf("joined %+v", enum)
	}
}
