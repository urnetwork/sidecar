// The rules SPEC.md states and the tests that try to break each: sections 1 and 8, row by row, by the level a
// test works at. TestEveryRuleHasItsTests holds this table to SPEC.md and to the tests' names, so a rule or a
// test that is added, renamed or taken out shows there. mutate -rules writes it with what a run measured.

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// One rule and the tests that try to break it.
type rule struct {
	// The section of SPEC.md that states it, and its words there: a part of section 1's text, or the start of a
	// case of section 8's table.
	section string
	text    string
	// Tests over the plain relation, the prover's own check and the circuits' reference.
	relation []string
	// Tests over a circuit: the F2 part circuits, or a compiled one on gnark's solver while Groth16 stays.
	circuit []string
	// Tests that make a real proof, or verify one.
	proof []string
	// Tests through the edge's gate.
	edge []string
	// Why a level has no test, where none can.
	note string
}

const noteEdgeAlone = "the edge decides it from public values and its own state, before any proof"

var rules = []*rule{
	{
		section: "1", text: "at most one transaction",
		relation: []string{"TestZ4RefusesAPipelinedSecondTransaction", "TestZ6RefusesABdatEndThatIsNotQuit", "TestZ6RefusesEverySmuggledDataEnd"},
		circuit:  []string{"TestRecordCircuitAgreesWithTheRelation", "TestMessageCircuitChecksTheBdatEnd", "TestMessageCircuitChecksDataFraming"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestFs31MaliciousSender", "TestFs31BdatBodyRecords", "TestE3ForwardsNothingAfterTheFinalQuit", "FuzzSmtpTranscript"},
	},
	{
		section: "1", text: "an envelope sender in the network's envelope domain",
		relation: []string{"TestZ4RefusesEveryWrongCommand", "TestCustomDomainEnvelopeIsProvenAtTheEdgesEnvelopeDomain"},
		circuit:  []string{"TestRecordCircuitAgreesWithTheRelation", "TestEnvelopeCircuitChecksTheEnvelope", "TestMutatedWitnessZ4"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
	},
	{
		section: "1", text: "exactly `recipient_count` recipients, all at `recipient_domain`",
		relation: []string{"TestZ4RefusesEveryWrongCommand", "TestZ4RefusesAWrongRecipientCount", "TestZ4RefusesAnEnvelopeWithNoRecipient"},
		circuit:  []string{"TestRecordCircuitAgreesWithTheRelation", "TestEnvelopeCircuitChecksTheEnvelope", "TestPartCircuitChecksALocalPartsOctets", "TestEnvelopeCircuitAcceptsOneTenAndElevenRecipients"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestGateStep8HoldsRolesKindsAndK", "TestAHugeDeclaredRecipientCountCostsNothing", "TestRecordTemplatesHoldALocalPartOfOneToSixtyFourOctets"},
	},
	{
		section: "1", text: "exactly `message_byte_count` octets",
		relation: []string{"TestZ6RefusesAHeaderBlockPastTheDeclaredCount", "TestZ4RefusesEveryWrongCommand"},
		circuit:  []string{"TestRecordCircuitChecksTheChunkCount"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestGateStep10HoldsLengths", "TestE3CutsABodyPastOctetN", "TestE3CutsAChunkOneOctetPastNAndPassesOneThatEndsAtN", "TestE3CutsAChunkShortOfOctetNAtQuit", "TestE3RefusesDataOctetsPastTheDeclaredCount"},
	},
	{
		section: "1", text: "a From in `header_from_domain`",
		relation: []string{"TestZ5RefusesEverySmuggledHeader", "TestCustomDomainHeaderBlockSatisfiesZ5UnderItsOwnDomain", "FuzzCheckHeaderBlock"},
		circuit:  []string{"TestMessageCircuitAgreesWithTheRelationOnHeaders", "TestMessageCircuitRefusesAnyPositionsForAHostileFrom", "TestHeaderCircuitAgreesWithTheRelation"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestHeaderCircuitTheGateAndTheCheckerRefuseAlike", "TestFs31MaliciousSender"},
	},
	{
		section: "1", text: "the declared Message-ID",
		relation: []string{"TestZ5RefusesEverySmuggledHeader"},
		circuit:  []string{"TestMessageCircuitAgreesWithTheRelationOnHeaders", "TestHeaderCircuitAgreesWithTheRelation", "TestHeaderRecordCircuitsAgreeWithTheRelationAcrossABoundary"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestHeaderCircuitTheGateAndTheCheckerRefuseAlike"},
	},
	{
		section: "1", text: "the issued X-UR-Ref and Feedback-ID",
		relation: []string{"TestZ5RefusesEverySmuggledHeader"},
		circuit:  []string{"TestMessageCircuitAgreesWithTheRelationOnHeaders", "TestHeaderCircuitAgreesWithTheRelation", "TestMutatedWitnessZ5"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestHeaderCircuitTheGateAndTheCheckerRefuseAlike", "TestVerifierRefusesAPreambleATemplateCouldCarryMoreThan"},
	},
	{
		section: "1", text: "a DKIM-Signature with the declared `d=` and `s=` covering them",
		relation: []string{"TestZ5RefusesEverySmuggledHeader"},
		circuit:  []string{"TestMessageCircuitAgreesWithTheRelationOnHeaders", "TestHeaderCircuitAgreesWithTheRelation"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestHeaderCircuitTheGateAndTheCheckerRefuseAlike"},
	},
	{
		section: "1", text: "The edge resolves and dials the MX for `recipient_domain` itself (E2)",
		edge: []string{"TestE2RefusesABadServerSignature", "TestE2RefusesABadServerFinished", "TestE2RefusesABadServerKeyExchangeIn12", "TestE2RefusesAnSHTSThatDoesNotOpenTheFlight", "TestE2RefusesASha1SignatureThatVerifies", "TestMutatedWitnessE1", "TestMutatedWitnessE2", "FuzzEdgeHandshake"},
		note: noteEdgeAlone + "; which MX the edge dials is server's to test",
	},
	{
		section: "1", text: "the edge learns nothing about the keys, the plaintext",
		relation: []string{"TestCommitBlindsAreFresh"},
		proof:    []string{"TestVerifySetupRefusesWhatIsNotTheCeremony"},
		edge:     []string{"TestE2DoesNotKeepTheSecret", "TestHooksSeeWhatTheEdgeHolds", "TestHooksSeeEveryCommitBlind", "TestReplyCutsFallAtRepliesEnds", "TestHeaderSplitCutsByLengthAlone", "TestEnvelopeGroupsAreAFunctionOfPublicValues"},
	},
	{
		section: "8", text: "Key substitution: one ciphertext",
		relation: []string{"TestZ1RefusesKeySubstitution", "TestZ1RefusesASubstitutedIv", "TestZ1RefusesASubstitutedServerKey", "TestZ1RefusesAnUnrelatedSecret", "TestZ1BindsTheHandshakeInputs", "TestZ2RefusesAClaimedPlaintextTheCiphertextDoesNotHold"},
		circuit:  []string{"TestZ1CircuitDerivesARealConnectionsKeys", "TestZ1CircuitIn12DerivesARealConnectionsKeys", "TestZ1CircuitIn12CoversEveryTailLength", "TestZ1CircuitRefusesTheKeyThatOpensARecordBenignly", "TestMutatedWitnessZ1", "TestMutatedWitnessZ2"},
		proof:    []string{"TestGroth16ProofOfARealEhlo", "TestGroth16RefusesEachPublicInputOneBitOff", "TestEveryPublicInputCountsUnderRealProofs", "TestMutatedWitnessesFailUnderRealProofs"},
		edge:     []string{"TestFs31MaliciousSender"},
	},
	{
		section: "8", text: "Key substitution between parts",
		circuit: []string{"TestKeyPartBindsBothDirections", "TestLaterPartOpensTheKeyPartsCommitment", "TestMutatedWitnessZ1"},
		proof:   []string{"TestMutatedWitnessesFailUnderRealProofs"},
		edge:    []string{"TestGateSuppliesTheKeyCommitment", "TestGateStep4HoldsTheKeyPartToEhloAndCToItAlone", "TestFs31PartsBoundToOneKeyPart"},
	},
	{
		section: "8", text: "Record splits",
		relation: []string{"TestZ3RefusesAnotherInnerType", "TestZ3RefusesAnotherOuterTypeIn12", "TestZ4RefusesEveryWrongCommand"},
		circuit:  []string{"TestRecordCircuitAgreesWithTheRelation", "TestPartCircuitRefusesWhatTheRelationRefuses", "TestMutatedWitnessZ3", "TestMutatedWitnessZ4"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestFs31MaliciousSender", "TestGateStep8HoldsRolesKindsAndK", "TestE1RefusesATwoRecordClientFlight"},
	},
	{
		section: "8", text: "Replayed server replies",
		relation: []string{"TestZ2BindsTheSequenceNumberIn13", "TestZ2RefusesAClaimedServerPlaintext"},
		circuit:  []string{"TestEnvelopeCircuitRefusesAReplayAndAPaddedRecord", "TestReplyCircuitRefusesWhatOnlyTheRecordsBreak"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestGateStep6HoldsTheServerRange", "TestE3RefusesAServerRecordCountThatFalls", "TestFs31MaliciousSender"},
	},
	{
		section: "8", text: "A pipelined second transaction",
		relation: []string{"TestZ4RefusesAPipelinedSecondTransaction"},
		circuit:  []string{"TestRecordCircuitAgreesWithTheRelation"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestE3HoldsAClientRecordUntilAPartCoversIt", "TestE3ForwardsNothingAfterTheFinalQuit", "TestGateStep5HoldsTheClientRange", "TestFs31MaliciousSender", "FuzzEdgeRecordOrder"},
	},
	{
		section: "8", text: "A declared value that carries a command",
		relation: []string{"TestZ4RefusesAnEnvelopeWithNoRecipient"},
		edge:     []string{"TestVerifierRefusesAPreambleATemplateCouldCarryMoreThan", "TestSendStopsOnABadPreambleBeforeAnyEffect"},
		note:     noteEdgeAlone,
	},
	{
		section: "8", text: "A part's records stood on one number",
		edge: []string{"TestE3RefusesBdatRecordsThatShareASequenceNumber", "TestGateStep5HoldsTheClientRange", "TestGateStep6HoldsTheServerRange"},
		note: noteEdgeAlone,
	},
	{
		section: "8", text: "Smuggled headers, a second From",
		relation: []string{"TestZ5RefusesEverySmuggledHeader", "FuzzCheckHeaderBlock"},
		circuit:  []string{"TestMessageCircuitAgreesWithTheRelationOnHeaders", "TestHeaderCircuitAgreesWithTheRelation", "TestHeaderCircuitAgreesWithTheRelationInDataMode", "TestMessageCircuitRefusesAnyPositionsForAHostileFrom", "TestMutatedWitnessZ5"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestHeaderCircuitTheGateAndTheCheckerRefuseAlike", "TestFs31MaliciousSender"},
	},
	{
		section: "8", text: "A header field name, or the fixed signature's prefix, split across two records",
		relation: []string{"TestHeaderRecordScanAgreesWithTheSinglePassAtEveryCut", "TestHeaderRecordScanRefusesALiteralAcrossABoundary", "TestHeaderRecordScanRefusesASingleFieldContinuedAcrossTheBoundary", "TestHeaderRecordScanRefusesAFinalCrlfCrlfCut", "TestCheckerAgreesOnTheHeaderCarryAtEveryCut", "TestCheckerAgreesOnASingleFieldEndingTheFirstRecord"},
		circuit:  []string{"TestHeaderRecordCircuitsAgreeWithTheRelationAcrossABoundary"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestFs31PartsBoundToOneKeyPart", "TestHeaderCutsTheEdgeRefuses"},
	},
	{
		section: "8", text: "A header or body record scanned from a forged state",
		circuit: []string{"TestMutatedWitnessZ5", "TestMutatedWitnessZ6"},
		proof:   []string{"TestMutatedWitnessesFailUnderRealProofs"},
		edge:    []string{"TestGateSuppliesTheCarry", "TestGateStep11HoldsTheCarry", "TestFs31PartsBoundToOneKeyPart"},
	},
	{
		section: "8", text: "A BULK message whose one-click field",
		relation: []string{"TestZ5RequiresUnsubscribeOnBulk"},
		circuit:  []string{"TestHeaderCircuitAgreesWithTheRelation"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestHeaderCircuitTheGateAndTheCheckerRefuseAlike"},
	},
	{
		section: "8", text: "An early or bare-LF DATA end",
		relation: []string{"TestZ6RefusesEverySmuggledDataEnd", "TestZ6RefusesABadEndOfData", "TestBodyRecordScanAgreesWithTheSinglePassAtEveryCut", "TestBodyRecordScanCarriesTheDotRuleAcrossABoundary", "TestCheckerAgreesOnTheBodyCarryAtEveryCut"},
		circuit:  []string{"TestMessageCircuitChecksDataFraming", "TestMutatedWitnessZ6"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestFs31MaliciousSender"},
	},
	{
		section: "8", text: "No CHUNKING; CHUNKING only before TLS",
		relation: []string{"TestZ9RefusesBdatToAnMxWithoutChunking", "TestZ9ReadsTheKeywordInsideOneRecord"},
		circuit:  []string{"TestEnvelopeCircuitAgreesWithTheRelationOnReplies", "TestEnvelopeCircuitAgreesWithTheRelationOnSplitReplies", "TestEnvelopeCircuitFindsNoKeywordInsideATicket", "TestReplyCircuitFindsNoChunkingOfferedOnlyBeforeTls", "TestMutatedWitnessZ9"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestFs31MaliciousSender", "TestFs31ScriptedMxs"},
	},
	{
		section: "8", text: "No PIPELINING",
		edge: []string{"TestFs31ScriptedMxs", "TestSendWithoutPipeliningPacesEachCommand"},
		note: "an honest MX's limit, which breaks no rule: the send must still pass",
	},
	{
		section: "8", text: "A refused MAIL or RCPT, mixed recipients",
		relation: []string{"TestZ8RefusesEveryReplyTheFlowCannotTreatAsAccepted"},
		circuit:  []string{"TestMessageCircuitChecksTheReplies", "TestReplyCircuitAgreesWithTheRelation", "TestMutatedWitnessZ8"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestFs31ScriptedMxs", "TestFs31MaliciousSender", "TestRefusedMailEndsBeforeAnyMessageOctet", "TestMixedRecipientsEndBeforeAnyMessageOctet"},
	},
	{
		section: "8", text: "A reply count the records do not hold",
		relation: []string{"TestZ8RefusesEveryReplyTheFlowCannotTreatAsAccepted"},
		circuit:  []string{"TestReplyFlagsHoldTheCountAndTheRules", "TestMessageCircuitChecksTheReplies", "TestMutatedWitnessZ8"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestGateStep9CountsReplies", "TestFs31PartsBoundToOneKeyPart"},
	},
	{
		section: "8", text: "A message record before the envelope's replies are proven",
		edge: []string{"TestGateStep9CountsReplies", "TestGateCountsRepliesBeforeTheMessage", "TestGateHoldsMessageRecordsBehindALateRecord", "TestMutatedWitnessE3", "TestFs31PartsBoundToOneKeyPart"},
		note: noteEdgeAlone,
	},
	{
		section: "8", text: "No 354",
		relation: []string{"TestZ8RequiresThe354"},
		circuit:  []string{"TestMessageCircuitRequiresThe354", "TestReplyCircuitAgreesWithTheRelation"},
		proof:    []string{"TestForgedMessagesFailUnderRealProofs"},
		edge:     []string{"TestFs31ScriptedMxs", "TestRefusedDataEndsBeforeAnyMessageOctet"},
	},
	{
		section: "8", text: "A late NewSessionTicket",
		relation: []string{"TestZ7SkipsATicket", "TestZ7RefusesAServerKeyUpdate", "TestZ7RefusesAnAlert"},
		circuit:  []string{"TestEnvelopeCircuitChecksRecordKinds", "TestReplyCircuitAgreesWithTheRelation", "TestMutatedWitnessZ7"},
		proof:    []string{"TestMutatedWitnessesFailUnderRealProofs"},
		edge:     []string{"TestE3HoldsAMessageRecordBehindAnUncoveredServerRecord", "TestAPartThatOpensNoRecordCoversALateTicketAndNoReply", "TestFs31ScriptedMxs"},
	},
	{
		section: "8", text: "Two parts verified against one state",
		edge: []string{"TestGateRefusesASecondPartThatVerifiedBesideTheFirst", "TestE3APartVerifiedBesideAnotherCannotReplaceIt", "TestE3AResendBesideItsOriginalEndsTheConnection"},
		note: noteEdgeAlone,
	},
	{
		section: "8", text: "A verified part sent again, changed",
		edge: []string{"TestGateStep3PassesAnExactResendAndRefusesAnyOther", "TestE3RefusesAReprovenPartThatChangesItsRecords", "TestE3ResendingAPartIsIdempotent"},
		note: noteEdgeAlone,
	},
	{
		section: "8", text: "A second transaction in the alleged BDAT body",
		relation: []string{"TestZ9RefusesBdatToAnMxWithoutChunking"},
		circuit:  []string{"TestRecordCircuitChecksTheChunkCount", "TestMutatedWitnessZ9"},
		proof:    []string{"TestMutatedWitnessesFailUnderRealProofs"},
		edge:     []string{"TestE3CutsABodyPastOctetN", "TestE3CutsAChunkOneOctetPastNAndPassesOneThatEndsAtN", "TestE3CutsAChunkShortOfOctetNAtQuit", "TestFs31MaliciousSender"},
	},
	{
		section: "8", text: "Padded or KeyUpdate BDAT body records",
		edge: []string{"TestFs31BdatBodyRecords", "TestBdatBodyRecordsPaddedPastQuitSmuggleNothing", "TestBdatBodyRecordsPaddedShortOfQuitLeaveTheMxFiveOctets", "TestBdatBodyWithAKeyUpdateSmugglesNothing"},
		note: "a BDAT body streams unopened, so no part proves these records",
	},
}

// What a test file is about. A changed circuit keeps the statement, so the first two must pass as they are; a
// changed proof system keeps the first alone. The third is written again with the circuits, by
// SMTPPROOF_WRITE_VECTORS and its like or by hand from the measured sizes.
const (
	aboutStatement = "the statement and the edge"
	aboutCircuit   = "the circuits against the relation"
	aboutNumbers   = "sizes, digests and vectors of these circuits"
	aboutNewProof  = "the new proof: its circuits, its prover and its check"
	aboutGroth16   = "Groth16: keys, transcripts, loading and timing"
)

var testFiles = map[string]string{
	"adversary_test.go": aboutStatement, "assemble_relation_test.go": aboutStatement, "checker_agreement_test.go": aboutStatement,
	"commit_test.go": aboutStatement, "custom_domain_relation_test.go": aboutStatement, "edge_fuzz_test.go": aboutStatement,
	"edge_gate_test.go": aboutStatement, "edge_handshake_test.go": aboutStatement, "edge_test.go": aboutStatement,
	"fs31_engine_test.go": aboutStatement, "fs31_guard_test.go": aboutStatement, "fs31_test.go": aboutStatement, "fuzz_test.go": aboutStatement,
	"mutate_circuit_test.go": aboutStatement, "mutate_edge_test.go": aboutStatement, "mutate_test.go": aboutStatement,
	"mx_fixture_test.go": aboutStatement, "part_bdat_test.go": aboutStatement, "part_data_test.go": aboutStatement,
	"probe_test.go": aboutStatement, "prover_mail_records_test.go": aboutStatement, "prover_plan_test.go": aboutStatement,
	"relation_test.go": aboutStatement, "session_test.go": aboutStatement, "settings_test.go": aboutStatement,
	"testhook_enabled_test.go": aboutStatement, "testhook_test.go": aboutStatement, "tls_client_test.go": aboutStatement,
	"tls_fuzz_test.go": aboutStatement, "tls_vectors_test.go": aboutStatement, "honest_mail_test.go": aboutStatement,
	// what the attacks ask holds for any proof system; the harness holds Groth16's and the new proof's bindings
	"forged_proof_test.go": aboutStatement, "real_proof_export_test.go": aboutGroth16, "throwaway_keys_test.go": aboutGroth16,
	"measure_shape_test.go": aboutGroth16, "fs31_rows_test.go": aboutStatement,

	"backend_test.go": aboutCircuit, "private_wires_test.go": aboutCircuit, "circuit_agreement_test.go": aboutCircuit, "circuit_commit_test.go": aboutCircuit,
	"circuit_headers_test.go": aboutCircuit, "circuit_records_test.go": aboutCircuit, "circuit_replies_test.go": aboutCircuit,
	"circuit_scan_test.go": aboutCircuit, "circuit_test.go": aboutCircuit, "circuit_vectors_test.go": aboutCircuit,

	"circuit_sizes_test.go": aboutNumbers, "spec_test.go": aboutNumbers,

	"part_backend_test.go": aboutGroth16, "prover_load_test.go": aboutGroth16, "prover_measure_test.go": aboutGroth16,
	"part_check_test.go": aboutNewProof, "part_circuit_test.go": aboutNewProof, "part_vole_test.go": aboutNewProof,
	"prover_f2_send_test.go": aboutNewProof, "prover_f2_test.go": aboutNewProof, "measure_vole_test.go": aboutNewProof,
	"part_reference_test.go": aboutNumbers, "main_test.go": aboutStatement, "send_world_test.go": aboutStatement,

	"setup_cache_test.go": aboutGroth16, "setup_fetch_test.go": aboutGroth16, "setup_test.go": aboutGroth16,
}

// Tests that are about something else than the rest of their file.
var testExceptions = map[string]string{
	"TestGroth16ProofOfARealEhlo": aboutGroth16, "TestDecodeProofRefusesWhatGnarkWouldAllocateFor": aboutGroth16,
	"TestVerifiedSetupGivesKeysThatProve": aboutGroth16, "TestVerifySetupRefusesWhatIsNotTheCeremony": aboutGroth16,
	"TestSetupRefusesACircuitWithACommitment": aboutGroth16, "TestCircuitsUseNoCommitments": aboutGroth16,
	"TestMeasureShapes": aboutGroth16, "TestMeasureWholeSend": aboutGroth16, "TestMeasureProveOnly": aboutGroth16,
	"TestNewProverAndVerifierRefuseEveryPartUntilKeysLoad":    aboutGroth16,
	"TestVerifierRefusesAPreambleATemplateCouldCarryMoreThan": aboutStatement,
	"TestProductionShapesHoldTheSpeedGatesSends":              aboutNumbers, "TestProductionShapesHoldAnEhloReplyWrittenALinePerRecord": aboutNumbers,
	"TestHeaderScanCostIsSpecMds": aboutNumbers, "TestRecordPoolCostIsSpecMds": aboutNumbers, "TestReplyScanCostIsSpecMds": aboutNumbers,
	"TestSpecMdNamesEveryProductionShape": aboutNumbers, "TestCompressGadgetMatchesTheReferenceAndItsBudget": aboutNumbers,
	"TestProofSettingsHoldTheElevenShapes": aboutNumbers, "TestEveryPublicWireIsConstrained": aboutCircuit,
	"TestSpecNamesEveryCheck": aboutStatement, "TestSpecHeaderRecordsOutlastEveryLiteral": aboutStatement,
}

var testFunction = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(`)

// Each test of the module's root package, by its file.
func testsOf(module string) (map[string]string, error) {
	paths, err := filepath.Glob(filepath.Join(module, "*_test.go"))
	if err != nil {
		return nil, err
	}
	tests := map[string]string{}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		for _, found := range testFunction.FindAllStringSubmatch(string(content), -1) {
			tests[found[1]] = filepath.Base(path)
		}
	}
	return tests, nil
}

func aboutTest(name string, file string) string {
	if about, ok := testExceptions[name]; ok {
		return about
	}
	return testFiles[file]
}

// SPEC.md's section n, from its heading to the next.
func specSection(spec string, number string) string {
	_, after, found := strings.Cut(spec, "\n## "+number+". ")
	if !found {
		return ""
	}
	section, _, _ := strings.Cut(after, "\n## ")
	return section
}

// The first column of section 8's table of cases.
func specCases(spec string) []string {
	_, table, _ := strings.Cut(specSection(spec, "8"), "| Case | Stopped by |\n|---|---|\n")
	cases := []string{}
	for _, line := range strings.Split(table, "\n") {
		if !strings.HasPrefix(line, "| ") {
			break
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(line, "| "), " | ")
		cases = append(cases, first)
	}
	return cases
}

func (self *rule) levels() []struct {
	name  string
	tests []string
} {
	return []struct {
		name  string
		tests []string
	}{{"relation", self.relation}, {"circuit", self.circuit}, {"real proof", self.proof}, {"edge", self.edge}}
}

// What does not fit: a rule of SPEC.md with no entry, an entry with no rule, a test that is not there, and a
// test file nothing sorts.
func checkRules(module string) ([]string, error) {
	content, err := os.ReadFile(filepath.Join(module, "SPEC.md"))
	if err != nil {
		return nil, err
	}
	tests, err := testsOf(module)
	if err != nil {
		return nil, err
	}
	spec := string(content)
	problems := []string{}
	cases := specCases(spec)
	for _, rule := range rules {
		found := strings.Contains(specSection(spec, rule.section), rule.text)
		if rule.section == "8" {
			found = slices.ContainsFunc(cases, func(each string) bool { return strings.HasPrefix(each, rule.text) })
		}
		if !found {
			problems = append(problems, fmt.Sprintf("SPEC.md section %s no longer says %q", rule.section, rule.text))
		}
		count := 0
		for _, level := range rule.levels() {
			for _, name := range level.tests {
				count += 1
				if tests[name] == "" {
					problems = append(problems, fmt.Sprintf("%q names %s, which is no test", rule.text, name))
				}
			}
		}
		if count == 0 {
			problems = append(problems, fmt.Sprintf("%q has no test", rule.text))
		}
	}
	for _, each := range cases {
		entries := 0
		for _, rule := range rules {
			if rule.section == "8" && strings.HasPrefix(each, rule.text) {
				entries += 1
			}
		}
		if entries != 1 {
			problems = append(problems, fmt.Sprintf("the case %q has %d entries here", each, entries))
		}
	}
	for name, file := range tests {
		if aboutTest(name, file) == "" {
			problems = append(problems, fmt.Sprintf("%s of %s is sorted nowhere", name, file))
		}
	}
	for name := range testExceptions {
		if tests[name] == "" {
			problems = append(problems, fmt.Sprintf("%s is no test", name))
		}
	}
	slices.Sort(problems)
	return problems, nil
}

// The rules with their tests, then every test by what it is about.
func (self *measurement) rulesReport() (string, error) {
	tests, err := testsOf(self.module)
	if err != nil {
		return "", err
	}
	mark := func(name string) string {
		run := self.Tests[name]
		switch {
		case run == nil:
			return name + " (not run)"
		case run.Skipped:
			return name + " (skipped)"
		case !run.Passed:
			return name + " (FAILS)"
		}
		return name
	}
	var out strings.Builder
	out.WriteString("# The rules and the tests that try to break them\n\nWritten by `mutate -rules` in `smtpproof/`. A test marked `skipped` or `not run` did not run in the run this was written from.\n")
	counts := map[string]int{}
	for _, rule := range rules {
		fmt.Fprintf(&out, "\n## Section %s: %s\n\n", rule.section, rule.text)
		for _, level := range rule.levels() {
			names := []string{}
			for _, name := range level.tests {
				names = append(names, mark(name))
			}
			if len(names) == 0 {
				fmt.Fprintf(&out, "- %s: none\n", level.name)
				continue
			}
			counts[level.name] += 1
			fmt.Fprintf(&out, "- %s: %s\n", level.name, strings.Join(names, ", "))
		}
		if rule.note != "" {
			fmt.Fprintf(&out, "- note: %s\n", rule.note)
		}
	}
	fmt.Fprintf(&out, "\nOf %d rules, %d have a test over the relation, %d over a circuit, %d with a real proof and %d through the edge.\n",
		len(rules), counts["relation"], counts["circuit"], counts["real proof"], counts["edge"])
	out.WriteString("\n# Every test by what it is about\n")
	for _, about := range []string{aboutStatement, aboutCircuit, aboutNewProof, aboutNumbers, aboutGroth16} {
		names := []string{}
		for name, file := range tests {
			if aboutTest(name, file) == about {
				names = append(names, mark(name))
			}
		}
		slices.Sort(names)
		fmt.Fprintf(&out, "\n## %s%s (%d)\n\n%s\n", strings.ToUpper(about[:1]), about[1:], len(names), strings.Join(names, ", "))
	}
	return out.String(), nil
}
