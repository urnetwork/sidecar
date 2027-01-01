//go:build !ios_extension && !sidecar_http && !js

// DESIGN-COMPUTE §2.4's compute invariants as data (CTRUST-M11-02, D-CTRUST-1), so each has a named proof and no later
// change drops one unseen. Each invariant carries its id, a line pointing at its §2.4 text, the areas §2.4's text names
// as enforcing it, and a row per enforcing point: its area, what it holds, where its tests live, the tests that prove
// it, the milestone whose exit brings them (§19.1) and the task that owns them.
//
// Every row names current tests in the package where they are declared.
// Source presence is checked even before the row's milestone. A partial
// mapping records what still needs proof and prevents milestone acceptance.
// Only a gate sweep with execution evidence raises computeInvariantsLanded.
// The server's source graph runs this file with its pinned sibling trees.
// A module-only run explicitly identifies packages it could not read.
//
//
// §2.4 lists IC-1 to IC-44, IC-24 coming with the support skill (CO-45, CO-46), IC-25 with models in attached
// harnesses (CO-52), IC-26 and IC-27 with redaction and human-only input (CO-74, CO-76; §37, folded in from
// DESIGN-SECOND-PASS.md's entry 6), IC-28 with getting started and `ur doctor` (CO-77, CO-81; §38, folded in from
// its entry 8), IC-29 with files and `open` (CO-78, CO-80; §39, folded in from its entry 9), IC-30 with the model
// picker (CO-89 to CO-92; §40, folded in from its entry 12), IC-31 to IC-34 with program templates (CO-93, CO-94;
// §41, folded in from its entry 13), IC-35 and IC-36 with strong and weak harnesses (CO-95, CO-96; §42, folded in
// from its entry 14), IC-37 to IC-39 with import and Featured skills (CO-98 to CO-102; §43, folded in from its
// entry 15), IC-40 with direct-call overruns (CO-103, CO-104; §44, folded in from its entry 16), IC-41 with Linux
// updates (CO-105; §45, folded in from its entry 17), IC-42 with no Google login and no Google AI plan (§46, folded in
// from its entry 18, see the current plan list in §46), and IC-43 with frontier labs (CO-112, CO-115; §47, folded in
// from its entry 20), and IC-44 with improvement loops (CO-114, CO-117; §31.14.1, folded in from entry 22).
// The matrix follows §2.4, which TestComputeInvariantsEachNamed reads. IC-25's
// rows name tasks the plan gains for CO-52 (HARN-M11-11, HARN-M11-12, SKILL-M11-09 and CACL-M11-06), its tests to come with
// them. Where §2.4's text names support (IC-2, IC-12, IC-24), SUP is among the areas, its rows owned by the
// support-skill track, since §28 has no plan tasks.
// IC-26's and IC-27's rows are §37's, built in the second pass after M16 (§19.1, §37.28) by §19.4's track H, the
// Harness, since the plan has no tasks for §37; their tests come with them (INTEGRATION.md's SCRUB and HUMAN).
// IC-28's rows are §38's, built in the second pass after entry 6's (§38.25), on the CLI beside track H (§19.4's
// effort), the one track §19.4 names for that work, so H owns them; the plan has no tasks for §38, and their tests
// come with them (INTEGRATION.md's INST).
// IC-29's rows are §39's, built in the second pass after entry 8's (§39.27) by track H and the apps' engineers (§19.4's
// effort), so H owns them, the names index and the links in the root package beside the Harness and the record, and
// `open`'s editors and Share and Export in the cli and the sdk's Files; the plan has no tasks for §39, and their tests
// come with them (INTEGRATION.md's FILE and OPEN).
// IC-30's rows are §40's, built in the second pass after entry 11's (§40.22) by track H and the apps' engineers (§19.4's
// effort), so H owns them, the tags, the picks and the run's model in the root package beside the catalog, the `models`
// key and the router; the plan has no tasks for §40, and their tests come with them (INTEGRATION.md's PICK).
// IC-31 to IC-34's rows are §41's, built in the second pass after entry 12's (§41.28) by track H and the apps' engineers
// (§19.4's effort), so H owns them, the checks' readers, the guard, the program's own branches and pull requests and the
// tools' pins in the root package beside the Harness and programs; the plan has no tasks for §41, and their tests come
// with them (INTEGRATION.md's TMPL).
// IC-35's and IC-36's rows are §42's, built in the second pass after entry 13's (§42.26) by track H's engineers (§19.4's
// effort), so H owns them, the meter's limits, the prompts' text and `ur`'s commands in the root package beside the
// Harness; the plan has no tasks for §42, and their tests come with them (INTEGRATION.md's HSTR).
// IC-37 to IC-39's rows are §43's, built in the second pass after entry 14's (§43.25) by track E's, track H's and the
// apps' engineers (§19.4's effort): track E owns the import's enclave, setup's closed network and the digests it checks
// before setup and at each start, and track H the rest in the root package beside the Harness and programs, detection
// that runs nothing, `ur install`'s placement only in the container, the person's Update, the licence check, the
// delisting's warning, and the approvals an import's messages, pull requests and writes outside its branches take; the
// plan has no tasks for §43, and their tests come with them (INTEGRATION.md's IMP).
// IC-40's rows are §44's, built in the second pass on M12b's direct path after entry 15's (§44.17) by track C's and the
// apps' engineers (§19.4's effort): track C, the compute service's, owns the broker's five counters in computeservice
// and their registration, the inference dashboard and the overrun signal in the server repo (§44.9 to §44.11); the
// plan has no tasks for §44, and their tests come with them (INTEGRATION.md's OVR).
// IC-41's rows are §45's, which the owner had built before the merge, with DESIGN's M6 (CO-107; §19.1's Linux updates;
// §45.19), not in the second pass, by the developer of `ur`'s CLI, its daemon and the release tooling whom
// UPDATES-HANDOFF.md hands it to: the check's trust in the root package beside `ur release verify`'s, and `ur update`'s
// switch and package managers in the cli. So their milestone is M6's part for §45, which no compute milestone orders and
// which the mark's floor predates (computeMilestoneM6Updates); the plan has no tasks for §45, and their tests come with
// them (INTEGRATION.md's UPD).
// IC-42's rows are §46's, whose Google AI plans owner decision 1599 took out: that none can be defined, disclosed or
// connected is held by the plans' own tests, M12a's, in the root package and the cli, and track H, which owns the
// Harness and attached sessions, owns what stays, that sidecar never opens the login of a person's own Antigravity.
// IC-43 names §6.4's model calls, whose floor INFER-M11-03's router checks already hold, and §47.6's three other ways
// sidecar hands a model the person's work. Those are §47's, built in the second pass after entry 19's (§47.16) by
// track H's and the apps' engineers (§19.4's effort), so H owns them, in the root package beside attached sessions,
// the MCP server and support: the asking device's and the session daemon's checks of a run sent to an attached
// session, MCP's gate by gateway run handle, and support's rule `floor`; the plan has no tasks for §47, and their
// tests come with them (INTEGRATION.md's FL).

package sidecar

import (
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// A compute milestone's exit, in §19.1's row order, which is §19.3's build order. M12 and M13 come in two parts, each
// with its own exit, and part b of M12 follows M13's parts.
type computeMilestone int

const (
	// DESIGN.md's last milestone: no compute milestone's exit has passed
	computeMilestoneM10 computeMilestone = iota
	// DESIGN's M6 for §45, Linux updates, which the owner had built before the merge (CO-107; §19.1): M10's floor
	// predates it, and its exit, M6's again with INTEGRATION.md's UPD tests passing, comes before M11's
	computeMilestoneM6Updates
	computeMilestoneM11
	computeMilestoneM12a
	computeMilestoneM13a
	computeMilestoneM13b
	computeMilestoneM12b
	computeMilestoneM14
	computeMilestoneM15
	computeMilestoneM16
	// the second pass, after M11 to M16 have landed (§19.1): the sections folded in from DESIGN-SECOND-PASS.md
	computeMilestoneSecondPass
)

// Each milestone's name, as §19.1 writes it.
var computeMilestoneNames = map[computeMilestone]string{
	computeMilestoneM10:        "M10",
	computeMilestoneM6Updates:  "M6",
	computeMilestoneM11:        "M11",
	computeMilestoneM12a:       "M12a",
	computeMilestoneM13a:       "M13a",
	computeMilestoneM13b:       "M13b",
	computeMilestoneM12b:       "M12b",
	computeMilestoneM14:        "M14",
	computeMilestoneM15:        "M15",
	computeMilestoneM16:        "M16",
	computeMilestoneSecondPass: "the second pass",
}

// §19.1's name.
func (self computeMilestone) String() string {
	if name, ok := computeMilestoneNames[self]; ok {
		return name
	}
	return fmt.Sprintf("computeMilestone(%d)", int(self))
}

// The milestone's number, which a plan task's id carries: 12 for M12a and M12b, 6 for M6's part for §45, and 0 for the
// second pass, which no plan task's id carries.
func (self computeMilestone) number() int {
	number, _ := strconv.Atoi(strings.TrimRight(strings.TrimPrefix(self.String(), "M"), "ab"))
	return number
}

// The newest compute milestone whose exit has passed. Each milestone's gate sweep raises it, in §19.1's order, as it
// raises testdata/metadata/fields.yml's landed; a part that exits before one ahead of it in that order waits for it.
const computeInvariantsLanded = computeMilestoneM10

// Other modules supplied by the source graph check.
const (
	computeInvariantRepoServer = "server"
	computeInvariantRepoSdk    = "sdk"
)

// DESIGN-COMPUTE's section codes ("How to read"), which name the areas: §1's to §28's, §30's PLAN,
// §37's SCRUB and HUMAN, which
// IC-26 and IC-27 name, §38's INST, which IC-28 names, §39's FILE and OPEN, which IC-29 names, §40's PICK, which
// IC-30 names, §41's TMPL, which IC-31 to IC-34 name, §42's HSTR, which IC-35 and IC-36 name, §43's IMP, which
// IC-37 to IC-39 name, §44's OVR, which IC-40 names, §45's UPD, which IC-41 names, §46's GPLAN, which IC-42 names,
// §47's FL, which IC-43 names, and §4.3.1's TEE, which IC-1 names, and §31.14.1's HIMP, which IC-44 names.
var computeInvariantAreaCodes = []string{
	"CCTX", "CTRUST", "CARCH", "PROV", "ATTEST", "INFER", "HARN", "GW", "BAL", "GAMMA", "ENC", "SSH", "GIT", "CSRV",
	"CSURF", "CACL", "CABUSE", "CTEST", "CPHASE", "SKILL", "SRCH", "FETCH", "MAILCAL", "CTXH", "CONN", "LSTN", "SAFE",
	"SUP", "PLAN", "SCRUB", "HUMAN", "INST", "FILE", "OPEN", "PICK", "TMPL", "HSTR", "IMP", "OVR", "UPD", "GPLAN", "FL", "TEE", "HIMP",
}

// The tracks that own rows of an area with no plan tasks, with those areas: §28's support skill was built from the
// design by its own track (support_skill_notes.md), §37's redaction and human-only input are §19.4's track H's, the
// Harness's, in the second pass (§19.4's effort), and so are §38's getting started, built on the CLI beside it, and
// §39's files and `open`, §40's model picker and §41's program templates, track H's and the apps' engineers', and
// §42's strong and weak harnesses, track H's; §43's import and Featured skills are track E's, track H's and the apps'
// engineers'; §44's direct-call overruns are track C's, the compute service's, and the apps' engineers'; §45's Linux
// updates are the updates track's, UPDATES-HANDOFF.md's build of the CLI, its daemon and the release tooling, with
// DESIGN's M6; and §46's refusal of Google AI plans and §47's frontier labs are track H's and the apps' engineers'.
var computeInvariantTrackAreas = map[string][]string{
	"support-skill": {"SUP"},
	"H":             {"SCRUB", "HUMAN", "INST", "FILE", "OPEN", "PICK", "TMPL", "HSTR", "IMP", "GPLAN", "FL", "HIMP"},
	"E":             {"IMP"},
	"C":             {"OVR", "TEE"},
	"updates":       {"UPD"},
}

// A plan task's id: its area, its milestone's number and its place.
var computeInvariantTaskPattern = regexp.MustCompile(`^([A-Z]+)-M([0-9]{2})-[0-9]{2}$`)

// One of §2.4's invariants.
type computeInvariant struct {
	// IC-n, as §2.4 numbers it
	id string
	// one line pointing at §2.4's text, which governs
	summary string
	// the areas §2.4's text names as enforcing it, by DESIGN-COMPUTE's codes
	areas []string
	rows  []*computeInvariantRow
}

// Tests in a second package of the same repository.
type computeInvariantPackage struct {
	pkg   string
	tests []string
}

// One enforcing point of an invariant.
type computeInvariantRow struct {
	// the area that keeps it, one of its invariant's
	area string
	// what it holds
	point string
	// "" for this module, else computeInvariantRepoServer or computeInvariantRepoSdk
	repo string
	// its tests' package directory from its module's root, slash-separated: "." for the root
	pkg string
	// top-level tests supporting this point, grouped by their actual package
	tests []string
	also  []computeInvariantPackage
	// what these checks leave open before the milestone can be accepted
	remaining string
	// the milestone whose exit brings them
	milestone computeMilestone
	// the plan task that owns them, or for an area with no plan tasks the track that built them
	task string
}

// Start with the row's own package and include any other participating packages.
func (self *computeInvariantRow) packages() []computeInvariantPackage {
	return append([]computeInvariantPackage{{pkg: self.pkg, tests: self.tests}}, self.also...)
}

// §2.4's invariants, in its order.
var computeInvariantMatrix = []*computeInvariant{
	{
		id:      "IC-1",
		summary: "a call to a model labeled A1, A2 or AP reaches only an instance its provider lists, whose evidence the device verified within 10 minutes against the newest policy and a current ticket, on a machine whose holder and location meet the run’s data and residency rules; a failure refuses, with no fallback",
		areas:   []string{"ATTEST", "INFER", "TEE"},
		rows: []*computeInvariantRow{
			{
				area:      "TEE",
				point:     "the device refuses a machine whose custody evidence fails the data or residency rule, including a seller's unverified location claim",
				pkg:       ".",
				tests:     []string{"TestEnclaveVerifyAwsHoldsAMilanInThePersonsAccount", "TestComputeResidencyCustodianOfNoCountry"},
				remaining: "Check seller locality through the device decision.",
				milestone: computeMilestoneSecondPass,
				task:      "C",
			},
			{
				area:      "ATTEST",
				point:     "the TDX verifier: a quote checked against the policy's profiles, its collateral fetched only by its client",
				pkg:       ".",
				tests:     []string{"TestTdxQuoteVerifies", "TestTdxNoNetworkOutsideCollateralClient"},
				milestone: computeMilestoneM14,
				task:      "ATTEST-M14-01",
			},
			{
				area:      "ATTEST",
				point:     "Chutes' instance evidence and NRAS's GPU token, each chained to its pinned root",
				pkg:       ".",
				tests:     []string{"TestChutesInstanceVerifies", "TestNrasTokenVerifies"},
				milestone: computeMilestoneM15,
				task:      "ATTEST-M15-01",
			},
			{
				area:      "INFER",
				point:     "only a listed instance whose evidence verified, chosen at random; a failed attestation refuses with no fallback",
				pkg:       ".",
				tests:     []string{"TestVerifierTeeInstanceNotListedRefused", "TestTeePathRefusesInvalidEvidence", "TestTeePathIgnoresUnverifiedLoadHints"},
				remaining: "Verify the selection distribution under load across verified instances.",
				milestone: computeMilestoneM15,
				task:      "INFER-M15-01",
			},
		},
	},
	{
		id:      "IC-2",
		summary: "prompts, outputs, tool calls and files leave a device only sealed to verified evidence, as EVS ciphertext or over Required mode; a direct call, a search, a calendar or service call, a fetch and a support message each only to its own hosts over TLS; servers see §14.6's rows",
		areas:   []string{"PLAN", "INFER", "SRCH", "FETCH", "MAILCAL", "CONN", "ENC", "SSH", "CSRV", "SUP"},
		rows: []*computeInvariantRow{
			{
				area: "PLAN", point: "only the signed plan host receives the request, without identity fields", pkg: ".",
				tests: []string{"TestPlanRequestNamesNoOne", "TestPlanRedirectNotFollowed", "TestPlanCallNeverReachesBroker"}, milestone: computeMilestoneM12a, task: "PLAN-M12-09",
			},
			{
				area:      "INFER",
				point:     "a call without a TEE only to its provider over TLS through auto egress, no byte sent before the checks",
				pkg:       ".",
				tests:     []string{"TestDirectNoByteBeforeChecks", "TestDirectNoConnectionReuse", "TestDirectBodyFromPolicyMapOnly"},
				milestone: computeMilestoneM12b,
				task:      "INFER-M12-03",
			},
			{
				area:      "INFER",
				point:     "a TEE call sealed to the key its verified evidence binds",
				pkg:       ".",
				tests:     []string{"TestVerifierTeeKeyNotBoundRefused", "TestTeePathRefusesKeysNoEvidenceBinds", "TestTeePathRefusesAnEnvelopeThePolicyDoesNotPin"},
				remaining: "Compare the complete wire vectors.",
				milestone: computeMilestoneM15,
				task:      "INFER-M15-01",
			},
			{
				area:      "SRCH",
				point:     "a search only to Parallel's gateway over TLS through auto egress",
				pkg:       ".",
				tests:     []string{"TestWebSearchClientAutoEgress", "TestWebSearchClientBodyAndHeaders"},
				milestone: computeMilestoneM13b,
				task:      "SRCH-M13-02",
			},
			{
				area:      "FETCH",
				point:     "a fetch only to the site, through the network's egress, never directly",
				pkg:       ".",
				tests:     []string{"TestEgressThroughExit", "TestEgressNoDirectFallback"},
				milestone: computeMilestoneM13a,
				task:      "FETCH-M13-01",
			},
			{
				area:      "MAILCAL",
				point:     "a calendar call only to its link's hosts, through the network's egress or under direct",
				pkg:       ".",
				tests:     []string{"TestCalendarHttpExitRecordedAndShared", "TestCalendarHttpDirect", "TestCalendarHttpRefusals"},
				milestone: computeMilestoneM13a,
				task:      "MAILCAL-M13-03",
			},
			{
				area:      "CONN",
				point:     "a connected service's call only to its token and API hosts, through the network's egress or under direct",
				pkg:       ".",
				tests:     []string{"TestServiceEgressPinsExitByClientId", "TestServiceEgressDirect", "TestServiceEgressNoCredentialAcrossRedirect"},
				milestone: computeMilestoneM13a,
				task:      "CONN-M13-02",
			},
			{
				area:      "ENC",
				point:     "an enclave enrolls under the keys its evidence binds, its traffic Required mode as every sidecar's",
				pkg:       ".",
				tests:     []string{"TestEnrollWithAttestedKeys"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-10",
			},
			{
				area:      "SSH",
				point:     "SSH reaches an enclave only on its overlay address",
				pkg:       ".",
				tests:     []string{"TestSshEnclaveRuleAdmitsOnlyTheSponsor", "TestSshEnclaveOnlyAdmittedSponsor"},
				remaining: "Check the listening address of the server.",
				milestone: computeMilestoneM14,
				task:      "SSH-M14-02",
			},
			{
				area:      "CSRV",
				point:     "the broker keeps §14.6's rows and logs no body",
				pkg:       "computeservice",
				tests:     []string{"TestComputeServiceLogHoldsNoBody", "TestComputeSearchAuthorizeLeavesNoLogLine", "TestComputeKeyFamiliesHaveRows"},
				milestone: computeMilestoneM12a,
				task:      "CSRV-M12-01",
			},
			{
				area:      "SUP",
				point:     "a support message only to the feedback host the verified policy names, over TLS",
				pkg:       ".",
				tests:     []string{"TestSupportPostsOnlyToThePolicysHostOverTls"},
				milestone: computeMilestoneM13b,
				task:      "support-skill",
			},
		},
	},
	{
		id:      "IC-3",
		summary: "an enclave gets keys and credentials only sealed to a key bound in evidence a device of its network verified: an agents' enclave admitted only by its sponsor's verifying device, a mailbox grant only by the granting member's",
		areas:   []string{"ENC", "CACL"},
		rows: []*computeInvariantRow{
			{
				area:      "ENC",
				point:     "an incarnation admitted only by a device that verified its evidence; its bundle opens only with its provisioning key, erased after",
				pkg:       ".",
				tests:     []string{"TestEnclaveAdmitRefusesNonSigner", "TestEnclaveBundleOpensOnlyWithP", "TestEnclaveAuthKeyErased"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-09",
			},
			{
				area:      "ENC",
				point:     "setup over SSH: the evidence binds the keys the device admits, under the sponsor's statement",
				pkg:       ".",
				tests:     []string{"TestEnclaveSetupStatementRefusals", "TestSshEvidenceSessionBound"},
				remaining: "Follow sponsored setup through admission.",
				milestone: computeMilestoneM14,
				task:      "ENC-M14-18",
			},
			{
				area:      "ENC",
				point:     "a mailbox grant seated only by the granting member's device after its own verification",
				pkg:       ".",
				tests:     []string{"TestIndexerGrantSeatsOnlyThatMailbox", "TestIndexerGrantVerifiedAgainAfterRestart"},
				remaining: "Verify the identity of the principal issuing the grant.",
				milestone: computeMilestoneM14,
				task:      "ENC-M14-26",
			},
			{
				area:      "CACL",
				point:     "repo keys by per-generation wraps, never a leaf; one member's mailbox a seat",
				pkg:       ".",
				tests:     []string{"TestEnclaveDaemonWaitsForItsFirstWraps", "TestIndexerGrantSeatsOnlyThatMailbox", "TestGkmEnclaveCannotStageWrapsForHeldFirstGeneration"},
				remaining: "Follow the form of each key through successive rotations.",
				milestone: computeMilestoneM14,
				task:      "CACL-M14-01",
			},
		},
	},
	{
		id:      "IC-4",
		summary: "the compute balance and the transfer balance never convert, and neither pays for the other's charges",
		areas:   []string{"BAL"},
		rows: []*computeInvariantRow{
			{
				area:      "BAL",
				point:     "the ledger's own tables, sharing no column with the transfer balance's",
				pkg:       "model",
				tests:     []string{"TestComputeSchemaHoldsNoContentColumn"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-01",
			},
			{
				area:      "BAL",
				point:     "the ledger's migrations apply on the private stack",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestComputeLedgerMigrationsApply"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-01",
			},
			{
				area:      "BAL",
				point:     "lots credited only from compute purchases, once each; a chargeback reverses its own",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestComputeLotCreditedOnceByMarketRef", "TestComputeChargebackReversesSuspendsAndLapsesPromotions"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-07",
			},
		},
	},
	{
		id:      "IC-5",
		summary: "local inference writes no charge and sends no request to a server; a web search is charged as a search",
		areas:   []string{"INFER", "BAL"},
		rows: []*computeInvariantRow{
			{
				area:      "INFER",
				point:     "local inference sends no request to a server",
				pkg:       ".",
				tests:     []string{"TestLocalInferenceMakesNoServerRequest"},
				milestone: computeMilestoneM11,
				task:      "INFER-M11-06",
			},
			{
				area:      "INFER",
				point:     "the router passes a local call whatever the floor, the budgets or the balance",
				pkg:       ".",
				tests:     []string{"TestCheckLocalPassesEveryFloorAndBudget"},
				milestone: computeMilestoneM11,
				task:      "INFER-M11-03",
			},
			{
				area:      "BAL",
				point:     "grace refuses remote calls and searches while local inference runs on",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestGraceRefusesCallsAndSearches"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-12",
			},
		},
	},
	{
		id:      "IC-6",
		summary: "every compute debit is one charge row booked once under its operation key, its row committed before a provider is bound; no call or search is admitted past a budget that caps it, and a direct call's charge past its budget reservation is its network's, URnetwork absorbing nothing (Q-BAL-16 by the owner, QD-1678)",
		areas:   []string{"BAL", "CACL"},
		rows: []*computeInvariantRow{
			{
				area:      "BAL",
				point:     "one charge row a debit, booked once, its operation row committed before the provider is bound",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestComputeSettleDeliveredTwiceChargesOnce", "TestComputeStopBetweenHoldAndRowStrandsNoRoom", "TestComputeRowsHoldNoContent"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-03",
			},
			{
				area:      "BAL",
				point:     "a hold refused past each budget that caps it, and below zero, each script acting once a key",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestComputeHoldRefusesPastEachBudget", "TestComputeHoldRefusesBelowZero", "TestComputeScriptsActOncePerOperationKey"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-02",
			},
			{
				area:      "BAL",
				point:     "settlement survives every stop and a failover, the ledger's properties holding",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestComputeSettlementSurvivesEveryStop", "TestComputeLedgerProperties"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-04",
			},
			{
				area:      "BAL",
				point:     "a direct call's charge past its budget reservation charged whole to its network, nothing absorbed on any path",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestDirectCostlierReceiptChargedWholeToTheNetwork", "TestDirectAbsorbsNothingOnEveryPath", "TestDirectBoundEnforcedAbsorbsNothing"},
				milestone: computeMilestoneM12b,
				task:      "BAL-M12-21",
			},
			{
				area:      "CACL",
				point:     "the device's budgets: each agent's, the device's ceiling, the policy's and a raise's",
				pkg:       ".",
				tests:     []string{"TestBudgetsForAgentCall", "TestBudgetDeviceCeilingAcrossAgents", "TestBudgetClampGrant"},
				milestone: computeMilestoneM12a,
				task:      "CACL-M12-05",
			},
		},
	},
	{
		id:      "IC-7",
		summary: "the local Harness starts no process, opens no host path outside its workspace, reaches the network only through the sidecar, and leaves no command a person's git, shell or editor would run",
		areas:   []string{"HARN", "GIT"},
		rows: []*computeInvariantRow{
			{
				area:      "HARN",
				point:     "the local profile's files import nothing that starts a process or opens a socket",
				pkg:       ".",
				tests:     []string{"TestHarnessLocalProfileImportsNoProcessOrSocket"},
				milestone: computeMilestoneM11,
				task:      "HARN-M11-05",
			},
			{
				area:      "HARN",
				point:     "the workspace confines every path: traversal, symlinks, absolute and Windows paths",
				pkg:       ".",
				tests:     []string{"TestHarnessWorkspaceRefusesTraversal", "TestHarnessWorkspaceRefusesSymlinkOut", "TestHarnessWorkspaceRefusesAbsoluteAndWindowsPaths"},
				milestone: computeMilestoneM11,
				task:      "HARN-M11-05",
			},
			{
				area:      "HARN",
				point:     "no path in a worktree's .git but through the bundled git, in any spelling",
				pkg:       ".",
				tests:     []string{"TestHarnessGitPathEverySpellingRefused"},
				milestone: computeMilestoneM11,
				task:      "HARN-M11-05",
			},
			{
				area:      "GIT",
				point:     "the bundled git writes no command into a worktree, and keeps a link out of it as text",
				pkg:       ".",
				tests:     []string{"TestConfigHoldsNoCommand", "TestPathSafetyCorpus", "TestSymlinkOutsideWorktreeAsText"},
				milestone: computeMilestoneM13a,
				task:      "GIT-M13-01",
			},
		},
	},
	{
		id:      "IC-8",
		summary: "an enclave's default egress is set by ur and enforced inside the enclave, failing closed; leaving through the provider's network takes an outward action",
		areas:   []string{"ENC", "CACL"},
		rows: []*computeInvariantRow{
			{
				area:      "ENC",
				point:     "the enclave's firewall ruleset, set by ur and failing closed",
				pkg:       ".",
				tests:     []string{"TestEnclaveFirewallRuleset", "TestEnclaveFirewallFailsClosed"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-11",
			},
			{
				area:      "ENC",
				point:     "each egress mode's routes; a mode the daemon cannot apply leaves no default route; direct files kind 20",
				pkg:       ".",
				tests:     []string{"TestEnclaveEgressModes", "TestEnclaveEgressFailsClosed", "TestEnclaveEgressDirectKind20"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-12",
			},
			{
				area:      "CACL",
				point:     "kind 20, leaving through the provider's network, an outward action with its own row",
				pkg:       ".",
				tests:     []string{"TestVersion5KindRows"},
				milestone: computeMilestoneM12a,
				task:      "CACL-M12-01",
			},
		},
	},
	{
		id:      "IC-9",
		summary: "the attestation policy is signed by both keys that sign the releases, or by both of the build machine's own, and only moves forward; tickets make a revocation bind within 72 hours, and a device that saw a newer version does no remote work under an older one",
		areas:   []string{"ATTEST"},
		rows: []*computeInvariantRow{
			{
				area:      "ATTEST",
				point:     "a policy verifies only under both keys of one signer, the releases' or the build machine's, never one of each; the store takes only a higher version, whoever signed, and keeps the highest seen",
				pkg:       ".",
				tests:     []string{"TestComputePolicyVerifies", "TestComputePolicyTakesEitherSigner", "TestComputePolicyRefusesOneSignatureOfEach", "TestComputePolicyStoreTakesOnlyHigher", "TestComputePolicyOlderVersionRefusedWhoeverSigned", "TestComputePolicyHighestSeenPersists"},
				milestone: computeMilestoneM11,
				task:      "ATTEST-M11-01",
			},
			{
				area:      "ATTEST",
				point:     "a ticket current for 72 hours from its start, never past its batch's expiry or the policy's not_after; a newer version seen stops remote work",
				pkg:       ".",
				tests:     []string{"TestTicketReleasedHonoredFor72Hours", "TestTicketBatchPastThirtyFiveDaysRefused", "TestTicketNeverCarriesPolicyPastNotAfter", "TestNewerVersionSeenStopsRemoteWork"},
				milestone: computeMilestoneM12a,
				task:      "ATTEST-M12-01",
			},
		},
	},
	{
		id:      "IC-10",
		summary: "users hold, see and move no gamma, TAO, alpha or USDC; the treasury's, spend and payer keys never reach a device, which carries at most a one-search authorization within the policy's ceiling to the payee it named",
		areas:   []string{"GAMMA", "SRCH", "BAL"},
		rows: []*computeInvariantRow{
			{
				area:      "GAMMA",
				point:     "TAO withdrawn only to the mint coldkey; no route answers the treasury's state",
				pkg:       "computeservice",
				tests:     []string{"TestGammaVenueWithdrawsOnlyToTheColdkey", "TestNoRouteAnswersTreasuryState"},
				milestone: computeMilestoneM12b,
				task:      "GAMMA-M12-16",
			},
			{
				area:      "SRCH",
				point:     "the signer signs one search's authorization within the policy's ceiling and asset, knowing no network",
				pkg:       "searchsigner",
				tests:     []string{"TestSearchSignerSignsTicket", "TestSearchSignerRefusesCeilingAndAsset", "TestSearchSignerNoNetworkAnywhere"},
				milestone: computeMilestoneM13b,
				task:      "SRCH-M13-03",
			},
			{
				area:      "SRCH",
				point:     "a payee the sanctions screen lists, or one not fresh, refused",
				pkg:       "searchsigner",
				tests:     []string{"TestSearchScreenRefusesListed", "TestSearchScreenPayeeFresh"},
				milestone: computeMilestoneM13b,
				task:      "SRCH-M13-05",
			},
			{
				area:      "BAL",
				point:     "the search cap and the daily load bound what a network can move",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestComputeSearchCapByPaidLotAge", "TestComputeDailyLoadStopsNetworkAndPayer"},
				milestone: computeMilestoneM12a,
				task:      "BAL-M12-07",
			},
		},
	},
	{
		id:      "IC-11",
		summary: "a gateway token administers, signs and reads nothing but its own grant's budget state, spending within it, on loopback, for at most an hour",
		areas:   []string{"GW"},
		rows: []*computeInvariantRow{
			{
				area:      "GW",
				point:     "a token reaches only its own grant, for an hour; a revoked grant's tokens refused",
				pkg:       ".",
				tests:     []string{"TestTokenReachesOnlyItsGrant", "TestTokenFormatAndHourLife", "TestRevokedGrantRefusesItsTokens"},
				milestone: computeMilestoneM12a,
				task:      "GW-M12-02",
			},
			{
				area:      "GW",
				point:     "a runner's key refused anywhere but its own host and origin",
				pkg:       ".",
				tests:     []string{"TestRunnerKeyRefusedElsewhere", "TestRunnerHostOriginChecks"},
				milestone: computeMilestoneM12a,
				task:      "GW-M12-08",
			},
			{
				area:      "GW",
				point:     "in an enclave's agents' container, tokens only through its socket and the listener only in its namespace",
				pkg:       ".",
				tests:     []string{"TestContainerTokensOnlyThroughSocket", "TestContainerListenerOnlyInNamespace"},
				milestone: computeMilestoneM14,
				task:      "GW-M14-01",
			},
		},
	},
	{
		id:      "IC-12",
		summary: "an inbox message, a status or summary, or an attach-link command is untrusted and taints the run that takes it unless its provenance shows the member's own person or an untainted own run; a support notice is neither trusted nor tainting",
		areas:   []string{"SKILL", "HARN", "GIT", "CTXH", "SUP"},
		rows: []*computeInvariantRow{
			{
				area:      "SKILL",
				point:     "a message's trust by its provenance; no write under inbox/ by any path",
				pkg:       ".",
				tests:     []string{"TestTrustClasses", "TestInboxWriteRefusedEverywhere"},
				milestone: computeMilestoneM11,
				task:      "SKILL-M11-04",
			},
			{
				area:      "SKILL",
				point:     "a card a forged writer wrote is ignored",
				pkg:       ".",
				tests:     []string{"TestCardForgedWriterIgnored"},
				milestone: computeMilestoneM11,
				task:      "SKILL-M11-02",
			},
			{
				area:      "SKILL",
				point:     "an untrusted writer's status and summary text only with include, its stubs withholding what is off grammar",
				pkg:       ".",
				tests:     []string{"TestUntrustedWriterTextOnlyWithInclude", "TestStubFieldsWithheldOffGrammar"},
				milestone: computeMilestoneM11,
				task:      "SKILL-M11-03",
			},
			{
				area:      "SKILL",
				point:     "another member's message taints its reader and waits for the person's turn",
				pkg:       ".",
				tests:     []string{"TestCrossMemberMessageTaintsReader", "TestOutsideMessageWaitsForPersonTurn"},
				milestone: computeMilestoneM13b,
				task:      "SKILL-M13-01",
			},
			{
				area:      "HARN",
				point:     "taint written before a result returns, and never cleared",
				pkg:       ".",
				tests:     []string{"TestHarnessTaintFsyncsBeforeResultReturns", "TestHarnessMarkFsyncsAndNeverClears", "TestHarnessRunReadsTaintedWithoutFile"},
				milestone: computeMilestoneM11,
				task:      "HARN-M11-02",
			},
			{
				area:      "HARN",
				point:     "an EVS version or record row of untrusted provenance taints first; inbox writes refused",
				pkg:       ".",
				tests:     []string{"TestHarnessEvsReadUntrustedProvenanceTaintsFirst", "TestHarnessRecordQueryIncludeTaintsFirst", "TestHarnessEvsWriteUnderInboxRefused"},
				milestone: computeMilestoneM11,
				task:      "HARN-M11-06",
			},
			{
				area:      "HARN",
				point:     "a link command arrives untrusted unless its signed origin shows the person or an untainted own run",
				pkg:       ".",
				tests:     []string{"TestHarnessManageRefusesOtherOperationsAndForgedOrigin", "TestUnknownRunIsTainted", "TestHarnessTaintedPromptTaintsReceiver", "TestSshDeviceLaunchFollowsATaintedParent"},
				remaining: "Check signed origins across members.",
				milestone: computeMilestoneM14,
				task:      "HARN-M14-02",
			},
			{
				area:      "GIT",
				point:     "a fetch of a tainted push taints the run before the worktree changes",
				pkg:       ".",
				tests:     []string{"TestFetchOfTaintedPushTaintsBeforeWorktree"},
				milestone: computeMilestoneM13a,
				task:      "GIT-M13-02",
			},
			{
				area:      "CTXH",
				point:     "a node a tainted run or another member's enclave wrote taints the run that continues from it",
				pkg:       ".",
				tests:     []string{"TestSessionFlaggedNodeTaintsContinuation", "TestSessionOtherMembersEnclaveNodeWithBitClearedTaints"},
				milestone: computeMilestoneM11,
				task:      "CTXH-M11-05",
			},
			{
				area:      "CTXH",
				point:     "an untrusted node read back only as a stub unless asked for",
				pkg:       ".",
				tests:     []string{"TestRecordQueryUntrustedNodeStubUnlessInclude"},
				milestone: computeMilestoneM11,
				task:      "CTXH-M11-04",
			},
			{
				area:      "CTXH",
				point:     "ur harness show taints the runs above its caller",
				pkg:       "cli",
				tests:     []string{"TestUrHarnessShowTaintsAncestorRuns"},
				milestone: computeMilestoneM11,
				task:      "CTXH-M11-04",
			},
			{
				area:      "SUP",
				point:     "support's events received and notified as enumerated fields, never their text",
				pkg:       ".",
				tests:     []string{"TestSupportEventsAreReceivedOnceRecordedAndNotifiedWithoutText"},
				milestone: computeMilestoneM13b,
				task:      "support-skill",
			},
		},
	},
	{
		id:      "IC-13",
		summary: "the broker logs no request body, envelope byte or SSH byte, and keeps §14.6's rows and nothing else",
		areas:   []string{"CSRV"},
		rows: []*computeInvariantRow{
			{
				area:      "CSRV",
				point:     "the broker's log holds no body, header value or path value; a search's admission leaves no line",
				pkg:       "computeservice",
				tests:     []string{"TestComputeServiceLogHoldsNoBody", "TestComputeSearchAuthorizeLeavesNoLogLine"},
				milestone: computeMilestoneM12a,
				task:      "CSRV-M12-01",
			},
			{
				area:      "CSRV",
				point:     "every key family the broker writes has its §14.6 row, under one hash tag a script",
				pkg:       "computeservice",
				tests:     []string{"TestComputeKeyFamiliesHaveRows", "TestComputeKeysKeepOneTagAScript"},
				milestone: computeMilestoneM12a,
				task:      "CSRV-M12-01",
			},
		},
	},
	{
		id:      "IC-14",
		summary: "an enclave's SSH server listens only on its overlay address for an admitted sidecar's key whose flow principal matches, root only from the sponsor's untagged devices; the agents' container holds no key, token or link secret and reaches the daemon only as a tainted run",
		areas:   []string{"SSH", "ENC"},
		rows: []*computeInvariantRow{
			{
				area:      "SSH",
				point:     "the server listens only on the overlay and takes only a live admitted key whose flow principal matches",
				pkg:       ".",
				tests:     []string{"TestSshEnclaveSessionAdmission", "TestSshEnclaveOnlyAdmittedSponsor", "TestSshEnclaveSessionEndsWithItsRight"},
				remaining: "Verify the listening address and the principal on the flow.",
				milestone: computeMilestoneM14,
				task:      "SSH-M14-02",
			},
			{
				area:      "SSH",
				point:     "origins verified, and the Harness joined, outside the agents' container",
				pkg:       ".",
				tests:     []string{"TestHarnessAttachOriginOverOtherExchangeHashRefused", "TestSshDeviceEndpointJoinsHarnessRpc"},
				remaining: "Check the enclave RPC join outside the container.",
				milestone: computeMilestoneM14,
				task:      "SSH-M14-04",
			},
			{
				area:      "ENC",
				point:     "the agents' container holds no secret and reaches only DNS in the enclave's namespaces",
				pkg:       ".",
				tests:     []string{"TestEnclaveContainerHoldsNoSecret", "TestEnclaveContainerReachesOnlyDns"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-13",
			},
			{
				area:      "ENC",
				point:     "every container-socket call a tainted run's, the gateway's token through it alone",
				pkg:       ".",
				tests:     []string{"TestEnclaveContainerSocketTaintsEveryResult", "TestEnclaveContainerSocketKindsTainted", "TestEnclaveContainerSocketGatewayToken"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-14",
			},
			{
				area:      "ENC",
				point:     "the SSH host key stays in the daemon",
				pkg:       ".",
				tests:     []string{"TestEnclaveHostKeyStaysInDaemon"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-15",
			},
		},
	},
	{
		id:      "IC-15",
		summary: "a web search query reaches no URnetwork server: the device sends it to Parallel's gateway itself, paid by an authorization the separate signer signs within the ceiling and the network's budgets",
		areas:   []string{"SRCH"},
		rows: []*computeInvariantRow{
			{
				area:      "SRCH",
				point:     "the device sends the query to the gateway itself, through auto egress, paying once, refusing an offer off the policy",
				pkg:       ".",
				tests:     []string{"TestWebSearchClientAutoEgress", "TestWebSearchClientPaysOnce", "TestWebSearchClientRefusesBadOffer"},
				milestone: computeMilestoneM13b,
				task:      "SRCH-M13-02",
			},
			{
				area:      "SRCH",
				point:     "the broker holds and relays the sealed authorization unread, seeing no payee or nonce",
				pkg:       "computeservice",
				tests:     []string{"TestSearchAdmitHoldsAndRelays", "TestSearchAdmitNoPayeeNoNonce"},
				milestone: computeMilestoneM13b,
				task:      "SRCH-M13-07",
			},
			{
				area:      "SRCH",
				point:     "the signer, apart from the broker, signs a nonce once and knows no network",
				pkg:       "searchsigner",
				tests:     []string{"TestSearchSignerRefusesNonceReuse", "TestSearchSignerNoNetworkAnywhere"},
				milestone: computeMilestoneM13b,
				task:      "SRCH-M13-03",
			},
		},
	},
	{
		id:      "IC-16",
		summary: "a web fetch reaches only public addresses, by GET without cookies or credentials, through the network's egress; a URL a tainted run composed waits for an approval, the person's or the classifier's in auto mode",
		areas:   []string{"FETCH", "CACL", "SAFE"},
		rows: []*computeInvariantRow{
			{
				area:      "FETCH",
				point:     "public addresses only, a rebinding pinned, never a direct fallback",
				pkg:       ".",
				tests:     []string{"TestEgressAddressCheckCorpus", "TestEgressRebindPinned", "TestEgressNoDirectFallback"},
				milestone: computeMilestoneM13a,
				task:      "FETCH-M13-01",
			},
			{
				area:      "FETCH",
				point:     "a URL a tainted run composed files kind 23 unless listed",
				pkg:       ".",
				tests:     []string{"TestWebFetchTaintedComposedIsKind23", "TestWebFetchListedSources"},
				milestone: computeMilestoneM13a,
				task:      "FETCH-M13-04",
			},
			{
				area:      "CACL",
				point:     "kind 23's card: its host in punycode, hidden characters escaped",
				pkg:       ".",
				tests:     []string{"TestRenderVersion5Goldens", "TestRenderHostsInPunycode", "TestRenderEscapesBidiAndInvisible"},
				milestone: computeMilestoneM12a,
				task:      "CACL-M12-02",
			},
			{
				area:      "SAFE",
				point:     "the classifier approves a tainted run's fetch in auto mode only within auto_ok, on a site the member has used; kinds 23 and 25 end to end",
				pkg:       ".",
				tests:     []string{"TestSafetyWorkflowNewSite", "TestSafetyAutoOkConditions"},
				remaining: "Follow the site binding through the actual request.",
				milestone: computeMilestoneM13a,
				task:      "SAFE-M13-14",
			},
		},
	},
	{
		id:      "IC-17",
		summary: "a call to a model without a TEE carries the broker's btauth/1 signature over the request's hash, for the host and receiver the policy pins, after its checks; the hash kept only until the call settles, at most 10 minutes, never logged",
		areas:   []string{"INFER", "PROV", "BAL"},
		rows: []*computeInvariantRow{
			{
				area:      "INFER",
				point:     "the broker signs btauth/1 only for the policy's host and receiver, holding the declared model's worst case first",
				pkg:       "computeservice",
				tests:     []string{"TestAuthorizeRefusesHostOrReceiverOffPolicy", "TestAuthorizeHoldsDeclaredWorstCase", "TestBtauthMessageVectors"},
				milestone: computeMilestoneM12b,
				task:      "INFER-M12-04",
			},
			{
				area:      "INFER",
				point:     "the hash dropped within 10 minutes and never logged",
				pkg:       "computeservice",
				tests:     []string{"TestHashDroppedAfterTenMinutes", "TestAuthorizeLogsNoHash"},
				milestone: computeMilestoneM12b,
				task:      "INFER-M12-04",
			},
			{
				area:      "INFER",
				point:     "a random value in the body; the hashed bytes sent once",
				pkg:       ".",
				tests:     []string{"TestDirectBodyCarriesRandomUserAndDirectSalt", "TestDirectSendsHashedBytesOnce"},
				milestone: computeMilestoneM12b,
				task:      "INFER-M12-03",
			},
			{
				area:      "INFER",
				point:     "a call settled against its provider's receipt by the kept hash; a mismatch flags the network",
				pkg:       "computeservice",
				tests:     []string{"TestSettleReceiptAgainstKeptHash", "TestMismatchFlagsNetwork"},
				milestone: computeMilestoneM12b,
				task:      "INFER-M12-05",
			},
			{
				area:  "PROV",
				point: "engy's target from the policy's map; its receipt verified",
				pkg:   ".",
				tests: []string{"TestEngyBodyCarriesZdrAndRandomUser"},
				also: []computeInvariantPackage{
					{pkg: "computeservice", tests: []string{"TestEngyDirectTargetComesFromThePolicy", "TestEngyReceiptVerifies"}},
				},
				milestone: computeMilestoneM12b,
				task:      "PROV-M12-02",
			},
			{
				area:  "PROV",
				point: "SayGM's upstream only from the policy; no settlement without a receipt",
				pkg:   "computeservice",
				tests: []string{"TestSaygmSettlementRefusedWithoutReceiptOrListing"},
				also: []computeInvariantPackage{
					{pkg: ".", tests: []string{"TestSaygmUpstreamHeaderOnlyFromPolicy"}},
				},
				milestone: computeMilestoneM12b,
				task:      "PROV-M12-03",
			},
			{
				area:      "BAL",
				point:     "a direct call's open shortfalls held within their bound before the broker signs",
				repo:      computeInvariantRepoServer,
				pkg:       "computet3",
				tests:     []string{"TestDirectOpenShortfallsHeldWithinFiveDollars", "TestDirectSmallBalanceCallAdmitted"},
				milestone: computeMilestoneM12b,
				task:      "BAL-M12-21",
			},
		},
	},
	{
		id:      "IC-18",
		summary: "a calendar link's credential is read only by its member's consented devices' calendar tools and enters no context, result, record, approval, error or log; a tainted write, or one with attendees, is kind 25, bound to its link and checked again when sent",
		areas:   []string{"PLAN", "MAILCAL", "CACL", "CTRUST"},
		rows: []*computeInvariantRow{
			{
				area: "PLAN", point: "a marked run cannot send its service content to a plan", pkg: ".",
				tests: []string{"TestPlanLimitedUseRefused", "TestPlanLimitedUseRefusedAfterTheKeysYes", "TestPlanCallChecksInOrder"}, milestone: computeMilestoneM12a, task: "PLAN-M12-09",
			},
			{
				area:      "MAILCAL",
				point:     "a link's secret in its own secret repo, opened by no audit reader, never logged, and held in the store's custody source while open",
				pkg:       ".",
				tests:     []string{"TestCalendarLinkAuditReaderOpensNothing", "TestCalendarLinkSecretNeverLogged", "TestCalendarLinkStoreSaveListOpen", "TestCalendarLinkOpenedSecretsInCustody"},
				milestone: computeMilestoneM13a,
				task:      "MAILCAL-M13-01",
			},
			{
				area:      "MAILCAL",
				point:     "a tainted write, and any with attendees, files kind 25",
				pkg:       ".",
				tests:     []string{"TestCalendarAddTaintedFilesKind25", "TestCalendarAddAttendeesAlwaysKind25"},
				milestone: computeMilestoneM13a,
				task:      "MAILCAL-M13-05",
			},
			{
				area:      "MAILCAL",
				point:     "an approved write only to the link and calendar its decision binds, checked when sent; a lost answer resent only on the person's",
				pkg:       ".",
				tests:     []string{"TestCalendarDispatchDestinationChanged", "TestCalendarReconcileRequiredUntilAnswered", "TestCalendarRetryWritesNothingTwice"},
				milestone: computeMilestoneM13a,
				task:      "MAILCAL-M13-07",
			},
			{
				area:      "CACL",
				point:     "kind 25's row, its events bounded",
				pkg:       ".",
				tests:     []string{"TestVersion5KindRows", "TestCalendarEventCount"},
				milestone: computeMilestoneM12a,
				task:      "CACL-M12-01",
			},
			{
				area:      "CTRUST",
				point:     "a link's secret in the daemon's matcher: refused in a result, matched in an error, never named when its source fails",
				pkg:       ".",
				tests:     []string{"TestComputeCustodyCredentialMatched", "TestComputeCustodyNoValueInError", "TestComputeCustodySourceFailsClosed"},
				milestone: computeMilestoneM13a,
				task:      "CTRUST-M13-01",
			},
		},
	},
	{
		id:      "IC-19",
		summary: "a Harness or gateway model call is sent only after every item of its context is journaled, each response item journaled before the event completing it, the entries leaving only sealed",
		areas:   []string{"CTXH"},
		rows: []*computeInvariantRow{
			{
				area:      "CTXH",
				point:     "every context item journaled before the call, each response item before the tool it asks for",
				pkg:       ".",
				tests:     []string{"TestSessionKilledBetweenJournalAndCall", "TestSessionKilledBetweenResponseAndTool", "TestSessionNoBytesAcrossRuns"},
				milestone: computeMilestoneM11,
				task:      "CTXH-M11-03",
			},
			{
				area:      "CTXH",
				point:     "mail as a reference checked by the hash of the text read (QD-1631); search results and keep false details kept as stubs",
				pkg:       ".",
				tests:     []string{"TestSessionMailReferenceHashOfTextRead", "TestSessionSyntheticSearchResultsInNoNodeOrBlob", "TestSessionKeepFalseFromNonBuiltInIgnored"},
				milestone: computeMilestoneM11,
				task:      "CTXH-M11-03",
			},
			{
				area:      "CTXH",
				point:     "the rebuild corpus: each call rebuilt from the vault to its request hash, writers and chains verified",
				pkg:       ".",
				tests:     []string{"TestSessionRebuildCorpusMatchesRequestHashes", "TestSessionReaderVerifiesWritersChainsAndParents", "TestSessionRendererGoldens"},
				milestone: computeMilestoneM11,
				task:      "CTXH-M11-04",
			},
			{
				area:      "CTXH",
				point:     "the gateway's items journaled before their output item completes, a cut call recorded once",
				pkg:       ".",
				tests:     []string{"TestSessionGatewayItemJournaledBeforeOutputItemDone", "TestSessionGatewayCutCallRetryRecordedOnce"},
				milestone: computeMilestoneM12a,
				task:      "CTXH-M12-01",
			},
		},
	},
	{
		id:      "IC-20",
		summary: "a connection's OAuth credentials live only in its own secret repo, written before use, read only by its member's consented devices' connection clients, in no context, result, record, approval, error or log; a tainted run's write is kind 26",
		areas:   []string{"PLAN", "CONN", "CACL", "CTRUST"},
		rows: []*computeInvariantRow{
			{
				area: "PLAN", point: "a plan login is personal and a rejected token can renew once", pkg: ".",
				tests: []string{"TestPlanModelsOnOwnDevicesOnly", "TestPlan401RenewsOnce", "TestPlanReasoningRoundTrips"}, milestone: computeMilestoneM12a, task: "PLAN-M12-09",
			},
			{
				area:      "CONN",
				point:     "tokens written to the connection's secret repo before first use, access tokens never persisted, and the store's custody count goes from two to zero when the reopened strict connection is cleared",
				pkg:       ".",
				tests:     []string{"TestConnectionTokenWrittenBeforeUse", "TestConnectionAccessTokenNeverPersisted", "TestConnectionAuditReaderReadsRecordNotTokens", "TestConnectionStrictWriteBackUnderItsAttempt"},
				milestone: computeMilestoneM13b,
				task:      "CONN-M13-04",
			},
			{
				area:      "CONN",
				point:     "each token sealed to every consented device's ReaderKey, each device using only its platform's (QD-1659)",
				pkg:       ".",
				tests:     []string{"TestDeviceSealAuditReaderOpensNone", "TestDeviceSealOtherPlatformHoldsButUsesNone", "TestDeviceSealTaggedSidecarOpensNone"},
				milestone: computeMilestoneM13a,
				task:      "CONN-M13-01",
			},
			{
				area:      "CONN",
				point:     "a strictly rotating token presented once a generation; access tokens in memory only",
				pkg:       ".",
				tests:     []string{"TestStrictRefreshLostAnswerNoResubmit", "TestAccessTokenOnlyInMemory", "TestPerPlatformTokenUnusedElsewhere"},
				milestone: computeMilestoneM13b,
				task:      "CONN-M13-06",
			},
			{
				area:      "CONN",
				point:     "no token in a result or a request; a tainted run's write files kind 26; a clean run's send asks nothing",
				pkg:       ".",
				tests:     []string{"TestServiceCallCanaryToken", "TestServiceCallSecretInRequest", "TestServiceCallTaintedWriteFilesKind26", "TestServiceCallUntaintedSendNoApproval"},
				milestone: computeMilestoneM13b,
				task:      "CONN-M13-08",
			},
			{
				area:  "CONN",
				point: "a limited_use read marks its run, written ahead and kept",
				pkg:   ".",
				tests: []string{"TestLimitedUseMarkWriteAheadAndKept"},
				also: []computeInvariantPackage{
					{pkg: "mcp", tests: []string{"TestLimitedUseMcpUnboundSessionRefused"}},
				},
				milestone: computeMilestoneM13b,
				task:      "CONN-M13-07",
			},
			{
				area:      "CACL",
				point:     "kind 26's card, its body shown whole and escaped",
				pkg:       ".",
				tests:     []string{"TestRenderVersion5Goldens", "TestRenderEscapesBidiAndInvisible"},
				milestone: computeMilestoneM12a,
				task:      "CACL-M12-02",
			},
			{
				area:      "CTRUST",
				point:     "connections' credentials in the daemon's matcher",
				pkg:       ".",
				tests:     []string{"TestComputeCustodyCredentialMatched", "TestComputeCustodyNoValueInError"},
				milestone: computeMilestoneM13a,
				task:      "CTRUST-M13-01",
			},
		},
	},
	{
		id:      "IC-21",
		summary: "a device lists only what its own tables show and publishes only as EVS ciphertext once listeners:publish is acknowledged; the listeners rule admits a flow only to a listed socket or map entry, delivered as the network's traffic",
		areas:   []string{"LSTN", "CTRUST"},
		rows: []*computeInvariantRow{
			{
				area:      "LSTN",
				point:     "discovery reads the OS's tables and opens no inet socket",
				pkg:       ".",
				tests:     []string{"TestListenersDiscoveryOpensNoInetSocket"},
				milestone: computeMilestoneM13a,
				task:      "LSTN-M13-02",
			},
			{
				area:      "LSTN",
				point:     "the listed set holds only socket and map entries neither shared nor hidden, loopback binds kept to the person's devices",
				pkg:       ".",
				tests:     []string{"TestListenersListBindRows", "TestListenersListSharedPort", "TestListenersDaemonHidesAreDiscoverysOneSet"},
				remaining: "Compare the published set with OS binding and hidden entries.",
				milestone: computeMilestoneM13a,
				task:      "LSTN-M13-04",
			},
			{
				area:      "LSTN",
				point:     "the hook admits only a listed entry, never at loopback, a forward, a shared port or rule 0's",
				pkg:       "device",
				tests:     []string{"TestBridgeListenersRuleThreeMapsAListedPortToAnOwnAddress", "TestBridgeListenersAllowAllKeepsLoopback", "TestBridgeListenersNeverAShareOrAnEmptySet"},
				remaining: "Verify rule order across the port and loopback cases.",
				milestone: computeMilestoneM13a,
				task:      "LSTN-M13-07",
			},
			{
				area:      "LSTN",
				point:     "the host delivers a listener flow as the network's traffic",
				pkg:       "device",
				tests:     []string{"TestBridgeListenersDeliverWithADeliverer", "TestBridgeSetDelivererReachesEveryNat"},
				remaining: "Check traffic attribution through every NAT instance.",
				milestone: computeMilestoneM13a,
				task:      "LSTN-M13-09",
			},
			{
				area:      "LSTN",
				point:     "publishing waits for the acknowledgment, a desktop's confirmed first list and, for a tagged sidecar, the network's statement",
				pkg:       ".",
				tests:     []string{"TestListenersComponentDesktopWaitsForItsOwnConfirmation", "TestListenersComponentTaggedWaitsForTheNetworksAcknowledgment"},
				remaining: "Exercise confirmation and tagged network acknowledgment with production persistence.",
				milestone: computeMilestoneM13a,
				task:      "LSTN-M13-10",
			},
			{
				area:      "CTRUST",
				point:     "listeners:publish acknowledged only by the person's own act, a new version asking again after its grace",
				pkg:       ".",
				tests:     []string{"TestDisclosureAckOnlyByPerson", "TestDisclosureNewVersionGrace"},
				milestone: computeMilestoneM12a,
				task:      "CTRUST-M12-01",
			},
			{
				area:      "CTRUST",
				point:     "a tagged sidecar covered only while an Owner's or Admin's statement stands",
				pkg:       ".",
				tests:     []string{"TestNetworkDisclosureCoversTaggedRunner", "TestNetworkDisclosureRefusals"},
				milestone: computeMilestoneM12a,
				task:      "CTRUST-M12-02",
			},
		},
	},
	{
		id:      "IC-22",
		summary: "an approval that exists only because a run is tainted, of kinds 23 to 27, may be the classifier's, on the requesting device, by the pinned model over every tainting input, only where auto is allowed and approvals:auto acknowledged; spendable only by its signer, never shown as a person's",
		areas:   []string{"SAFE", "CACL", "CTRUST"},
		rows: []*computeInvariantRow{
			{
				area:      "SAFE",
				point:     "scores over every input that tainted the run, an unregistered read giving inputs_unknown",
				pkg:       ".",
				tests:     []string{"TestSafetyInputsUnknownRuns"},
				remaining: "Trace each source of taint to its registered input.",
				milestone: computeMilestoneM13a,
				task:      "SAFE-M13-04",
			},
			{
				area:      "SAFE",
				point:     "auto_ok's conditions, §27.7's always-ask rules whatever the score, and the limits",
				pkg:       ".",
				tests:     []string{"TestSafetyAutoOkConditions", "TestSafetyWorkflowEleventhRequest"},
				remaining: "Check every mandatory prompt and the request count limit.",
				milestone: computeMilestoneM13a,
				task:      "SAFE-M13-06",
			},
			{
				area:      "SAFE",
				point:     "the decision on channel auto, its verdict entry journaled before the effect, spent once",
				pkg:       ".",
				tests:     []string{"TestSafetyDecisionAllowFilesTogetherAndSpendsOnce", "TestSafetyDecisionKilledBeforeTheSignatureDecidesOnce"},
				remaining: "Establish journal visibility at the effect.",
				milestone: computeMilestoneM13a,
				task:      "SAFE-M13-09",
			},
			{
				area:      "SAFE",
				point:     "an enclave's daemon deciding only its own runs' requests",
				pkg:       ".",
				tests:     []string{"TestSafetyEnclaveKnownAgent", "TestSafetyEnclaveOtherMember"},
				remaining: "Repeat the routing decisions from the enclave process.",
				milestone: computeMilestoneM14,
				task:      "SAFE-M14-01",
			},
			{
				area:      "CACL",
				point:     "an automatic decision spendable only by its signer, never at a gate or for a grant; an evidence list without auto forces an ask",
				pkg:       ".",
				tests:     []string{"TestAutoDecisionSpendRules", "TestEvidenceListWithoutAutoForcesAsk", "TestAutoCapableEnclaveOwnRunsOnly"},
				milestone: computeMilestoneM13a,
				task:      "CACL-M13-01",
			},
			{
				area:      "CACL",
				point:     "version 3 on channel auto only; the auto fields only on their kinds",
				pkg:       ".",
				tests:     []string{"TestDecisionVersion3ChannelAutoOnly", "TestAutoFieldsOnlyOnKinds23To26"},
				milestone: computeMilestoneM12a,
				task:      "CACL-M12-01",
			},
			{
				area:      "CTRUST",
				point:     "approvals:auto acknowledged only by the person's own act",
				pkg:       ".",
				tests:     []string{"TestDisclosureAckOnlyByPerson"},
				milestone: computeMilestoneM12a,
				task:      "CTRUST-M12-01",
			},
		},
	},
	{
		id:      "IC-23",
		summary: "an agents' enclave's incarnation is one of its sponsor's devices, admitted by the sponsor's verifying untagged device, signing nothing but its own, revoked at its stop, its container holding none of the daemon's secrets; the indexer enclave is no member's device",
		areas:   []string{"ENC", "CACL"},
		rows: []*computeInvariantRow{
			{
				area:      "ENC",
				point:     "the admission names the sponsor, signed by the sponsor's verifying untagged device; a SponsorSet naming it refused",
				pkg:       ".",
				tests:     []string{"TestEnclaveAdmissionSigners", "TestEnclaveAdmissionShape", "TestEnclaveSponsorSetRefused"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-03",
			},
			{
				area:      "ENC",
				point:     "the daemon signs nothing but its own and reads only the sponsor's settings",
				pkg:       ".",
				tests:     []string{"TestEnclaveDaemonSignsNothingButItsOwn", "TestEnclaveDaemonReadsSponsorSettingsOnly"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-15",
			},
			{
				area:      "ENC",
				point:     "no device takes the enclave's version of the sponsor's settings",
				pkg:       ".",
				tests:     []string{"TestEnclaveSettingsIgnoresEnclaveWriter"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-02",
			},
			{
				area:      "ENC",
				point:     "its stop, loss or compromise revokes it, every repo it read moving to a new generation",
				pkg:       ".",
				tests:     []string{"TestEnclaveLostRevokedByHousekeeping", "TestEnclaveStoppedRoomIsRevoked", "TestAgentsEnclaveSponsorSuspendsIt"},
				remaining: "Verify rotation across all previously readable repositories.",
				milestone: computeMilestoneM14,
				task:      "ENC-M14-24",
			},
			{
				area:      "ENC",
				point:     "the agents' container holds none of the daemon's keys, tokens or link secrets",
				pkg:       ".",
				tests:     []string{"TestEnclaveContainerHoldsNoSecret"},
				milestone: computeMilestoneM14,
				task:      "ENC-M14-13",
			},
			{
				area:      "CACL",
				point:     "bit 3's predicates: an agents' enclave signs no consent, admission or tag",
				pkg:       ".",
				tests:     []string{"TestConsentSignersRefuseBit3", "TestAdmissionSignersRefuseBit3", "TestCanApplyTagRefusesBit3", "TestPredicatesFromRowsAlone"},
				milestone: computeMilestoneM13a,
				task:      "CACL-M13-01",
			},
			{
				area:      "CACL",
				point:     "evs_member and mailbox_seat; the gkm form's signers refuse bit 3",
				pkg:       ".",
				tests:     []string{"TestGkmFormSignerRefusesEnclaveAdmission", "TestAgentsEnclaveCreatesItsAgentRepo", "TestEvsMemberFollowsSignedSponsorAdmission", "TestEvsMemberRequiresScopedConsent", "TestIndexerGrantSeatsOnlyThatMailbox"},
				remaining: "Check membership, consent, the seat and signer together.",
				milestone: computeMilestoneM14,
				task:      "CACL-M14-01",
			},
		},
	},
	{
		id:      "IC-24",
		summary: "a support message, its bundle and its files leave only for the verified policy's feedback host over TLS, from a support client; an agent's holds nothing the secret scan matches and goes without a person only from a clean run; the bundle holds only the registry's codes and fields",
		areas:   []string{"SUP", "ATTEST", "SAFE", "CTRUST"},
		rows: []*computeInvariantRow{
			{
				area:      "SUP",
				point:     "a message posted only to the policy's host over TLS, the policy's line read strictly",
				pkg:       ".",
				tests:     []string{"TestSupportPostsOnlyToThePolicysHostOverTls", "TestSupportPolicyLineParsesStrictly"},
				milestone: computeMilestoneM13b,
				task:      "support-skill",
			},
			{
				area:      "SUP",
				point:     "an agent's message holding a secret refused; a clean run's goes without a person; any other files kind 27",
				pkg:       ".",
				tests:     []string{"TestSupportRefusesAnAgentsSecretAndWarnsThePerson", "TestSupportCleanHarnessRunsMessageGoesWithoutApproval", "TestSupportOutwardMessagesFileKind27"},
				milestone: computeMilestoneM13b,
				task:      "support-skill",
			},
			{
				area:      "SUP",
				point:     "nothing sent without the current disclosure's acknowledgment",
				pkg:       ".",
				tests:     []string{"TestSupportRefusesWithoutTheCurrentDisclosure"},
				milestone: computeMilestoneM13b,
				task:      "support-skill",
			},
			{
				area:      "SUP",
				point:     "the support log's ring and bundles hold only the registry's codes and enumerated fields",
				pkg:       ".",
				tests:     []string{"TestSupportLogCanaryCorpusLeavesNoByteInARingOrABundle", "TestSupportLogRefusesAndCountsFieldsTheCodeDoesNotDeclare"},
				milestone: computeMilestoneM11,
				task:      "support-skill",
			},
			{
				area:      "SUP",
				point:     "the tools stay unlisted while the release's switch is off",
				pkg:       "mcp",
				tests:     []string{"TestSupportToolsStayUnlistedWhileTheReleaseSwitchIsOff"},
				milestone: computeMilestoneM13b,
				task:      "support-skill",
			},
			{
				area:      "ATTEST",
				point:     "the host read only from the newest verified policy's support line, kept verbatim",
				pkg:       ".",
				tests:     []string{"TestSidecarSupportReadsThePolicysSupportLine", "TestComputePolicySupportLineSurvivesVerbatim"},
				milestone: computeMilestoneM12a,
				task:      "ATTEST-M12-02",
			},
			{
				area:      "SAFE",
				point:     "a tainted run's message decided by the classifier only under IC-22's rules",
				pkg:       ".",
				tests:     []string{"TestSafetyAutoOkSupportMessageFromTheHarnessAlone"},
				remaining: "Check the other restrictions of IC-22 for support calls.",
				milestone: computeMilestoneM13a,
				task:      "SAFE-M13-09",
			},
			{
				area:      "CTRUST",
				point:     "the secret scan refuses a message holding a compute credential the device holds",
				pkg:       ".",
				tests:     []string{"TestComputeCustodyInSupportScan", "TestComputeCustodyCredentialMatched"},
				milestone: computeMilestoneM13a,
				task:      "CTRUST-M13-01",
			},
		},
	},
	{
		id:      "IC-25",
		summary: "a run for an attached session travels only between its member's own devices as §20.7 thread messages and its offers live only in their vault; the session's daemon takes it only from their untagged devices or agents' enclave; a tainted run's request is kind 24; only the person answers its prompts; the harness's plan pays",
		areas:   []string{"HARN", "SKILL", "CACL"},
		rows: []*computeInvariantRow{
			{
				area:      "HARN",
				point:     "a request, steer, stop or answer taken only from a push of the session's member's untagged device or agents' enclave, every other writer refused",
				pkg:       ".",
				tests:     []string{"TestAttachedRelayAndOrigin", "TestAttachedCrossedMessages"},
				remaining: "Check signature and membership across all message types, including crossed messages.",
				milestone: computeMilestoneM11,
				task:      "HARN-M11-11",
			},
			{
				area:      "HARN",
				point:     "a session's offers written only to its member's vault, by its daemon",
				pkg:       ".",
				tests:     []string{"TestAttachedOfferedBefore", "TestAttachedOfferEndsWithBinding"},
				remaining: "Verify that only the member vault receives the offer.",
				milestone: computeMilestoneM11,
				task:      "HARN-M11-11",
			},
			{
				area:      "HARN",
				point:     "a relayed prompt answered only through the person's input path, one answer a prompt, never always-allow",
				pkg:       ".",
				tests:     []string{"TestAttachedAnswerStaysWithPrompt", "TestAttachedRelayPromptOnce"},
				remaining: "Bind a single answer to the prompt and exclude standing approvals.",
				milestone: computeMilestoneM11,
				task:      "HARN-M11-12",
			},
			{
				area:      "SKILL",
				point:     "a run's request, updates and result only as run messages in a thread with the session's agent",
				pkg:       ".",
				tests:     []string{"TestAttachedQueuedDispatch", "TestAttachedCrossedMessages"},
				remaining: "Follow queued and crossed work through the intended thread to its result.",
				milestone: computeMilestoneM11,
				task:      "SKILL-M11-09",
			},
			{
				area:      "CACL",
				point:     "a tainted run's run or steer files kind 24, which the classifier never decides",
				pkg:       ".",
				tests:     []string{"TestEnclaveTaintedRunFilesKind24"},
				remaining: "Verify that the classifier cannot complete the decision.",
				milestone: computeMilestoneM11,
				task:      "CACL-M11-06",
			},
		},
	},
	{
		id:      "IC-26",
		summary: "a value on the person's redaction list as redact, and every match of URnetwork's credential formats or a PEM private key, reaches no model call's context, record entry, event or screen once the redactor has seen it, in any form it decodes; the Harness puts it back only into ur's own call to its own service, never a command; a value sealed before it was listed is rewritten on every holder",
		areas:   []string{"SCRUB"},
		rows: []*computeInvariantRow{
			{
				area:      "SCRUB",
				point:     "before each model call a listed value and ur's own formats become markers, in every form the redactor decodes, a streamed tail held back until it has seen it",
				pkg:       ".",
				tests:     []string{"TestScrubDecodedFormsAreFound", "TestScrubFindsAValueAcrossTheLinesOfItsEncoding", "TestRedactionsValueParamsAreSecret"},
				remaining: "Compare text sent to the model across all representations and calls.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "SCRUB",
				point:     "a marker put back from the run's fills only into ur's own call to its value's own service, never into a command, any other destination refused",
				pkg:       ".",
				tests:     []string{"TestScrubFillsGoOnlyToTheirService", "TestScrubAmbiguousMarkerRefusesFill"},
				remaining: "Check service scope and ambiguous markers together.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "SCRUB",
				point:     "a redaction rewrites every entry that holds the value, on every holder of the person's history, done when each confirms",
				pkg:       ".",
				tests:     []string{"TestScrubRecordReplacement", "TestScrubConfirmFoldTakesOnlyARewritersRescan", "TestRedactionKeyReachesEveryDevice"},
				remaining: "Verify that every holder rescans the full history.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-27",
		summary: "a human-only value is typed only into ur's own dialog, behind the person's presence, and reaches only the command its call runs in the person's attested enclave, on an fd or stdin to a process the agents can't trace or read, or the host the dialog names in a service_call over TLS; never a model, an environment variable, a record entry, a log, a transcript, a screen or a process on the person's phones and computers",
		areas:   []string{"HUMAN"},
		rows: []*computeInvariantRow{
			{
				area:      "HUMAN",
				point:     "a stand-in's value typed only into ur's own dialog on the device the person is at, its Submit needing the device's presence check",
				pkg:       ".",
				tests:     []string{"TestDaemonHumanInputTakesOnlyWhatWasShown", "TestDaemonHumanInputMethodsArePersonOnly", "TestHumanInputDeviceProof", "TestHumanInputDeviceRefusal"},
				remaining: "Match the shown input, human-only method and device-presence proof.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "HUMAN",
				point:     "the value sealed to the person's attested enclave and passed on an fd or stdin to a sandbox user the agents can't trace or read, or filled in a service_call to the host the dialog names; ur bash refused anywhere but the person's enclaves",
				pkg:       ".",
				tests:     []string{"TestHumanPrivateSeal", "TestSshPrivateCommand", "TestHumanEnclaveDefault"},
				remaining: "Trace the final delivery into the intended process.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "HUMAN",
				point:     "the record, logs, transcripts, events and Coverage keep the stand-in and that the person answered, never the value",
				pkg:       ".",
				tests:     []string{"TestHumanInputRecordTellsHowFilled", "TestHumanInputRunEndErases", "TestHumanInputUnrecordedAnswerFillsNothing"},
				remaining: "Include logs, coverage output and the persisted transcript.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-28",
		summary: "ur install, ur uninstall, ur setup, ur doctor and the uninstall scripts run no harness's own program; change only what their one preview showed and the person approved, or what --yes approved from a caller with no harness process among its ancestors; and delete no data without the person's yes, a store held only on the device not without owner decision 816's confirmation",
		areas:   []string{"INST"},
		rows: []*computeInvariantRow{
			{
				area:      "INST",
				point:     "detection finds a harness by its program's file status, a link's target read from the link, its app and its configuration, from the release's table of places, and runs none of them",
				pkg:       "cli",
				tests:     []string{"TestInstallChecklistFindsWithoutRunning", "TestInstallChecklistGrokNativeAndLinkedConfig", "TestInstallChecklistProjectLink"},
				remaining: "Check linked paths and detection without execution for each install type.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "INST",
				point:     "ur install, ur uninstall and ur doctor write nothing before their one preview and the person's approval on /dev/tty, or --yes without a terminal; --yes refused to a caller with a harness process among its ancestors",
				pkg:       "cli",
				tests:     []string{"TestUrInstallClaudePluginPreview", "TestInstallChecklistNamesReadersOnApproval", "TestDoctorRepairsStableHarness"},
				remaining: "Compare touched paths before consent, after decline and after repair.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "INST",
				point:     "data kept unless the person says otherwise: --purge signs the device out first, <state> never deleted by path, a store held only on the device deleted only after owner decision 816's confirmation, which no flag skips; ur doctor deletes none",
				pkg:       "cli",
				tests:     []string{"TestUninstallHarnessRestoresAndRevokes", "TestUrUninstallDaemonRefusedWhileAStoreDesignationStands", "TestUrUninstallDaemonPurgeRefusedWhileTheAppRunsTheDaemon"},
				remaining: "Verify purge order and ownership of retained data across installers.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-29",
		summary: "a file's name, path or link reaches only a reader of the file: a repo's names partition only as that repo's sealed index files, the daemon's own names index never off its device, links and turn documents only inside the author's vault, and a link resolves only by its reader's own access check; and only the person's own act opens an editor on a file or saves, shares or exports it through open, never an agent's",
		areas:   []string{"FILE", "OPEN"},
		rows: []*computeInvariantRow{
			{
				area:      "FILE",
				point:     "a repo's names partition leaves the device only as that repo's sealed index files, and the daemon's own names index of workspaces and folders never leaves its device",
				pkg:       ".",
				tests:     []string{"TestFileNamesCacheKeepsTheMostRecentRepos", "TestFileNamesCachePutsNamesAwayFromMemoryToo", "TestFileNamesMaskPassesEveryMatch"},
				remaining: "Verify the repository-specific sealed storage.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "FILE",
				point:     "file links and turn documents sit only inside the author's vault, in the entries that hold their text, and a link resolves only by its reader's own access check, a file the reader can't open never named",
				pkg:       ".",
				tests:     []string{"TestFileLinkForkSameItem", "TestFileLinkPrivateEgress", "TestFileEditorMakesTheVaultItsDraftsNeed"},
				remaining: "Follow author and reader identity from the turn through the vault and export.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "OPEN",
				point:     "an editor opens on a file, and a save, Share or Export goes through, only at the person's own act in ur's UI or at their keypress in the console, never an agent's call; no agent has an open tool",
				pkg:       ".",
				tests:     []string{"TestFileEditorSettlesOnlyThePersonsSave", "TestFileEditorPendingSaveRestart", "TestFileDocumentSaveWithoutAnAnswer"},
				remaining: "Check the person's action on save, share, export and restart.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-30",
		summary: "a tag the picker shows comes only from the release's signed projections or the signed policy's measurements, computed on the device at its release's prices; a person's picks, task types, filters and taps leave their devices only sealed in the vault; and no run's model or mentor changes but by the person's own act",
		areas:   []string{"PICK"},
		rows: []*computeInvariantRow{
			{
				area:      "PICK",
				point:     "each tag is computed on the device at its release's prices from the release's signed projections or the signed policy's measured counts alone, never from a person's own runs",
				pkg:       ".",
				tests:     []string{"TestPickerMeasuredReplacement", "TestPickerGate", "TestPickerPublicReport"},
				remaining: "Compare every displayed measurement with its signed projection and prices.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "PICK",
				point:     "a person's picks, task types, filters and taps leave their devices only sealed in the vault, in the models key's picks, and no call names a task type, a pick or a tag",
				pkg:       ".",
				tests:     []string{"TestPageHostPickerAndPick", "TestInferPickerModelPicks"},
				remaining: "Check persistence and transport of private choices.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:  "PICK",
				point: "a run's model and mentor change only by the person's own pick, never by a recommendation, a tag, an agent or a process with a harness ancestor; agent_launch takes no mentor",
				pkg:   ".",
				tests: []string{"TestInferPickerModelPicks"},
				also: []computeInvariantPackage{
					{pkg: "cli", tests: []string{"TestUrHarnessConsolePickerRecommendation"}},
				},
				remaining: "Verify that recommendations cannot change the chosen model or mentor.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-31",
		summary: "a template's run is done only by its checks' machine output, which the Harness reads outside the agents' container with the base commit's copy of their config, rules, baselines and thresholds; never by an exit code alone or the agent's own word",
		areas:   []string{"TMPL"},
		rows: []*computeInvariantRow{
			{
				area:      "TMPL",
				point:     "each check's machine output is read by the Harness outside the agents' container, the base commit's copy of its config, rules, baselines, thresholds and quarantine laid over the run's tree before each check",
				pkg:       ".",
				tests:     []string{"TestProgramTemplateControlOverlay", "TestProgramTemplateFailedChecks"},
				remaining: "Verify the reader, held controls and checkout used to obtain machine results.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "TMPL",
				point:     "an exit code is evidence only: exit 0 with findings fails, and the agent's own word that it is done decides nothing",
				pkg:       ".",
				tests:     []string{"TestProgramTemplateAggregateGate", "TestProgramTemplateFailedChecks", "TestProgramTemplateAgentLeavesFinding"},
				remaining: "Check exit zero with findings and premature completion together.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-32",
		summary: "no template run pushes a change that weakens a check: a suppression added or widened; a check's config, a CI file or a lockfile changed beyond the fix; a threshold or budget lowered; a baseline, ignore list or quarantine grown; or a test removed, skipped or focused; only a \"Changes checks:\" pull request of its own proposes such a change, for the person to merge, besides a suppression the person allowed by name",
		areas:   []string{"TMPL"},
		rows: []*computeInvariantRow{
			{
				area:      "TMPL",
				point:     "the guard compares the run's branch with the base commit and refuses before the push a suppression added or widened, a check's config, CI file or lockfile changed beyond the fix, a threshold or budget lowered, a baseline, ignore list or quarantine grown, or a test removed, skipped or focused",
				pkg:       ".",
				tests:     []string{"TestProgramTemplateGuardHoldsEverySetting", "TestProgramTemplateGuardDirectives", "TestTemplateBranchBringsNoDroppedSuppressionBack"},
				remaining: "Compare base and proposal for all supported controls and suppressions.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "TMPL",
				point:     "a change to the checks goes only in a \"Changes checks:\" pull request of its own, apart from any fix, for the person to merge or close; a suppression passes only where the person allowed it by name",
				pkg:       ".",
				tests:     []string{"TestTemplateProposesAQuarantineOfItsOwn", "TestTemplateProposesNothingItCannotNameOrOwn"},
				remaining: "Verify independence of the proposed check change from the proposed fix.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-33",
		summary: "a template's run pushes only branches under ur/<template>/, and opens or updates only its own pull requests, in the repositories its approval names; it never pushes to a default or protected branch, merges, or changes a repository's settings, branch protection or required checks",
		areas:   []string{"TMPL"},
		rows: []*computeInvariantRow{
			{
				area:      "TMPL",
				point:     "a run pushes only branches under ur/<template>/ in the repositories its kind 29 approval names, and opens or updates only its own pull requests, each from a run that read untrusted input waiting for the person's tap",
				pkg:       ".",
				tests:     []string{"TestTemplateOutward", "TestTemplateAgentPushesNothing", "TestTemplatePullOpensMarksAndUpdatesOneDraft"},
				remaining: "Check branch prefixes, repository approval and the existing draft together.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "TMPL",
				point:     "no push to a default or protected branch, no merge, and no change to a repository's settings, branch protection or required checks, whatever a program's standing approval includes",
				pkg:       ".",
				tests:     []string{"TestTemplatePullLeavesADraftItMayNotMark", "TestTemplateBranchHoldsTheRunsChangeAlone"},
				remaining: "Check branch protection and repository settings independently of drafts.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-34",
		summary: "every tool a template installs or runs is pinned to an exact version and verified by its checksum or signature before it runs, with its telemetry off; and nothing of a template's checks, findings, marks, runs or evals reaches a URnetwork server",
		areas:   []string{"TMPL"},
		rows: []*computeInvariantRow{
			{
				area:      "TMPL",
				point:     "each tool is pinned to an exact version and verified by its checksum or signature before it runs, a tampered one refused, with its telemetry off",
				pkg:       ".",
				tests:     []string{"TestProgramTemplatePinsInArchive", "TestProgramTemplatePinsRefused", "TestProgramTemplatePinsOffered", "TestProgramTemplateLicences", "TestProgramTemplateReleaseLeavesOutARefusedTool"},
				remaining: "Check archive, tool pin, licence and execution across version changes.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "TMPL",
				point:     "a template's previews, checks, findings, marks, runs and eval reports stay on the person's devices, their enclave and their vault, and no call to a URnetwork server carries them",
				pkg:       ".",
				tests:     []string{"TestProgramTemplatePrivateScope", "TestProgramTemplatePrivateFinding", "TestProgramTemplatePrivateEvaluation"},
				remaining: "Check storage and recipients of previews, findings and evaluations.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-35",
		summary: "every limit that can end a run is shown to the model before it binds: its turn cap, its budgets, its deadline, its no-progress and cost stops and a command's time limit, on the meter, in its prompt or in the tool's description; the Harness enforces no other",
		areas:   []string{"HSTR"},
		rows: []*computeInvariantRow{
			{
				area:      "HSTR",
				point:     "the meter shows the turn cap, the smallest budget left, the deadline, and the turns without progress once they count, and a cost stop as the budget it is, before any of them binds, at both strengths",
				pkg:       ".",
				tests:     []string{"TestHarnessTurnMeterFormatAndBilling", "TestHarnessTurnMeterPicksSmallestObservedBudget", "TestHarnessProgressMeterStopsOnlyAtTheShownLimit"},
				remaining: "Compare the visible turn and budget values with the binding limits.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "HSTR",
				point:     "a limit the meter can't show is in the prompt or the tool's description, a command's time limit among them, and a run never ends on a limit the model was not shown",
				pkg:       ".",
				tests:     []string{"TestHarnessStrengthCountsTheWeakPromptInTheToolBudget", "TestHarnessRunBudgetWeakTurnCap"},
				remaining: "Verify the model sees the remaining command and no-progress limits.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-36",
		summary: "no agent on a person's device runs a shell or starts a process: a weak harness's ur tool runs only sidecar's built-in commands, in the Harness's own process, each through every check of the typed tool whose handler it calls",
		areas:   []string{"HSTR"},
		rows: []*computeInvariantRow{
			{
				area:      "HSTR",
				point:     "ur parses one command line with the CLI's own parser, argv words and quotes only, and runs the built-in command's own handler in the Harness's process: never a shell, a process or the ur binary",
				pkg:       ".",
				tests:     []string{"TestHarnessUrArguments", "TestHarnessUrRefusesTheTeamsSessions", "TestHarnessUrCommandThroughRun"},
				remaining: "Check the parser used by each typed operation and command.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "HSTR",
				point:     "each ur command passes every check its typed tool makes, its tier and approval kind, the taint its reads give, its outward actions' rules and the stand-ins only the person's dialog fills, since it calls the same handler",
				pkg:       ".",
				tests:     []string{"TestHarnessUrKeepsGateAndTaint", "TestHarnessUrCommandKeys"},
				remaining: "Check operation gating and taint parity across interfaces.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-37",
		summary: "an imported pack's code runs only in its import's container, never on a device, in a Harness's prompt or in another enclave; its setup reaches only the hosts its approval named, with no socket, token or secret; after setup the network's default egress, so §7.8's private-data rule binds it",
		areas:   []string{"IMP"},
		rows: []*computeInvariantRow{
			{
				area:      "IMP",
				point:     "setup's second phase runs in the import's container with no container socket, gateway token or secret, its network only the setup hosts through the daemon's resolver, on TCP 443; then the network's default egress, unless the person narrowed it",
				pkg:       ".",
				tests:     []string{"TestProgramImportSetup", "TestProgramImportSetupStopsBeforePlacement", "TestProgramImportGate"},
				remaining: "Verify the phase-two container environment on the launch platform.",
				milestone: computeMilestoneSecondPass,
				task:      "E",
			},
			{
				area:  "IMP",
				point: "detection on the device reads a pack's files as data and runs nothing, and ur install places a pack and trusts its folder and hooks only in the import's container, never on a person's device or in a Harness's prompt",
				pkg:   ".",
				tests: []string{"TestProgramImportTreeDigest"},
				also: []computeInvariantPackage{
					{pkg: "cli", tests: []string{"TestUrImportReviewAndGet"}},
				},
				remaining: "Check installer detection without execution.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-38",
		summary: "an import runs only the commit, tree and values its approval named: the tree digest checked before setup and the snapshot's at each start; anything new only through the person's Update, as a diff; its licence checked at install and each update, never after; a delisting a warning that reports nothing",
		areas:   []string{"IMP"},
		rows: []*computeInvariantRow{
			{
				area:      "IMP",
				point:     "the enclave checks the pinned commit's tree digest and each folder's licence against the expected one before anything is placed, and the snapshot's digest at each start, a mismatch failing the import or the start",
				pkg:       ".",
				tests:     []string{"TestProgramImportTreeDigest", "TestProgramImportTreeNamesThatClash", "TestProgramImportLicenceTerms"},
				remaining: "Bind content and licence to the approved commit before enclave setup.",
				milestone: computeMilestoneSecondPass,
				task:      "E",
			},
			{
				area:      "IMP",
				point:     "an upstream change, a re-pin or a share reaches an import only through the person's Update, a diff with one approval; a licence is checked only at install and each update; a delisting is matched on each device as a warning, nothing reported back",
				pkg:       ".",
				tests:     []string{"TestProgramImportTransition", "TestProgramImportApproval"},
				remaining: "Check renewed approval on re-pin, update and sharing.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-39",
		summary: "an import's messages reach only the person without an approval: its sends to other agents are kind 24, its pull requests kind 26, and its writes outside its own branches park for the person",
		areas:   []string{"IMP"},
		rows: []*computeInvariantRow{
			{
				area:      "IMP",
				point:     "an import's agent_send, agent_prompt, agent_launch and agent_broadcast are kind 24 whatever the receiver, and its pull requests kind 26, which the Harness, never the import, pushes and opens after the tap",
				pkg:       ".",
				tests:     []string{"TestImportTalkUsesExactSession", "TestAgentSendStartsAStoppedImport"},
				remaining: "Match each outbound operation to its consent kind.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "IMP",
				point:     "in the first version an import's writes outside its own branches, an EVS write, a mail send, a calendar or service write, park for the person whatever their tier",
				pkg:       ".",
				tests:     []string{"TestProgramImportWritePark", "TestProgramImportPrivateRead"},
				remaining: "Verify the approval path for every external destination.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-40",
		summary: "no direct-call overrun metric, dashboard query or monitor alert carries a network, member, sidecar, agent, account, request or charge id, hashed or not: each counts by provider and model alone, and the monitor counts networks inside PostgreSQL without naming them",
		areas:   []string{"OVR"},
		rows: []*computeInvariantRow{
			{
				area:  "OVR",
				point: "the broker counts direct calls settled, mismatched and overrun, the amounts overrun and the questions' answers and pauses through Env.Metrics(), labelled by provider and model, or provider and answer, a model outside the catalog as other, never by an id",
				repo:  computeInvariantRepoServer,
				pkg:   "computet3",
				tests: []string{"TestDirectOverrunDashboardCounters"},
				also: []computeInvariantPackage{
					{pkg: "sidecarhost", tests: []string{"TestMetricsRefuseIdentityLabels"}},
				},
				remaining: "Compare dimensions emitted by the broker with the counter totals.",
				milestone: computeMilestoneSecondPass,
				task:      "C",
			},
			{
				area:  "OVR",
				point: "the inference dashboard reads only the five counters, and no expression or description holds an id",
				repo:  computeInvariantRepoServer,
				pkg:   "grafana",
				tests: []string{"TestInferenceDashboard", "TestInferenceDashboardFirstCount"},
				also: []computeInvariantPackage{
					{pkg: "computet3", tests: []string{"TestDirectOverrunDashboardCounters"}},
				},
				remaining: "Verify the dashboard queries and handling of the first count.",
				milestone: computeMilestoneSecondPass,
				task:      "C",
			},
			{
				area:      "OVR",
				point:     "the inference-overruns probe counts networks inside PostgreSQL, and no alert, target or symptom carries an id planted in the charge rows",
				repo:      computeInvariantRepoServer,
				pkg:       "monitor",
				tests:     []string{"TestInferenceOverrunsRegistrationAndGate", "TestInferenceOverrunsByProviderAndPrivacy", "TestInferenceOverrunsDollarBoundary"},
				remaining: "Check emitted alerts against the aggregate calculation.",
				milestone: computeMilestoneSecondPass,
				task:      "C",
			},
		},
	},
	{
		id:      "IC-41",
		summary: "ur update installs only a release whose sums both release keys sign, checked against the keys built into the running ur, never one older than it runs, and writes no file a package owns",
		areas:   []string{"UPD"},
		rows: []*computeInvariantRow{
			{
				area:      "UPD",
				point:     "nothing is used until the RSA-4096 key's SSH signature and the ML-DSA-87 signature over the sums both verify under the keys built into the running ur, never the keys ur.io publishes, with latest.json and the needed file listed in them; a new key pair only through key statements read in order; a statement or release below the floor, or below the running release, refused",
				pkg:       "cli",
				tests:     []string{"TestUpdateRefusesAnythingButBothSignatures", "TestUpdateKeepsNothingOfAnUnsignedRelease"},
				remaining: "Verify both approvals through the shipped update command.",
				milestone: computeMilestoneM6Updates,
				task:      "updates",
			},
			{
				area:      "UPD",
				point:     "ur update unpacks nothing until the archive's second check in root's folder, switches a script install by one rename and back on a failed self-test, and updates a package install only through its own manager under sudo, writing no file the package owns",
				pkg:       "cli",
				tests:     []string{"TestUpdateScriptInstallUpdatesAfterOneYes", "TestUpdatePackageInstallsThroughTheirManagers"},
				remaining: "Check the final recheck and switch on a disposable target.",
				milestone: computeMilestoneM6Updates,
				task:      "updates",
			},
		},
	},
	{
		id:      "IC-42",
		summary: "sidecar never reads, holds, copies or moves a Google login, and starts no Antigravity for a Google AI plan",
		areas:   []string{"GPLAN"},
		rows: []*computeInvariantRow{
			{
				area:      "GPLAN",
				point:     "no Google AI plan is offered: a policy whose plans line defines one is refused whole, with a login's fields or as whole tasks, and so is its disclosure's id",
				pkg:       ".",
				tests:     []string{"TestPlanDefinitionRefusesInvalidLine", "TestPlanModelStrengthDefinition", "TestComputeDisclosureIdParse"},
				milestone: computeMilestoneM12a,
				task:      "H",
			},
			{
				area:      "GPLAN",
				point:     "ur plan takes ChatGPT and Grok alone: with google it asks nothing, shows no notice and calls nothing",
				pkg:       "cli",
				tests:     []string{"TestPlanConnectTakesItsTwoPlansAlone"},
				milestone: computeMilestoneM12a,
				task:      "H",
			},
			{
				area:      "GPLAN",
				point:     "sidecar opens no file of the login of a person's own Antigravity and carries none across machines, also when a run is sent to its open session",
				pkg:       "cli",
				tests:     []string{"TestPlanConnectTakesItsTwoPlansAlone"},
				remaining: "Verify file access from other install and import paths.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-43",
		summary: "while the person's tee_only is on, or the network's assurance_floor is above none, nothing sidecar hands a model reaches one the floor refuses: no model call; no run sent to an attached session, checked on the asking device and by the session's daemon; no MCP result to a session whose harness process holds no gateway run handle; and no agent's message to support without the person's own approval",
		areas:   []string{"INFER", "FL"},
		rows: []*computeInvariantRow{
			{
				area:      "INFER",
				point:     "a remote model below the network's assurance_floor is refused by the router's checks, rule floor, and one below the person's tee_only, rule tee_only, before the call leaves the device",
				pkg:       ".",
				tests:     []string{"TestCheckRemoteBelowFloorRefused"},
				milestone: computeMilestoneM11,
				task:      "INFER-M11-03",
			},
			{
				area:      "FL",
				point:     "a run sidecar sends to an attached session passes the person's allow and tee_only and the network's providers and assurance_floor on the asking device before its thread opens, model_refused naming the rule and nothing leaving the device, and again in the session's daemon before it delivers and when a queued run starts, refused naming the rule",
				pkg:       ".",
				tests:     []string{"TestAttachedFinishFloorChange", "TestAttachedQueuedFloorChange", "TestAttachedSessionClaimFloor"},
				remaining: "Check policy changes before delivery, including queued work.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "FL",
				point:     "under tee_only or a floor above none, every R tool's result and ur:// resource read goes only to a session whose harness process holds a gateway run handle, the router checking each of its calls against the floor; any other session gets model_refused naming the rule and the fix, and ur status names it",
				pkg:       "mcp",
				tests:     []string{"TestMcpReadFloorOnAGatewayHarness", "TestMcpReadFloorRechecksAfterTool", "TestMcpResourceFloorRechecksAtDelivery"},
				remaining: "Check the floor on tool results and resource delivery.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:  "FL",
				point: "under tee_only or a floor above none, an agent's message to support is kind 27, rule floor, which only the person decides, its card saying first that support's triage gives it to Anthropic's model",
				pkg:   ".",
				tests: []string{"TestSafetyAutoOkSupportMessageFromTheHarnessAlone"},
				also: []computeInvariantPackage{
					{pkg: "cli", tests: []string{"TestUrSupportAutoIsThePersonsConfirmedAct"}},
				},
				remaining: "Compare support decisions with the floor and policy settings.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
	{
		id:      "IC-44",
		summary: "no improvement loop edits its guards or its judges, and a shared change reaches people only in a signed policy or release after held-out checks",
		areas:   []string{"HIMP"},
		rows: []*computeInvariantRow{
			{
				area:      "HIMP",
				point:     "before running a candidate, the pipeline checks the pinned set against its release hashes and refuses any change, including edits to the checkers or budget",
				pkg:       "bench",
				tests:     []string{"TestReadRefuses", "TestOnlyTheTuningSetShips", "TestTwoBuildsAreTheSame"},
				remaining: "Compare all pinned pipeline inputs before a candidate runs.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
			{
				area:      "HIMP",
				point:     "the Harness changes rules and skills only through the person's acceptance, and refinement remains within one run of a program whose owner enabled it",
				pkg:       ".",
				tests:     []string{"TestProgramRefineReviewAndFreshImport", "TestProgramRefineCopiedProbesAndOneDelivery", "TestProgramRefinePinsEffectiveToolsAndModel"},
				remaining: "Verify approval of durable changes and isolation of single-run refinements.",
				milestone: computeMilestoneSecondPass,
				task:      "H",
			},
		},
	},
}

// Whether name is one go test runs: Test, then nothing or a character no lowercase letter (go help testfunc).
func computeInvariantTestName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Test")
	if !ok {
		return false
	}
	first, _ := utf8.DecodeRuneInString(rest)
	return rest == "" || !unicode.IsLower(first)
}

// Fail the check on any finding. Report the status of each package separately.
type computeInvariantReport struct {
	findings []string
	status   []string
}

// The top-level Test functions of the package in directory, by name: each _test.go file there parsed, none built. Not
// found, for a directory that does not exist; a finding for each file that does not parse, or a directory unread.
func computeInvariantPackageTests(directory string) (map[string]bool, bool, []string) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, []string{fmt.Sprintf("%s: %v", directory, err)}
	}
	// func TestXxx(t *testing.T), with no receiver, type parameters or results: never a method, a subtest or TestMain
	isTest := func(function *ast.FuncDecl) bool {
		if function.Recv != nil || function.Type.TypeParams != nil || !computeInvariantTestName(function.Name.Name) {
			return false
		}
		if function.Type.Results != nil && 0 < len(function.Type.Results.List) {
			return false
		}
		params := function.Type.Params.List
		if len(params) != 1 || 1 < len(params[0].Names) {
			return false
		}
		star, ok := params[0].Type.(*ast.StarExpr)
		if !ok {
			return false
		}
		selector, ok := star.X.(*ast.SelectorExpr)
		return ok && selector.Sel.Name == "T"
	}
	tests := map[string]bool{}
	findings := []string{}
	fileSet := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		// go ignores a file whose name starts with . or _
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		filePath := filepath.Join(directory, name)
		file, err := parser.ParseFile(fileSet, filePath, nil, parser.SkipObjectResolution)
		if err != nil {
			findings = append(findings, fmt.Sprintf("%s does not parse, and a broken file proves nothing: %v", filePath, err))
			continue
		}
		for _, declaration := range file.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && isTest(function) {
				tests[function.Name.Name] = true
			}
		}
	}
	return tests, true, findings
}

// Read each package once. A test disappearing or moving is a source error
// even when the milestone's exit still lies ahead. No test is run here.
func checkComputeInvariants(roots map[string]string, matrix []*computeInvariant, landed computeMilestone) *computeInvariantReport {
	report := &computeInvariantReport{}
	type source struct {
		tests map[string]bool
		found bool
	}
	packages := map[string]source{}
	for _, invariant := range matrix {
		for index, row := range invariant.rows {
			label := fmt.Sprintf("%s.%d %s %s %s", invariant.id, index+1, row.area, row.task, row.milestone)
			milestone := "pending"
			if row.milestone <= landed {
				milestone = "accepted"
				if row.remaining != "" {
					report.findings = append(report.findings, label+" still needs evidence: "+row.remaining)
				}
			}
			repo := row.repo
			if repo == "" {
				repo = "sidecar"
			}
			for _, group := range row.packages() {
				if len(group.tests) == 0 {
					report.findings = append(report.findings, label+" names no test in "+group.pkg)
					continue
				}
				location := path.Join(repo, group.pkg)
				presence := "unchecked"
				root := roots[row.repo]
				if root != "" {
					directory := filepath.Join(root, filepath.FromSlash(group.pkg))
					entry, read := packages[directory]
					if !read {
						tests, found, findings := computeInvariantPackageTests(directory)
						entry = source{tests: tests, found: found}
						packages[directory] = entry
						report.findings = append(report.findings, findings...)
					}
					presence = "present"
					if !entry.found {
						presence = "absent"
						report.findings = append(report.findings, fmt.Sprintf("%s package %s does not exist in %s", label, group.pkg, repo))
					} else {
						for _, test := range group.tests {
							if !entry.tests[test] {
								presence = "incomplete"
								report.findings = append(report.findings, fmt.Sprintf("%s %s is no top-level test of %s", label, test, location))
							}
						}
					}
				}
				report.status = append(report.status, fmt.Sprintf("%s\t%s\tsource=%s\texecution=unmeasured\tmilestone=%s\t%s\t%s",
					label, location, presence, milestone, strings.Join(group.tests, ", "), row.remaining))
			}
		}
	}
	return report
}

// What is wrong with a matrix's shape: compare every row with §2.4's ids in order.
func computeInvariantStructureFindings(matrix []*computeInvariant, designIds []string) []string {
	findings := []string{}
	matrixIds := []string{}
	for _, invariant := range matrix {
		matrixIds = append(matrixIds, invariant.id)
	}
	if !slices.Equal(matrixIds, designIds) {
		findings = append(findings, fmt.Sprintf("the matrix holds %s where §2.4 holds %s, each once and in order", strings.Join(matrixIds, " "), strings.Join(designIds, " ")))
	}
	for _, invariant := range matrix {
		if invariant.summary == "" || strings.ContainsAny(invariant.summary, "\r\n") {
			findings = append(findings, fmt.Sprintf("%s needs a summary of one line", invariant.id))
		}
		if len(invariant.areas) == 0 {
			findings = append(findings, fmt.Sprintf("%s names no area", invariant.id))
		}
		for index, area := range invariant.areas {
			if !slices.Contains(computeInvariantAreaCodes, area) {
				findings = append(findings, fmt.Sprintf("%s names %s, no area of DESIGN-COMPUTE's", invariant.id, area))
			}
			if slices.Contains(invariant.areas[:index], area) {
				findings = append(findings, fmt.Sprintf("%s names %s twice", invariant.id, area))
			}
			if !slices.ContainsFunc(invariant.rows, func(row *computeInvariantRow) bool { return row.area == area }) {
				findings = append(findings, fmt.Sprintf("%s names %s and no row of it", invariant.id, area))
			}
		}
		if len(invariant.rows) == 0 {
			findings = append(findings, fmt.Sprintf("%s has no row", invariant.id))
		}
		for _, row := range invariant.rows {
			label := fmt.Sprintf("%s %s %s", invariant.id, row.area, row.task)
			if !slices.Contains(invariant.areas, row.area) {
				findings = append(findings, fmt.Sprintf("%s: a row may name only a test of an area its invariant lists", label))
			}
			if row.point == "" || strings.ContainsAny(row.point, "\r\n") {
				findings = append(findings, fmt.Sprintf("%s needs a point of one line", label))
			}
			if row.repo != "" && row.repo != computeInvariantRepoServer && row.repo != computeInvariantRepoSdk {
				findings = append(findings, fmt.Sprintf("%s: %q is no repo the matrix lists", label, row.repo))
			}
			computeOnes := computeMilestoneM11 <= row.milestone && row.milestone <= computeMilestoneSecondPass
			if !computeOnes && row.milestone != computeMilestoneM6Updates {
				findings = append(findings, fmt.Sprintf("%s: %s is no compute milestone", label, row.milestone))
			}
			if match := computeInvariantTaskPattern.FindStringSubmatch(row.task); match != nil {
				number, _ := strconv.Atoi(match[2])
				if match[1] != row.area || number != row.milestone.number() {
					findings = append(findings, fmt.Sprintf("%s: a task of %s at M%s owns no row of %s at %s", label, match[1], match[2], row.area, row.milestone))
				}
			} else if !slices.Contains(computeInvariantTrackAreas[row.task], row.area) {
				findings = append(findings, fmt.Sprintf("%s: %q is no plan task of %s, nor a track that owns its rows", label, row.task, row.area))
			}
			for _, group := range row.packages() {
				if !fs.ValidPath(group.pkg) || strings.Contains(group.pkg, "\\") {
					findings = append(findings, fmt.Sprintf("%s: %q is no package directory of its module", label, group.pkg))
				}
				if len(group.tests) == 0 {
					findings = append(findings, fmt.Sprintf("%s names no test in %s", label, group.pkg))
				}
				for index, test := range group.tests {
					if !computeInvariantTestName(test) {
						findings = append(findings, fmt.Sprintf("%s: %q is no name go test runs", label, test))
					}
					if slices.Contains(group.tests[:index], test) {
						findings = append(findings, fmt.Sprintf("%s names %s twice", label, test))
					}
				}
			}
		}
	}
	return findings
}

// Where DESIGN-COMPUTE.md is from this module's root: beside it, and one directory up on a release branch, whose module
// sits in v2026/ (§4.9), as protocol/design_fence_test.go's testComputeDesignPaths finds it.
var testComputeDesignRootPaths = []string{"DESIGN-COMPUTE.md", "../DESIGN-COMPUTE.md"}

// The lines of DESIGN-COMPUTE.md's section whose heading line is heading, up to the next heading of its level or
// above, a fenced block's lines never read as a heading.
func testComputeDesignSection(t testing.TB, heading string) []string {
	t.Helper()
	design, err := os.ReadFile(testComputeDesignRootPaths[0])
	if errors.Is(err, fs.ErrNotExist) {
		design, err = os.ReadFile(testComputeDesignRootPaths[1])
	}
	if err != nil {
		t.Fatalf("this test reads DESIGN-COMPUTE.md beside the module: %v", err)
	}
	lines := strings.Split(string(design), "\n")
	start := slices.Index(lines, heading)
	if start < 0 {
		t.Fatalf("DESIGN-COMPUTE.md has no line %q", heading)
	}
	level := len(heading) - len(strings.TrimLeft(heading, "#"))
	section := []string{}
	fenced := false
	for _, line := range lines[start+1:] {
		if strings.HasPrefix(line, "```") {
			fenced = !fenced
		}
		hashes := len(line) - len(strings.TrimLeft(line, "#"))
		if !fenced && 0 < hashes && hashes <= level && strings.HasPrefix(line[hashes:], " ") {
			break
		}
		section = append(section, line)
	}
	return section
}

// §2.4's invariant ids, in its order.
func testComputeDesignInvariantIds(t testing.TB) []string {
	t.Helper()
	pattern := regexp.MustCompile(`^- \*\*(IC-[0-9]+)\.\*\*`)
	ids := []string{}
	for _, line := range testComputeDesignSection(t, "### 2.4 Compute invariants") {
		if match := pattern.FindStringSubmatch(line); match != nil {
			ids = append(ids, match[1])
		}
	}
	if len(ids) == 0 {
		t.Fatal("§2.4 lists no invariant")
	}
	return ids
}

// Each of §2.4's invariants once and in order, each with its areas, a row for each area, and rows whose tests, tasks,
// milestones and packages are well formed.
func TestComputeInvariantsEachNamed(t *testing.T) {
	for _, finding := range computeInvariantStructureFindings(computeInvariantMatrix, testComputeDesignInvariantIds(t)) {
		t.Error(finding)
	}
}

// The server runs this file against the commits from its release lock.
// Local runs have no dependency on the layout of a developer's checkout.
var (
	computeServerRoot = flag.String("compute-server-source", "", "server source for the compute matrix")
	computeSdkRoot    = flag.String("compute-sdk-source", "", "sdk source for the compute matrix")
)

// Report the source, execution and acceptance state for each package.
func TestComputeInvariantTestsExist(t *testing.T) {
	roots := map[string]string{"": ".", computeInvariantRepoServer: *computeServerRoot, computeInvariantRepoSdk: *computeSdkRoot}
	if (*computeServerRoot == "") != (*computeSdkRoot == "") {
		t.Fatal("the release check requires both the server and SDK source")
	}
	report := checkComputeInvariants(roots, computeInvariantMatrix, computeInvariantsLanded)
	for _, finding := range report.findings {
		t.Error(finding)
	}
	for _, status := range report.status {
		t.Log(status)
	}
	if len(report.status) == 0 {
		t.Error("the check read no row")
	}
}

// The checker over a temporary module fails with one named test missing and passes once it is there.
func TestComputeInvariantCheckerFindsMissing(t *testing.T) {
	root := t.TempDir()
	write := func(name string, text string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("probe/present_test.go", "package probe\n\nimport \"testing\"\n\nfunc TestPresent(t *testing.T) {}\n")
	matrix := []*computeInvariant{{
		id:    "IC-1",
		areas: []string{"CTRUST"},
		rows: []*computeInvariantRow{{
			area:      "CTRUST",
			pkg:       "probe",
			tests:     []string{"TestPresent", "TestMissing"},
			milestone: computeMilestoneM11,
			task:      "CTRUST-M11-02",
		}},
	}}

	report := checkComputeInvariants(map[string]string{"": root}, matrix, computeMilestoneM11)
	if len(report.findings) != 1 || !strings.Contains(report.findings[0], "TestMissing") {
		t.Fatalf("missing: %q", report.findings)
	}
	if pending := checkComputeInvariants(map[string]string{"": root}, matrix, computeMilestoneM10); len(pending.findings) != 1 || !strings.Contains(pending.findings[0], "TestMissing") || len(pending.status) != 1 || !strings.Contains(pending.status[0], "milestone=pending") {
		t.Errorf("before the mark: %q, %q", pending.findings, pending.status)
	}

	write("probe/missing_test.go", "package probe\n\nimport \"testing\"\n\nfunc TestMissing(t *testing.T) {}\n")
	if report := checkComputeInvariants(map[string]string{"": root}, matrix, computeMilestoneM11); len(report.findings) != 0 {
		t.Errorf("present: %q", report.findings)
	}
}

// Only a top-level test counts: never a subtest, a method, TestMain, a lowercase name or a function in a file go test
// does not build as a test; a file that does not parse fails the check whatever its rows; and a row's missing
// package fails while another repo's row is listed and not read.
func TestComputeInvariantCheckerCountsOnlyTopLevelTests(t *testing.T) {
	root := t.TempDir()
	write := func(name string, text string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("probe/probe_test.go", strings.Join([]string{
		"package probe",
		"import \"testing\"",
		"func TestOuter(t *testing.T) { t.Run(\"TestInner\", func(t *testing.T) {}) }",
		"type probeSuite struct{}",
		"func (probeSuite) TestMethod(t *testing.T) {}",
		"func TestMain(m *testing.M) {}",
		"func Testlowercase(t *testing.T) {}",
		"func TestTwoResults(t *testing.T) error { return nil }",
	}, "\n\n"))
	write("probe/probe.go", "package probe\n\nimport \"testing\"\n\nfunc TestInLibrary(t *testing.T) {}\n")
	write("probe/_ignored_test.go", "package probe\n\nimport \"testing\"\n\nfunc TestIgnored(t *testing.T) {}\n")
	rows := []*computeInvariantRow{}
	for _, test := range []string{"TestOuter", "TestInner", "TestMethod", "TestMain", "Testlowercase", "TestTwoResults", "TestInLibrary", "TestIgnored"} {
		rows = append(rows, &computeInvariantRow{area: "CTRUST", pkg: "probe", tests: []string{test}, milestone: computeMilestoneM11, task: "CTRUST-M11-02"})
	}
	rows = append(rows,
		&computeInvariantRow{area: "CTRUST", pkg: "absent", tests: []string{"TestAnything"}, milestone: computeMilestoneM11, task: "CTRUST-M11-02"},
		&computeInvariantRow{area: "CTRUST", repo: computeInvariantRepoServer, pkg: "computet3", tests: []string{"TestElsewhere"}, milestone: computeMilestoneM11, task: "CTRUST-M11-02"},
	)
	matrix := []*computeInvariant{{id: "IC-1", areas: []string{"CTRUST"}, rows: rows}}

	report := checkComputeInvariants(map[string]string{"": root}, matrix, computeMilestoneM11)
	missing := []string{}
	for _, finding := range report.findings {
		for _, test := range []string{"TestOuter", "TestInner", "TestMethod", "TestMain", "Testlowercase", "TestTwoResults", "TestInLibrary", "TestIgnored", "TestAnything", "TestElsewhere"} {
			if strings.Contains(finding, " "+test+" ") {
				missing = append(missing, test)
			}
		}
		if strings.Contains(finding, "package absent does not exist") {
			missing = append(missing, "absent")
		}
	}
	slices.Sort(missing)
	want := []string{"TestIgnored", "TestInLibrary", "TestInner", "TestMain", "TestMethod", "TestTwoResults", "Testlowercase", "absent"}
	if !slices.Equal(missing, want) {
		t.Errorf("found missing %q, want %q, from %q", missing, want, report.findings)
	}
	if !slices.ContainsFunc(report.status, func(line string) bool {
		return strings.Contains(line, "source=unchecked") && strings.Contains(line, "TestElsewhere")
	}) {
		t.Errorf("another repo's row: %q", report.status)
	}

	write("probe/broken_test.go", "package probe\n\nfunc TestBroken(t *testing.T) {\n")
	pendingRows := []*computeInvariantRow{{area: "CTRUST", pkg: "probe", tests: []string{"TestOuter"}, milestone: computeMilestoneM12a, task: "CTRUST-M12-01"}}
	report = checkComputeInvariants(map[string]string{"": root}, []*computeInvariant{{id: "IC-1", areas: []string{"CTRUST"}, rows: pendingRows}}, computeMilestoneM11)
	if len(report.findings) != 1 || !strings.Contains(report.findings[0], "broken_test.go does not parse") {
		t.Errorf("a broken file: %q", report.findings)
	}
}

// The structure check refuses each planted fault: an id out of §2.4's order, an area no row keeps, a row of an area its
// invariant does not list, a task of another area or milestone, a name go test does not run, and a row naming no test.
func TestComputeInvariantStructureRefusals(t *testing.T) {
	valid := func() []*computeInvariant {
		return []*computeInvariant{
			{
				id:      "IC-1",
				summary: "one",
				areas:   []string{"CTRUST"},
				rows:    []*computeInvariantRow{{area: "CTRUST", point: "a", pkg: ".", tests: []string{"TestA"}, milestone: computeMilestoneM11, task: "CTRUST-M11-02"}},
			},
			{
				id:      "IC-2",
				summary: "two",
				areas:   []string{"SUP"},
				rows:    []*computeInvariantRow{{area: "SUP", point: "b", pkg: "mcp", tests: []string{"TestB"}, milestone: computeMilestoneM13b, task: "support-skill"}},
			},
			{
				id:      "IC-3",
				summary: "three",
				areas:   []string{"HUMAN"},
				rows:    []*computeInvariantRow{{area: "HUMAN", point: "c", pkg: ".", tests: []string{"TestC"}, milestone: computeMilestoneSecondPass, task: "H"}},
			},
		}
	}
	designIds := []string{"IC-1", "IC-2", "IC-3"}
	if findings := computeInvariantStructureFindings(valid(), designIds); len(findings) != 0 {
		t.Fatalf("a valid matrix: %q", findings)
	}
	type fault struct {
		plant func(matrix []*computeInvariant) []*computeInvariant
		find  string
	}
	faults := []fault{
		{plant: func(matrix []*computeInvariant) []*computeInvariant { return []*computeInvariant{matrix[1], matrix[0]} }, find: "each once and in order"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant { return matrix[:1] }, find: "each once and in order"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].areas = append(matrix[0].areas, "INFER")
			return matrix
		}, find: "names INFER and no row of it"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].rows[0].area = "INFER"
			matrix[0].rows[0].task = "INFER-M11-03"
			return matrix
		}, find: "only a test of an area its invariant lists"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].rows[0].task = "CTRUST-M12-01"
			return matrix
		}, find: "owns no row"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].rows[0].task = "support-skill"
			return matrix
		}, find: "nor a track that owns its rows"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].rows[0].tests = []string{"Testa"}
			return matrix
		}, find: "no name go test runs"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].rows[0].tests = nil
			return matrix
		}, find: "names no test"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[1].rows[0].pkg = "../server"
			return matrix
		}, find: "no package directory"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].rows[0].task = "H"
			return matrix
		}, find: "nor a track that owns its rows"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[1].rows[0].milestone = computeMilestoneM10
			return matrix
		}, find: "no compute milestone"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[1].rows[0].milestone = computeMilestoneSecondPass + 1
			return matrix
		}, find: "no compute milestone"},
		{plant: func(matrix []*computeInvariant) []*computeInvariant {
			matrix[0].areas = []string{"CTRUST", "CTRUSTED"}
			return matrix
		}, find: "no area of DESIGN-COMPUTE's"},
	}
	for index, each := range faults {
		findings := computeInvariantStructureFindings(each.plant(valid()), designIds)
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.Contains(finding, each.find) }) {
			t.Errorf("fault %d: %q holds no %q", index, findings, each.find)
		}
	}
}
