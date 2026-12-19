// M2's exit review (TEST-M2-19; §23.6's M2 row, §22.10's right column for M2, §23.8's Gn-out; D-TEST-9, D-TEST-11,
// R-TEST-5, R-TEST-6, R-TEST-7, R-PHASE-11): the largest gate, which `sidecar-gate M2` reports row by row and item by
// item, pass, fail, missing or open. It adds no mechanism: each row runs the tests its owners wrote, and a failure or
// a missing test goes back to the task that owns the mechanism and stays in the report until fixed.
//
// The rows are catalog.yml's M2-out cases, each run by convention (gate.go), whose T3 entry carries
// sidecar_localstack (QD-1085), but where its T3 tests run in server's evshost, which drives the evs block on the
// local stack's MinIO: FS-5's, which drives stock git through evsgit's world and has no builder (owner decision 548,
// QD-995), and FS-1's, FS-2's, FS-3's, FS-4's, FS-6's, FS-7's, FS-12's, FS-53's, FS-57's, FS-58's, FS-60's, FS-62's,
// FS-63's and FS-113's, each the convention's TestFs<n>OnT3 run through sidecart3.RunRow, and FS-10's twin by its real
// name, TestFs10TwinOnT3 (QD-1081). FS-44's, FS-45's and FS-47's T3 runs are server's quotahost's own tests, on
// NewLocalQuota's parts over the private stack's Postgres and Redis: QUOTA's hand copies of the schedules their
// registered builders run on T2, not those builders, so no explorer seed or lost answer reaches them there; their T2
// tests are the convention's (QD-1084). FS-133's T2 test is TestFs133Rules, which checks the case and its twin. Each case's
// registered clauses run with it by the convention (QD-1084), on T3 where each clause names its package: FS-1's, FS-4's,
// FS-6's, FS-10's rollback twin, FS-57's, FS-58's, FS-60's and FS-62's lease holder in evshost, FS-6's --now shred under a
// hold in model, and FS-62's ACL gate in sidecart3.
//
// If a named test is renamed or its tags drift, its row reads missing, never pass, and server's
// TestGateSweepsNameServerTestsDeclaredUnderTheirTags fails first. Every other case keeps the convention, so a case
// nobody registered a builder for reads missing, whatever clause tests of it exist: no gate can tell those from a
// schedule run under §22.8's rules, and a clause counts only beside a registered case.
//
// Beside the rows, the items: §22.8's rules on every row, the FI oracles the rows name, the store clock, Porcupine,
// §22.7's privacy assertions and leak leg, the schema guard, the CROSSSLOT lints, the three ledgers (budgets.yml,
// targets.yml, peers.yml), format 1's erasure and deposit bytes, the X-Wing KATs, §10.6's sizes, the format vectors
// with the wrap paths and wrap_aad, the fuzz seeds, TLC on both models, the ledger's named gaps in FS-14 and FS-17,
// §22.7's admission suite, and what waits on hardware: the nvme run (D-TEST-11) and the twenty-agent hour. FS-55
// and FS-54 ride along as every Gn-out's, which the tool adds.
//
// MLS is Later (owner decision 610; QD-1040, 2026-11-17): the MLS interop freeze, §22.10's 0x0010 artifact, with the
// mlswg vectors under 0x0001 and owner decision 43's differential runs, left the gates, so this sweep names none of
// them, and §22.10's table, §23.6's M2 row, §23.8's freezes and D-KEYS-10 freeze the delivery wire at M2's exit and
// the MLS wire only when MLS returns (DESIGN-DEFER.md's keys-mls). FS-15, FS-20, FS-24 and FS-104 run on v0's
// deliveries (QD-1086; owner decision 627), as §22.8's rows say, each case and clause under the convention like any
// other (fs_keys.go). R2's resync half (the ledger's T2-23) is an epoch retention case, and v0 keeps no epochs or
// acks, so it went with MLS and no test of it is here.

package fault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The catalog's name for M2's exit.
const gateM2OutGate = "M2-out"

// The module path a privacy assertion's package names, by its repo, so a gate entry can name the package from the
// module's root.
var gateModulePaths = map[string]string{
	"sidecar": "github.com/urnetwork/sidecar",
	"server":  "github.com/urnetwork/server",
}

// A case's tests with its T3 run named where it is: the convention's T2 test kept, and the convention's T3 entry
// replaced by names in server's packagePath under the convention's tags. names empty takes the convention's T3
// name.
func gateCaseT3Elsewhere(testCase *Case, packagePath string, names ...string) []*GateTest {
	if len(names) == 0 {
		names = []string{GateT3TestName(testCase)}
	}
	tests := []*GateTest{}
	for _, test := range gateConventionalTests(testCase) {
		if test.Repo == "server" {
			test = &GateTest{Repo: "server", Package: packagePath, Tags: gateT3Tags, Stores: true, Names: names}
		}
		tests = append(tests, test)
	}
	return tests
}

// The file header lists M2's exceptions to the naming and package conventions. A case the catalog does not hold
// panics, as its sweep's registration would.
func gateM2Cases(catalog *Catalog) map[string][]*GateTest {
	places := []struct {
		rowId       string
		caseName    string
		packagePath string
		names       []string
	}{
		{rowId: "FS-1", packagePath: "./evshost"},
		{rowId: "FS-2", packagePath: "./evshost"},
		{rowId: "FS-3", packagePath: "./evshost"},
		{rowId: "FS-4", packagePath: "./evshost"},
		{rowId: "FS-5", packagePath: "./evshost"},
		{rowId: "FS-6", packagePath: "./evshost"},
		{rowId: "FS-7", packagePath: "./evshost"},
		{rowId: "FS-10", packagePath: "./evshost", names: []string{"TestFs10TwinOnT3"}},
		{rowId: "FS-12", packagePath: "./evshost"},
		{rowId: "FS-44", packagePath: "./quotahost", names: []string{"TestFs44T3Producer", "TestFs44T3LeaseRows"}},
		{rowId: "FS-45", packagePath: "./quotahost", names: []string{"TestFs45T3RelayedPairs"}},
		{rowId: "FS-47", packagePath: "./quotahost", names: []string{"TestFs47T3QuotaClauses"}},
		{rowId: "FS-53", packagePath: "./evshost"},
		{rowId: "FS-57", packagePath: "./evshost"},
		{rowId: "FS-58", packagePath: "./evshost"},
		{rowId: "FS-60", packagePath: "./evshost"},
		{rowId: "FS-62", packagePath: "./evshost"},
		{rowId: "FS-63", packagePath: "./evshost"},
		{rowId: "FS-113", packagePath: "./evshost"},
	}
	cases := map[string][]*GateTest{}
	for _, place := range places {
		testCase := catalog.Case(place.rowId, place.caseName)
		if testCase == nil {
			panic(fmt.Sprintf("M2's sweep names %s %q, which the catalog does not hold", place.rowId, place.caseName))
		}
		cases[testCase.String()] = gateCaseT3Elsewhere(testCase, place.packagePath, place.names...)
	}
	fs133 := catalog.Case("FS-133", "")
	if fs133 == nil {
		panic("M2's sweep names FS-133, which the catalog does not hold")
	}
	tests := gateConventionalTests(fs133)
	for _, test := range tests {
		if test.Repo == "sidecar" {
			test.Names = []string{"TestFs133Rules"}
		}
	}
	cases[fs133.String()] = tests
	// Run the same messages at their storage, delivery and policy boundaries,
	// including the alarms and the release inventory that a fake cannot inspect.
	cases["FS-150"] = append(gateConventionalTests(catalog.Case("FS-150", "")),
		&GateTest{Repo: "sidecar", Package: ".", Names: []string{
			"TestGkmUseDeliveryAndForgedReaderKey", "TestGkmLadderRefusesAMissingKey",
			"TestParseGenRotateRefusesWhatItCannotVerify", "TestRecordReaderRefusesAForgedWriter",
			"TestRecordIngestConsumesAForgedWriterUnrecorded", "TestPresenceDecisionNeedsTheDevicesSignature",
			"TestSocketTicketMacIsWhatAdmits", "TestServiceTlsRefusesWeakKeyExchangeAndChains",
			"TestSidecarSessionsOnX25519MLKEM768Alone", "TestTlsChainKeysAcceptedRefusesA256BitCurve",
			"TestTlsFrontNegotiatesX25519MLKEM768First", "TestTlsFrontCountsOlderVisitorSessions",
			"TestMailReceiverCountsOlderSenderSessions", "TestMailDirectListenerCountsAnOlderSender",
		}},
		&GateTest{Repo: "sidecar", Package: "./protocol/bridge", Names: []string{"TestShareCertSignedTakesOnlyDoubleKeys", "TestAShareRidesOnlyAShareSignersDelegation"}},
		&GateTest{Repo: "sidecar", Package: "./gkmservice", Names: []string{"TestGkmReaderKeyRefusedUnlessTheUploadersOwn", "TestGkmReaderKeyUploadLandsAndReadsBack"}},
		&GateTest{Repo: "sidecar", Package: "./evsservice", Names: []string{"TestPushRefusesAForeignSignatureBeforeAnyRead", "TestCheckSignatureAndTime"}},
		&GateTest{Repo: "sidecar", Package: "./socketsservice", Names: []string{"TestGateCommunityClaimSignatureIsTheDialers", "TestSocketRegistrationsRefuseAForgedOrMismatchedClaim", "TestSocketFindJudgesFailedTicketsByTheLeaseKey"}},
		&GateTest{Repo: "sidecar", Package: "./sidecartest/fault", Tags: "sidecar_testhooks", Names: []string{"TestFs102CommunityForged"}},
		&GateTest{Repo: "sidecar", Package: "./check", Tags: "sidecar_check", Names: []string{"TestHygieneCurveUsesAreListed", "TestHygieneCurveUsesAllStillMatch", "TestHygieneCurveRowsAreSection26"}},
		&GateTest{Repo: "server", Package: "./tlsedgehost", Stores: true, Names: []string{"TestEdgeClientsSessionsHoldX25519Mlkem768Alone"}},
		&GateTest{Repo: "server", Package: "./smtpedgehost", Stores: true, Names: []string{"TestEdgeClientsSessionsHoldX25519Mlkem768Alone"}},
	)
	return cases
}

// The rows catalog.yml puts on §22.8's unknown list among the catalog gate's cases, each once, in row order.
func gateUnknownRows(catalog *Catalog, gate string) []string {
	rowIds := []string{}
	for _, testCase := range catalog.GateCases(gate) {
		if testCase.Row.Unknown && !slices.Contains(rowIds, testCase.Row.Id) {
			rowIds = append(rowIds, testCase.Row.Id)
		}
	}
	return rowIds
}

// The catalog gate's cases some registered schedule of which the explorer runs in its short form (QD-1151;
// exploreOneOrderCases), in row order.
func gateOneOrderCases(catalog *Catalog, gate string) []string {
	names := []string{}
	for _, testCase := range catalog.GateCases(gate) {
		if name := testCase.String(); slices.Contains(exploreOneOrderCases(), name) && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// The cases catalog.yml flags store_clock among the catalog gate's, in row order.
func gateStoreClockCases(catalog *Catalog, gate string) []string {
	names := []string{}
	for _, testCase := range catalog.GateCases(gate) {
		if testCase.StoreClock {
			names = append(names, testCase.String())
		}
	}
	return names
}

// The item that says which of §22.8's rules every row of the catalog's gate runs under: the seeds on each tier, the
// explorer's short form and the cases taking it (QD-1151), the unknown list and the twins. Its tests hold the rules to
// what the item says.
func gateRulesItem(catalog *Catalog, gate string) *GateItem {
	listText := func(names []string) string {
		if len(names) == 0 {
			return "none at this gate"
		}
		return strings.Join(names, ", ")
	}
	return &GateItem{
		Item: fmt.Sprintf("§22.8's rules on every row: on T2 each case's fixed schedule, its twin where it refuses, %d explorer seeds over both, or the first alone, its report saying so, where the fixed run passed no barrier, no action outlived its step and the baton moved only as each step began (QD-1151; the cases with a schedule taking it: %s), every write's lost answer for the unknown list (%s) and each committed trace; on T3 the same with the nightly form's %d seeds, a forged case's twin among them; each row's FI checks after every step and at the end",
			len(MergeSeeds()), listText(gateOneOrderCases(catalog, gate)), listText(gateUnknownRows(catalog, gate)), len(NightlySeeds())),
		Tests: []*GateTest{
			{Repo: "sidecar", Package: "./sidecartest/fault", Tags: "sidecar_testhooks", Names: []string{
				"TestGateRunsItsRowsUnderSection228sRules",
				"TestABarrierFreeScheduleRunsOneSeed",
				"TestOneBarrierEventBringsBackEverySeed",
				"TestABackgroundStepBringsBackEverySeed",
				"TestAStepEndingWhenItsFaultFiresBringsBackEverySeed",
				"TestAnActionStartingRunsOfItsOwnBringsBackEverySeed",
				"TestAFirstSeedLeavingTheFixedOrderBringsBackEverySeed",
				"TestAShortFormForACaseTheRulesItemLeavesOutFails",
				"TestTheRulesItemNamesTheCasesTheExplorerRunsOneSeedFor",
				"TestTheRulesItemNamesEveryCaseWithABarrierFreeScheduleAndNoOther",
			}},
			{Repo: "server", Package: "./sidecart3", Names: []string{"TestGateT3RunsTheNightlySeeds"}},
		},
	}
}

// The flag an invariants item's command passes, naming the catalog's gate whose rows' FI checks it reads.
const GateInvariantsFlag = "fault.gate-invariants"

// The command an invariants item runs in the sidecar repo.
func gateInvariantsCommand(gate string) []string {
	return []string{"go", "test", "-count=1", "-v", "-tags", "sidecar_testhooks", "-run", "^TestGateInvariantsBound$", "./sidecartest/fault", "-" + GateInvariantsFlag + "=" + gate}
}

// The item that says every FI a row of the catalog's gate checks answers through a bound oracle.
func gateInvariantsItem(gate string) *GateItem {
	return &GateItem{
		Item:     "every FI the rows check answers through its oracle, bound with fault.RegisterInvariant, so no row's check fails as unbuilt (§22.8's oracle rule; TEST.md's FI table)",
		Commands: []*GateCommand{{Repo: "sidecar", Command: gateInvariantsCommand(gate)}},
	}
}

// Whether every FI the cases at the catalog's gate check is bound, as the invariants item reports it: pass when each
// is; missing naming each FI no oracle binds yet, with its oracle's task and the cases that check it, since a
// schedule naming one fails as unbuilt when it runs; missing too for a gate whose cases check none. bound is FI's
// binding but in a fixture; nil reads this package's bindings.
func GateInvariantsBound(catalog *Catalog, gate string, bound func(n int) bool) (string, string) {
	if bound == nil {
		bound = invariantBound
	}
	numberCases := map[int][]string{}
	numbers := []int{}
	for _, testCase := range catalog.GateCases(gate) {
		for _, check := range testCase.Row.Checks {
			match := catalogInvariantCheckPattern.FindStringSubmatch(check)
			if match == nil {
				continue
			}
			n, err := strconv.Atoi(match[1])
			if err != nil {
				continue
			}
			if !slices.Contains(numbers, n) {
				numbers = append(numbers, n)
			}
			if !slices.Contains(numberCases[n], testCase.String()) {
				numberCases[n] = append(numberCases[n], testCase.String())
			}
		}
	}
	slices.Sort(numbers)
	if len(numbers) == 0 {
		return GateOutcomeMissing, fmt.Sprintf("no case at %s checks an FI", gate)
	}
	unbound := []string{}
	boundIds := []string{}
	for _, n := range numbers {
		invariant := catalog.Invariant(n)
		switch {
		case invariant == nil:
			unbound = append(unbound, fmt.Sprintf("FI-%d, which §22.8 does not hold", n))
		case bound(n):
			boundIds = append(boundIds, invariant.Id)
		default:
			unbound = append(unbound, fmt.Sprintf("%s (%s's oracle; %s)", invariant.Id, invariant.Oracle, strings.Join(numberCases[n], ", ")))
		}
	}
	if 0 < len(unbound) {
		return GateOutcomeMissing, fmt.Sprintf("no oracle binds %s yet, so each case naming it fails as unbuilt; bound: %s", strings.Join(unbound, "; "), strings.Join(boundIds, ", "))
	}
	return GateOutcomePass, fmt.Sprintf("every FI the cases at %s check is bound: %s", gate, strings.Join(boundIds, ", "))
}

// Whether FI-n has a check bound.
func invariantBound(n int) bool {
	invariantLock.Lock()
	defer invariantLock.Unlock()
	_, ok := invariantChecks[n]
	return ok
}

// A test §22.7's assert registry names, as a gate entry names it: its package from its module's root, a server one
// on the private stores.
func gatePrivacyAssertTest(test *sidecartest.PrivacyAssertTest) (*GateTest, error) {
	modulePath, ok := gateModulePaths[test.Repo]
	if !ok {
		return nil, fmt.Errorf("%s names repo %q, which no gate entry reaches", test, test.Repo)
	}
	packagePath, ok := strings.CutPrefix(test.Package, modulePath)
	if !ok || (packagePath != "" && !strings.HasPrefix(packagePath, "/")) {
		return nil, fmt.Errorf("%s's package is outside %s", test, modulePath)
	}
	return &GateTest{Repo: test.Repo, Package: "." + packagePath, Tags: test.Tags, Stores: test.Repo == "server", Names: []string{test.Name}}, nil
}

// One item per §22.7 assert row that must pass at the catalog's gate, each with the tests registered to it, in the
// design's order: a row nothing is registered to has none and reads missing (PrivacyAsserts.Missing), which is never
// pass. A registration naming a package no entry can reach is said in the item's text and run as nothing.
func gatePrivacyItems(asserts *sidecartest.PrivacyAsserts, gate string) []*GateItem {
	items := []*GateItem{}
	for _, row := range asserts.Rows() {
		if !slices.Contains(row.Gates, gate) {
			continue
		}
		item := &GateItem{Item: fmt.Sprintf("§22.7's %s assertion (%s): %s", row.Id, strings.Join(row.Owners, ", "), row.Opening)}
		errs := []error{}
		for _, test := range asserts.Tests(row.Id) {
			gateTest, err := gatePrivacyAssertTest(test)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			item.Tests = append(item.Tests, gateTest)
		}
		if err := errors.Join(errs...); err != nil {
			item.Item += fmt.Sprintf("; registrations no entry reaches: %v", err)
		}
		items = append(items, item)
	}
	return items
}

// The clock's own control tests and the catalog cases whose named T3 runs must separately show translation.
func gateStoreClockItem(catalog *Catalog, gate string) *GateItem {
	cases := gateStoreClockCases(catalog, gate)
	casesText := "The catalog flags no case at this gate."
	if 0 < len(cases) {
		casesText = "The named T3 tests for " + strings.Join(cases, ", ") + " each require their own observed translation."
	}
	return &GateItem{
		Item: "T3's store clock controls (QD-264, TEST-M2-07) check that LastModified and Redis expiries use schedule time and that FS-114 never does. " + casesText,
		Tests: []*GateTest{
			{Repo: "server", Package: "./sidecart3", Tags: gateT3Tags, Stores: true, Names: []string{"TestT3StoreClockReadsAgesOnTheScheduleClock", "TestT3AnAdvancePassesATtl", "TestT3EachNetHasItsOwnStoreClock"}},
			{Repo: "server", Package: "./sidecart3", Names: []string{"TestFs114RefusesTheStoreClock"}},
		},
	}
}

// The item TLC's runs at the two M2 models show, as M2's entry reads them (gate_m2_in.go): pass where the runs
// modelled.yml records stand at these sources, open where TLC has not run there, since this report runs none.
func gateTlcItem() *GateItem {
	return &GateItem{
		Item:     "TLC passes EvsCommit.tla and StoreSettle.tla at their bounds, their mutants refused and their liveness held, by the runs sidecartest/model/modelled.yml records at these sources (§22.10's M2 exit; TEST-M2-08, EVS1-M2-02); where none stands, open: this report runs no TLC itself",
		Commands: []*GateCommand{{Repo: "sidecar", Command: gateTlcCommand()}},
	}
}

// Every item of M2's exit in §22.10's order, then what waits on the world.
func gateM2OutItems(catalog *Catalog) []*GateItem {
	items := []*GateItem{
		gateRulesItem(catalog, gateM2OutGate),
		gateInvariantsItem(gateM2OutGate),
		gateStoreClockItem(catalog, gateM2OutGate),
		{
			Item: "Porcupine passes T3's histories with unknown outcomes, per ref, under §11.8's commit rule (§22.10's M2 exit; TEST-M2-02)",
			Tests: []*GateTest{
				{Repo: "server", Package: "./sidecart3", Tags: gateT3Tags, Stores: true, Names: []string{"TestFs1HistoriesLinearizeOnT3", "TestFs58HistoriesLinearizeOnT3"}},
				{Repo: "server", Package: "./sidecart3", Tags: "sidecar_testhooks", Names: []string{"TestFs1HistoriesLinearizeOnT2", "TestFs58HistoriesLinearizeOnT2", "TestFs1HistoryMutantsFailOnT2"}},
				{Repo: "server", Package: "./sidecart3", Names: []string{
					"TestCheckLinearizablePassesAnUnknownOutcomeThatCommitted", "TestCheckLinearizablePassesAnUnknownOutcomeThatDidNot",
					"TestCheckLinearizableRefusesAHistoryWithNoUnknownOutcome", "TestCheckLinearizableFailsALostUpdate", "TestCheckLinearizableFailsADoubleCommit",
				}},
			},
		},
	}
	items = append(items, gatePrivacyItems(sidecartest.DefaultPrivacyAsserts(), gateM2OutGate)...)
	items = append(items,
		&GateItem{
			Item: "§22.7's leak leg: a sidecar_leaktest build leaks into every class the scan covers, and the scan catches each, on T2 and on T3's stores (TEST-M2-09)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./sidecartest", Tags: "sidecar_leaktest", Names: []string{"TestEveryClassCatchesItsLeak", "TestAClassWithNoLeakFails", "TestRemovingAFormFromTheScannerFailsTheSelfTest"}},
				{Repo: "server", Package: "./sidecart3", Tags: gateT3Tags + ",sidecar_leaktest", Stores: true, Names: []string{"TestT3EveryStoreClassCatchesItsLeak"}},
			},
		},
		&GateItem{
			Item: "servers get only §2.8's evs and gkm fields: the schema guard over every proto field, object family and Redis family, and metadata_list.yml as §2.8's block (§23.6's M2 exit; I-18; TEST-M2-10)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./sidecartest", Names: []string{"TestSchemaGuard", "TestSchemaGuardPassesACleanTree", "TestSchemaGuardFailsOnAProtoFieldNoRowNames", "TestSchemaGuardFailsOnANewObjectFamily", "TestSchemaGuardFailsOnANewRedisFamily", "TestCheckStoresReadsTheRealList"}},
				{Repo: "sidecar", Package: "./check", Tags: "sidecar_check", Names: []string{"TestSchemaGuard", "TestMetadataListIsSection2sBlock", "TestMetadataListRefusesAHandEdit"}},
			},
		},
		&GateItem{
			Item: "the CROSSSLOT lints: every script and multi-key call keeps its keys in one slot, read from the code and from T3's engines' calls (§22.4)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./sidecartest/crossslot", Names: []string{"TestThisModuleKeepsTheRule", "TestTheModuleWalkReachesTheCodeItGuards", "TestPlantedCallsReadAsTheirNamesSay"}},
				{Repo: "server", Package: "./sidecart3", Names: []string{"TestCrossslotKeysSpreadOverTheMasters", "TestCrossslotCallsKeepEachShapeOnce"}},
				// the lint's refusal of one node runs in server's test env, on the private stores
				{Repo: "server", Package: "./sidecart3", Stores: true, Names: []string{"TestRunCrossslotRefusesOneNode"}},
			},
		},
		&GateItem{
			Item: "budgets.yml: §22.5's hot-path gates and §22.9's budgets, a raise only with a reviewed line, the inline paths run with no Postgres and op-counted Redis (D-TEST-3; TEST-M1-09)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./check", Tags: "sidecar_check", Names: []string{"TestBudgetsRiseOnlyWithAReviewedLine", "TestBudgetSizeRowsHoldTheSizeGatesNumbers", "TestBudgetBenchmarksHoldTheirAllocations"}},
				{Repo: "server", Package: "./sidecart3", Stores: true, Names: []string{"TestEveryPathRowResolvesOrReadsMissing", "TestInlinePathFailsAPlantedPostgresRead", "TestInlinePathFailsOneRedisCallOverItsRow"}},
			},
		},
		&GateItem{
			Item: "targets.yml: R-TEST-7's numbers, §11.15's targets among them, each with the test that shows it, the tier it runs on and its owner, a number nothing verified reading open (D-TEST-7; TEST-M2-13)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./sidecartest", Names: []string{"TestTargetLedgerRowsResolveOrReadOpen", "TestTargetLedgerResolvesTestsByName"}},
			},
			External: "hardware and production: the targets T5's performance host and production show, which this host does not run (targets.yml's tier column)",
		},
		&GateItem{
			Item: "peers.yml: every §22.9 conformance peer pinned, rerun on each pin change, a peer this host lacks reading open (D-TEST-7; TEST-M2-17)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./check", Tags: "sidecar_check", Names: []string{"TestConformanceLedger"}},
			},
		},
		&GateItem{
			Item: "format 1's erasure and deposit bytes freeze on §22.5's §11 cases, beside FS-23's and FS-47's rows: an erasure leaves no prior version, openable body, deposit or decrypted copy, chains verifying, and a restarted ingest recreates no erased entry (§22.10; §23.8's freezes)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: ".", Names: []string{"TestEvsErasureNoteLayout", "TestEvsClosureRefusesNoErasure", "TestEvsSlotErasureTakesARecordRowsWholeBlock", "TestEraseLeavesNoDecryptedCopy", "TestRecordIngestRecreatesNoErasedEntry", "TestEvsDepositKeyFromGenRotateBytes", "TestMailIngestErasedDepositConsumesWithNoMessage"}},
				{Repo: "sidecar", Package: "./sidecartest", Names: []string{"TestEvsEraseADeposit", "TestEvsDepositIngestAndConsume", "TestEvsEraseOfASlotKeyedVersionlessPathLeavesNoVersionEndToEnd", "TestEvsSlotKeyedPushInPartsLeavesAnErasedKeyNowhere", "TestEvsMirrorAppliesAnErasureBeforeTheNextSync"}},
				{Repo: "sidecar", Package: "./evsservice", Names: []string{"TestEraseLeavesNoCopyOfItsKeyInAPushInPartsRecords"}},
			},
		},
		&GateItem{
			Item: "X-Wing KATs: the draft's Appendix C and the hpke-pq draft's vectors through crypto/hpke's MLKEM768X25519, DeriveKeyPair included, the KEM every ReaderKey and KeyDelivery wrap seals under (§22.10's M2 exit; §10.4's kem row)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: ".", Names: []string{"TestXWingKatKeyGeneration", "TestXWingKatDerandomizedEncapsulation", "TestXWingKatEncapsulationThroughHpke", "TestXWingKatDecapsulationThroughHpke", "TestXWingDeriveKeyPairMatchesHpkePq", "TestXWingHpkePqVectorBaseMode", "TestXWingRefusesBadCiphertexts", "TestXWingRefusesBadKeys"}},
				{Repo: "sidecar", Dir: "mlsinterop", Package: ".", Names: []string{"TestXWingHpkePqVectorsThroughCryptoHpke"}},
			},
		},
		&GateItem{
			Item: "§10.6's sizes measured (D-KEYS-10): the size table's 10-leaf column and per-object rows on the real ladder at reduced scale, its MLS rows counting toward nothing while MLS is Later (owner decision 610)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: ".", Names: []string{"TestMlsSizesHoldSection106sTable"}},
				{Repo: "sidecar", Package: "./gkmservice", Names: []string{"TestGkmDelegationKeyByteCountIsXWings"}},
			},
		},
		&GateItem{
			Item: "the format vectors in testdata/, byte for byte, the wrap paths and wrap_aad among them, KeyDelivery's wrap_aad also written apart in mlsinterop's own code (§22.10's M2 exit; D-KEYS-10's delivery wire)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: ".", Names: []string{
					"TestGkmWrapPathVectors", "TestGkmWrapAadVectors", "TestGkmLadderVectors", "TestEvsChainVectors", "TestEvsDigestVectors", "TestEvsTokenVectors",
					"TestEvsBatchVectors", "TestEvsWindowVectors", "TestEvsPushVectors", "TestEvsRecordVectors", "TestEvsSegmentVectors", "TestAuthChainVectors",
				}},
				{Repo: "sidecar", Package: "./protocol/bridge", Names: []string{"TestSignedVectorsAreByteEqual", "TestAuthEntryVectorsAreByteEqual"}},
				{Repo: "sidecar", Dir: "mlsinterop", Package: ".", Names: []string{"TestLadderWrapAadMatchesMls"}},
			},
		},
		&GateItem{
			Item: "the fuzz seeds: every §22.6 target registered with its seeds, each target's seeds run as ordinary tests under test.sh (§22.10's M2 exit; R-TEST-5; TEST-M1-10)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./check", Tags: "sidecar_check", Names: []string{"TestFuzzRegistry", "TestFuzzSeedsRunUnderTestSh"}},
			},
		},
		gateTlcItem(),
		&GateItem{
			Item: "the ledger's named gaps in this area ran (HANDOFF §10): FS-14's RepoRevoke, OwnerConfirm and rotation covering one of two same-base removals (ACL-M2-16), and FS-17's two peers advancing independently with no conflict (PROTO-M2-02)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./sidecartest/fault", Tags: "sidecar_testhooks", Names: []string{"TestFs14AclRepoRevoke", "TestFs14AclOwnerConfirm", "TestFs14AclTwoRemovals", "TestFs17CatchUpRefreshesAndStaleDoesNot"}},
			},
		},
		&GateItem{
			Item: "§22.7's admission suite, consent and the recovery veto included, on T2 and T3 (§23.6's M2 exit; TEAM-M2-19)",
			Tests: []*GateTest{
				{Repo: "sidecar", Package: "./sidecartest", Names: []string{
					"TestAdmissionSigners", "TestAdmissionOutsideTheAdminSet", "TestAdmissionRecoveryWindow", "TestAdmissionTwoFirstDevicesRacing", "TestAdmissionOwnerConsent",
					"TestAdmissionCommitters", "TestAdmissionSeats", "TestAdmissionAgentsCostNoCommit", "TestAdmissionReadOnlyPageWorkers", "TestAdmissionCompromiseCascade", "TestAdmissionAuthKeys",
				}},
				{Repo: "server", Package: "./api", Tags: gateT3Tags, Stores: true, Names: []string{
					"TestAdmissionSignersOnT3", "TestAdmissionOutsideTheAdminSetOnT3", "TestAdmissionRecoveryWindowOnT3", "TestAdmissionTwoFirstDevicesRacingOnT3", "TestAdmissionOwnerConsentOnT3",
					"TestAdmissionCommittersOnT3", "TestAdmissionSeatsOnT3", "TestAdmissionAgentsCostNoCommitOnT3", "TestAdmissionReadOnlyPageWorkersOnT3", "TestAdmissionCompromiseCascadeOnT3", "TestAdmissionAuthKeysOnT3",
				}},
			},
		},
		&GateItem{
			Item: "the nvme run (D-TEST-11; R-PHASE-11): at 2x year one's mix with the write budget refilled at 0.8 DWPD, no push refused, at most 43 KiB written per push per drive and 50% of rated write IOPS on the PM9A3 set, on the block size it chooses, its costs becoming §11.13's price table; the benchmark tool refuses a run that is no smoke without FS-116 first and exits by the gate",
			Tests: []*GateTest{
				{Repo: "server", Package: "./cli/filecluster-bench", Names: []string{"TestFs116ModeRecordsWhatPassedOnTheCommitSet", "TestRunsThatAreNotSmokesRefuseToStartWithoutFs116", "TestReportModeExitsByTheGate"}},
			},
			External: "hardware: the production hosts' PM9A3 staging set, before M2's exit; a run on this host is a smoke, which is no evidence",
		},
		&GateItem{
			Item:     "twenty agents push for an hour, the test published (R-TEST-7; §23.6's M2 exit)",
			External: "hardware: the twenty-agent hour on T5's performance host; a run on this host is a smoke, which is no evidence",
		},
	)
	return items
}

var gateM2Sweep = RegisterGateSweep(&GateSweep{
	Gate:  "M2",
	Cases: gateM2Cases(DefaultCatalog()),
	Items: gateM2OutItems(DefaultCatalog()),
})

// FS-136's evs legs (§20.7's downgrade row, §11.13.1's, D-QUOTA-19, D-MAIL-20, D-MAIL-21, D-EVS-80; owner decision
// 816) on T2, registered here as the one grace track that edits this sweep (storage-grace-evs): its M2-out case's
// builder is the read-only leg, and the lapse's mail a clause of it. Each runs evs's QuotaGate over the Net's fake
// Quota, whose over-limit list carries the grace whatever enforce_sidecar_limits says, as api's does, and checks after
// every step that evs answers as that list stands (answersAsListed):
//
//   - "evs read-only": a lapse's, an unknown kind's and a chosen downgrade's grace each refuse a payload push, an
//     ingest push, an outbox or sent copy and a segment upload with the grace's refusal, the switch off, while
//     maintenance, a CLOSURE, a re-seed upload and push, and a config push pass; paying lifts the grace;
//   - "evs lapse mail": a lapse takes a mail deposit and its upload within its room, refuses both past the paid limit
//     with MailRefusal and no retry-after, the sender's retries waiting, and takes them again when the room returns;
//     a chosen downgrade refuses them with its Refusal.
//
// The pushes are classified by the gate step 5c and the segment route ask, as FS-131's are, rather than sent through
// an engine, stepping the fake Quota a step at a time and passing no barrier (exploreOneOrderCases); the exhaustive
// schedules (an engine's deposits across the grace's start, its kind's read and its end, the device's notices, api's
// warnings and the deletion) are the review phase's and the other grace tracks', and the case's T3 run is not built.
var Fs136 = Register("FS-136", "", []Tier{TierT2}, Fs136EvsReadOnly)

var registeredFs136EvsClauses = []*ClauseRegistration{
	RegisterClause("FS-136", "", "evs lapse mail", Fs136EvsLapseMail),
}

var fs136NetworkId = connect.Id{0x13, 0x6}

// evs's gate over the Net's Quota, read at each decision.
type fs136World struct {
	gate *evsservice.QuotaGate
}

func (self *fs136World) setup(ctx context.Context, net *Net) error {
	settings := evsservice.DefaultQuotaGateSettings()
	settings.OverLimitEveryCheck = true
	gate, err := evsservice.NewQuotaGate(net.Context(), &sidecar.ServiceHost{Quota: net.Fakes().Quota, Clock: net.Clock()}, settings)
	if err != nil {
		return err
	}
	context.AfterFunc(net.Context(), gate.Close)
	self.gate = gate
	// the hosted store's switch off: a grace refuses whatever it says
	net.Fakes().Quota.SetEnforced(false)
	return nil
}

func fs136Refusal() *sidecar.QuotaRefusal {
	return &sidecar.QuotaRefusal{LimitKey: "storage", Limit: 0, Used: 4096, Upgrade: true}
}

// api's grace of kind on the network, mailRefusal its MailRefusal.
func (self *fs136World) grace(kind string, mailRefusal *sidecar.QuotaRefusal) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		net.Fakes().Quota.SetGrace(fs136NetworkId, &sidecar.QuotaGrace{
			Kind: kind, EndTime: net.Clock().Now().Add(90 * 24 * time.Hour), Refusal: fs136Refusal(), MailRefusal: mailRefusal,
		})
		return nil
	}
}

func (self *fs136World) paid(ctx context.Context, net *Net) error {
	net.Fakes().Quota.SetGrace(fs136NetworkId, nil)
	return nil
}

func fs136Check(name string, got *sidecar.QuotaRefusal, want *sidecar.QuotaRefusal) error {
	switch {
	case want == nil && got != nil:
		return fmt.Errorf("%s refused: %+v", name, got)
	case want != nil && (got == nil || *got != *want):
		return fmt.Errorf("%s got %+v, want %+v", name, got, want)
	}
	return nil
}

// Payload refused with want (nil: passes), and what a grace passes passing.
func (self *fs136World) expectReadOnly(want *sidecar.QuotaRefusal) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		network := fs136NetworkId
		refused := map[string]*evsservice.QuotaPush{
			"payload push":    {NetworkId: network, InlineRecordCount: 1},
			"ingest push":     {NetworkId: network, NewSegmentCount: 1},
			"outbox write":    {NetworkId: network, InlineRecordCount: 2},
			"vault deposit":   {NetworkId: network, NewSegmentCount: 1},
			"segment CONSUME": {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CONSUME), NewSegmentCount: 1},
		}
		for name, push := range refused {
			if err := fs136Check(name, self.gate.CheckPush(push), want); err != nil {
				return err
			}
		}
		if err := fs136Check("segment upload", self.gate.CheckUpload(network, false, false), want); err != nil {
			return err
		}
		passing := map[string]*evsservice.QuotaPush{
			"DELETE":   {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE)},
			"ERASE":    {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE)},
			"CLOSURE":  {NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE), NewSegmentCount: 1},
			"re-seed":  {NetworkId: network, Lifecycle: true, NewSegmentCount: 2},
			"config":   {NetworkId: network, Authorization: true, InlineRecordCount: 1},
			"no bytes": {NetworkId: network},
		}
		for name, push := range passing {
			if err := fs136Check(name, self.gate.CheckPush(push), nil); err != nil {
				return err
			}
		}
		return fs136Check("re-seed upload", self.gate.CheckUpload(network, true, false), nil)
	}
}

// FS-136's evs invariant, checked after every step (the contract's rule 4): evs answers as api's over-limit list
// stands at that moment, whatever enforce_sidecar_limits says, in the order storage, grace, spent. In a grace a payload
// push and an ordinary segment upload are refused, the storage list's refusal first and the grace's after it, a row
// with none still refusing (fails closed); a mail deposit and a mail repo's upload are the grace's mail rule's, a
// lapse's (kind lapse or not yet known) taking them while MailRefusal is nil and a chosen downgrade's refusing them
// with Refusal; and a DELETE and a re-seed upload pass. With the network on no list, each passes; a storage or spent
// entry outside a grace is FS-47's to judge.
func (self *fs136World) answersAsListed() Invariant {
	return NewInvariant("FS-136 evs answers as api lists the grace", func(ctx context.Context, oracle *Oracle) error {
		if self.gate == nil {
			// evs has not started, so it has answered nothing
			return nil
		}
		overLimit, err := oracle.Net.Fakes().Quota.OverLimit(ctx)
		if err != nil {
			return err
		}
		network := fs136NetworkId
		var storage, spent *sidecar.QuotaRefusal
		var grace *sidecar.QuotaGrace
		if overLimit != nil {
			storage = overLimit.StorageNetworkIdRefusals[network]
			grace = overLimit.GraceNetworks[network]
			spent = overLimit.SpentNetworkIdRefusals[network]
		}
		maintenance := &evsservice.QuotaPush{NetworkId: network, Flags: uint32(protocol.EvsPushFlag_EVS_PUSH_DELETE)}
		if err := fs136Check("a DELETE", self.gate.CheckPush(maintenance), nil); err != nil {
			return err
		}
		if err := fs136Check("a re-seed upload", self.gate.CheckUpload(network, true, false), nil); err != nil {
			return err
		}
		payload := &evsservice.QuotaPush{NetworkId: network, NewSegmentCount: 1}
		deposit := &evsservice.QuotaPush{NetworkId: network, NewSegmentCount: 1, InlineRecordCount: 1, MailDeposit: true}
		switch {
		case grace == nil && storage == nil && spent == nil:
			for name, got := range map[string]*sidecar.QuotaRefusal{
				"a payload push":       self.gate.CheckPush(payload),
				"a segment upload":     self.gate.CheckUpload(network, false, false),
				"a mail deposit":       self.gate.CheckPush(deposit),
				"a mail repo's upload": self.gate.CheckUpload(network, false, true),
			} {
				if err := fs136Check(name+" on no list", got, nil); err != nil {
					return err
				}
			}
			return nil
		case grace == nil:
			return nil
		}
		// a refusal the list names exactly, or, for a grace whose row carries none, any refusal
		refusedWith := func(name string, got *sidecar.QuotaRefusal, want *sidecar.QuotaRefusal) error {
			if want == nil {
				if got == nil {
					return fmt.Errorf("%s passed in a grace whose row names no refusal", name)
				}
				return nil
			}
			return fs136Check(name, got, want)
		}
		payloadWant := grace.Refusal
		if storage != nil {
			payloadWant = storage
		}
		if err := refusedWith("a payload push in a grace", self.gate.CheckPush(payload), payloadWant); err != nil {
			return err
		}
		if err := refusedWith("a segment upload in a grace", self.gate.CheckUpload(network, false, false), payloadWant); err != nil {
			return err
		}
		mailChecks := map[string]*sidecar.QuotaRefusal{
			"a mail deposit in a grace":       self.gate.CheckPush(deposit),
			"a mail repo's upload in a grace": self.gate.CheckUpload(network, false, true),
		}
		for name, got := range mailChecks {
			var err error
			switch grace.Kind {
			case sidecar.QuotaGraceKindLapse, "":
				err = fs136Check(name+" (a lapse's)", got, grace.MailRefusal)
			default:
				err = refusedWith(name+" (a chosen downgrade's)", got, grace.Refusal)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// A mail deposit and its upload answered want (nil: taken).
func (self *fs136World) expectMail(want *sidecar.QuotaRefusal) func(context.Context, *Net) error {
	return func(ctx context.Context, net *Net) error {
		deposit := &evsservice.QuotaPush{NetworkId: fs136NetworkId, NewSegmentCount: 1, InlineRecordCount: 1, MailDeposit: true}
		got := self.gate.CheckPush(deposit)
		if err := fs136Check("mail deposit", got, want); err != nil {
			return err
		}
		if got != nil && got.RetryAfterMs != 0 {
			return fmt.Errorf("a refused deposit names a retry: %+v", got)
		}
		return fs136Check("mail upload", self.gate.CheckUpload(fs136NetworkId, false, true), want)
	}
}

// See Fs136.
func Fs136EvsReadOnly(net *Net) *Schedule {
	world := &fs136World{}
	steps := []*Step{
		{Actor: "evs", Action: world.setup},
		{Actor: "evs", Action: world.expectReadOnly(nil)},
	}
	for _, kind := range []string{sidecar.QuotaGraceKindLapse, "", sidecar.QuotaGraceKindChosen} {
		steps = append(steps,
			&Step{Actor: "api", Action: world.grace(kind, nil)},
			&Step{Actor: "evs", Action: world.expectReadOnly(fs136Refusal())},
		)
	}
	steps = append(steps,
		&Step{Actor: "api", Action: world.paid},
		&Step{Actor: "evs", Action: world.expectReadOnly(nil)},
	)
	return &Schedule{Id: "FS-136", Steps: steps, Check: []Invariant{world.answersAsListed()}, Tiers: []Tier{TierT2}}
}

// See registeredFs136EvsClauses.
func Fs136EvsLapseMail(net *Net) *Schedule {
	world := &fs136World{}
	paidLimit := &sidecar.QuotaRefusal{LimitKey: "storage", Limit: 1 << 40, Used: 1 << 40, Upgrade: true}
	steps := []*Step{
		{Actor: "evs", Action: world.setup},
		{Actor: "api", Action: world.grace(sidecar.QuotaGraceKindLapse, nil)},
		{Actor: "evs", Action: world.expectMail(nil)},
		{Actor: "api", Action: world.grace(sidecar.QuotaGraceKindLapse, paidLimit)},
		{Actor: "evs", Action: world.expectMail(paidLimit)},
		{Actor: "api", Action: world.grace("", nil)},
		{Actor: "evs", Action: world.expectMail(nil)},
		{Actor: "api", Action: world.grace(sidecar.QuotaGraceKindChosen, nil)},
		{Actor: "evs", Action: world.expectMail(fs136Refusal())},
	}
	return &Schedule{Id: "FS-136", Steps: steps, Check: []Invariant{world.answersAsListed()}, Tiers: []Tier{TierT2}}
}
