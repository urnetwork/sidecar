//go:build sidecar_check

// §4.7's fails-on block, row by row, over this checkout. failsOnRows is the index: every rule, the
// switch it stands behind if the design starts it later, and the tests that plant its violation.
// TestEveryRowHasARuleAndAPlantedViolation reads this package's own test names, so a rule
// cannot sit here unproven.

package check

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// One item of the block, or of the rules that bind it (§4.4, §18.10, CODESTYLE).
type failsOnRow struct {
	// deps, layering, legs, cgo, hygiene or x9 (§4.6's ledger), then size for make size's
	row  string
	item string
	rule func(self *repository, t testing.TB) []string
	// names the switch when §4.18 starts the item after M0
	switched func(switches *rowSwitches) *bool
	// the test that runs the item over this checkout, where a rule needs more than a repository
	checkoutTest string
	// tests that plant this item's violation
	plantedTests []string
}

// The rules a checkout must hold, in the block's order.
var failsOnRows = []failsOnRow{
	{
		row: "deps", item: "server, sdk, sn or an unlisted module in a leg's go list -deps",
		rule: (*repository).legModuleFindings,
		plantedTests: []string{
			"TestDepsFailsOnServerInALeg", "TestDepsFailsOnSdkInALeg", "TestDepsFailsOnSnInALeg",
			"TestDepsFailsOnAnEngineLinkingGoRedis", "TestDepsFailsOnAnUnlistedModuleInALeg", "TestDepsFailsOnAModuleOutsideItsRowsLegs",
			"TestDepsFailsOnAnUnreadableDependenciesFile",
		},
	},
	{
		row: "deps", item: "a listed module no leg links",
		rule:         (*repository).staleRowFindings,
		plantedTests: []string{"TestDepsFailsOnAStaleRow"},
	},
	{
		row: "deps", item: "the root module requiring any module of this repository",
		rule:         (*repository).rootRequireFindings,
		plantedTests: []string{"TestDepsFailsOnTheRootRequiringSmtpproof", "TestDepsFailsOnTheRootRequiringCli"},
	},
	{
		row: "deps", item: "a first-party require §4.7's imports bullet does not name",
		rule:         (*repository).firstPartyRequireFindings,
		plantedTests: []string{"TestDepsFailsOnANestedModuleRequiringProxy", "TestDepsFailsOnAModuleRequiringWarp", "TestDepsFailsOnARequireNoPackageReaches"},
	},
	{
		row: "deps", item: "a module outside §4.7's table, or one no leg reads",
		rule:         (*repository).moduleSetFindings,
		plantedTests: []string{"TestDepsFailsOnAModuleOutsideTheTable", "TestDepsFailsOnAnAlternateModuleFile", "TestDepsFailsOnAModuleNoLegReads"},
	},
	{
		row: "deps", item: "from M10, a leg selecting a golang.org/x/text other than normalizer 1's",
		rule: func(self *repository, t testing.TB) []string {
			return rowOff(self.report, self.settings.switches.xTextIsNormalizerOnes, "xTextIsNormalizerOnes", self.xTextFindings(t))
		},
		switched: func(switches *rowSwitches) *bool {
			return &switches.xTextIsNormalizerOnes
		},
		plantedTests: []string{
			"TestDepsFailsOnAnOlderXText", "TestDepsFailsOnANewerXText", "TestDepsFailsOnASiblingLegsXText",
			"TestDepsFailsOnAReplacedXText",
		},
	},
	{
		row: "deps", item: "a shipped leg other than ur's linking go-sdk (D-MCP-1)",
		rule:         (*repository).mcpSdkLegFindings,
		plantedTests: []string{"TestDepsFailsOnGoSdkInAClientLeg"},
	},
	{
		row: "deps", item: "a shared module's version other than connect's, sdk's and server's",
		rule:         (*repository).sharedVersionFindings,
		plantedTests: []string{"TestDepsFailsOnASharedVersionMismatch", "TestDepsFailsOnAMissingSibling"},
	},
	{
		row: "deps", item: "a license §4.7 refuses, or a row its module's files do not back, word for word, beside every package a leg links",
		rule: (*repository).licenseRowFindings,
		plantedTests: []string{
			"TestDepsFailsOnARefusedLicenseId", "TestDepsFailsOnAnUnlicensedModule", "TestDepsFailsOnAGplFileUnderAnMitRow",
			"TestDepsFailsOnAnAdvertisingClauseUnderAnMitRow", "TestDepsFailsOnARefusedLicenseAtOneVersionOfTwo",
			"TestDepsFailsOnAnX11RowOverPlainMit", "TestDepsFailsOnAnX11ClauseWithoutMitsText",
			"TestDepsFailsOnASecondAdvertisingClauseUnderAnX11Row", "TestDepsFailsOnAnotherClauseUnderAnX11Row",
			"TestDepsFailsOnAnMit0RowOverPlainMit", "TestDepsFailsOnAnMitRowOverMit0",
			"TestDepsFailsOnABsd4ClauseUnderABsd3Row", "TestDepsFailsOnAnAddedRestrictionUnderAnMitRow",
			"TestDepsFailsOnAGplFileBesideALinkedPackage", "TestDepsFailsOnAGplFileAboveALinkedPackage",
			"TestDepsFailsOnANoteThatNoLongerMatches",
		},
	},

	{
		row: "layering", item: "the root importing a package of this module other than protocol and protocol/bridge",
		rule: (*repository).rootImportFindings,
		plantedTests: []string{
			"TestLayeringFailsOnTheRootImportingDevice", "TestLayeringFailsOnAnImportNoLegCompiles",
			"TestLayeringFailsOnAnInternalTestImport", "TestLayeringFailsOnANonTestFileClaimingTheExternalPackage",
		},
	},
	{
		row: "layering", item: "protocol beyond std, protobuf and protocol/bridge, or protocol/bridge beyond std and protobuf",
		rule: (*repository).protocolImportFindings,
		plantedTests: []string{
			"TestLayeringFailsOnProtocolImportingTheRoot", "TestLayeringFailsOnProtocolImportingConnect",
			"TestLayeringFailsOnBridgeImportingProtocol", "TestLayeringFailsOnANameThatOnlySharesProtobufsPrefix",
		},
	},
	{
		row: "layering", item: "a client package importing a <svc>service",
		rule: (*repository).clientEngineImportFindings,
		plantedTests: []string{
			"TestLayeringFailsOnTheRootImportingAnEngine", "TestLayeringFailsOnANewPackageImportingAnEngine",
			"TestLayeringFailsOnCliImportingAnEngine", "TestLayeringFailsOnTheRootImportingTheSearchSigner",
		},
	},
	{
		row: "layering", item: "DESIGN-COMPUTE §3.3's placement: a root compute family importing first-party code beyond connect and the root, computeservice, searchsigner or owner decision 594's packages importing server or sdk, or searchsigner importing computeservice",
		rule:         (*repository).computePlacementFindings,
		checkoutTest: "TestComputePlacement",
		plantedTests: []string{
			"TestComputePlacementFailsOnAnInferFileImportingServer", "TestComputePlacementFailsOnAComputeFileImportingSdk",
			"TestComputePlacementFailsOnAComputeFileImportingOperatorCore", "TestComputePlacementFailsOnSearchsignerImportingComputeservice",
			"TestComputePlacementFailsOnTheBrokerImportingServer", "TestComputePlacementFailsOnAServerHostedPackageImportingServer",
		},
	},
	{
		row: "layering", item: "a client or cli leg linking a <svc>service, or any shipped leg linking sidecartest",
		rule: (*repository).legEngineFindings,
		plantedTests: []string{
			"TestLayeringFailsOnAnEngineThroughSidecartest", "TestLayeringFailsOnAnEngineLinkingSidecartest",
			"TestLayeringFailsOnACliLegLinkingAStorageEngineThroughAnotherPackage",
		},
	},
	{
		row: "layering", item: "device beyond connect and protocol/bridge (§4.4, D-SDK-20)",
		rule: (*repository).deviceImportFindings,
		plantedTests: []string{
			"TestLayeringFailsOnDeviceImportingTheRoot", "TestLayeringFailsOnDeviceImportingProtocol",
			"TestLayeringFailsOnDevicesTaggedHookFileImportingTheRoot",
		},
	},
	{
		row: "layering", item: "goapp beyond std and golang.org/x/mod (DESIGN-COMPUTE §58.3)",
		rule:         (*repository).goAppImportFindings,
		plantedTests: []string{"TestLayeringFailsOnGoappImportingTheRoot"},
	},
	{
		row: "layering", item: "protocol/wire beyond std, or ur beyond std and protocol/wire (DESIGN-COMPUTE §58.5)",
		rule:         (*repository).goAppWireImportFindings,
		plantedTests: []string{"TestLayeringFailsOnWhatEveryGoAppWouldCarry"},
	},
	{
		row: "layering", item: "fill beyond std and x/net's idna and publicsuffix (§15.8)",
		rule:         (*repository).fillImportFindings,
		plantedTests: []string{"TestLayeringFailsOnWhatTheAutoFillExtensionWouldCarry"},
	},
	{
		row: "layering", item: "a network extension's or a Worker's leg linking what builds Go apps (DESIGN-COMPUTE §58.3; D-WASM-8)",
		rule:         (*repository).goAppLegFindings,
		plantedTests: []string{"TestLayeringFailsOnTheExtensionLinkingGoapp", "TestLayeringFailsOnThePageWorkerLinkingGoapp"},
	},
	{
		row: "layering", item: "a phone's, a page's or a network extension's leg linking the desktops' engine for Go apps (DESIGN-COMPUTE §58.2; D-WASM-2, D-WASM-8)",
		rule:         (*repository).goAppEngineLegFindings,
		plantedTests: []string{"TestLayeringFailsOnAPhoneLinkingTheGoAppEngine"},
	},
	{
		row: "layering", item: "a parent importing its child (R-REPO-5)",
		rule:         (*repository).parentImportFindings,
		plantedTests: []string{"TestLayeringFailsOnAParentImportingItsChild"},
	},
	{
		row: "layering", item: "generated protobuf outside protocol and protocol/bridge (§4.9)",
		rule:         (*repository).protoHomeFindings,
		plantedTests: []string{"TestLayeringFailsOnAPbGoOutsideProtocol"},
	},

	{
		row: "legs", item: "an sdk leg with no leg here, or a gomobile leg here that is no leg of sdk's (QD-908)",
		rule: (*repository).sdkLegRowFindings,
		plantedTests: []string{
			"TestLegsFailsOnAnSdkLegWithNoLegHere", "TestLegsFailsOnAGomobileLegSdkDoesNotList", "TestLegsFailsOnAnSdkTableItCannotFind",
		},
	},
	{
		row: "legs", item: "the ios_extension legs compiling a root or protocol file their list does not name, or linking any other package of this repository but device and protocol/bridge (D-SDK-20, DESIGN-DETAILS 4.2.3)",
		rule: func(self *repository, t testing.TB) []string {
			return rowOff(self.report, self.settings.switches.iosExtensionHoldsItsList, "iosExtensionHoldsItsList", self.iosExtensionFindings(t))
		},
		switched: func(switches *rowSwitches) *bool {
			return &switches.iosExtensionHoldsItsList
		},
		plantedTests: []string{
			"TestLegsFailsOnARootFileOffTheIosExtensionList", "TestLegsFailsOnAProtocolFileOffTheIosExtensionList",
			"TestLegsFailsOnTheMacExtensionSlice", "TestLegsFailsOnIosExtensionLinkingAnythingElseOfOurs",
			"TestLegsFailsOnAnIosExtensionListItCannotRead", "TestLegsFailsOnAMalformedIosExtensionList",
		},
	},
	{
		row: "legs", item: "the ios_extension legs linking a module or package the forwarding leg refuses (DESIGN-DETAILS 4.2.3)",
		rule: func(self *repository, t testing.TB) []string {
			return rowOff(self.report, self.settings.switches.iosExtensionHoldsItsList, "iosExtensionHoldsItsList", self.iosExtensionModuleFindings(t))
		},
		switched: func(switches *rowSwitches) *bool {
			return &switches.iosExtensionHoldsItsList
		},
		plantedTests: []string{
			"TestLegsFailsOnIosExtensionLinkingARefusedModule", "TestLegsFailsOnIosExtensionLinkingARefusedPackage",
			"TestLegsFailsOnIosExtensionLinkingAMethodPruningBreaker",
		},
	},
	{
		row: "legs", item: "the sidecar_http js leg's deps including any connect, gVisor or operator-core package (from M1; QD-856, amending owner decision 251 for this leg)",
		rule: func(self *repository, t testing.TB) []string {
			return rowOff(self.report, self.settings.switches.sidecarHttpLinksNoConnect, "sidecarHttpLinksNoConnect", self.sidecarHttpFindings(t))
		},
		switched: func(switches *rowSwitches) *bool {
			return &switches.sidecarHttpLinksNoConnect
		},
		plantedTests: []string{
			"TestLegsFailsOnSidecarHttpLinkingConnect", "TestLegsFailsOnSidecarHttpLinkingGvisor",
			"TestLegsFailsOnSidecarHttpThroughProtocol", "TestLegsFailsOnSidecarHttpLinkingOperatorCore",
		},
	},
	{
		row: "legs", item: "a mail server or verifier library on the sidecar_http leg (R-MAIL-13)",
		rule:         (*repository).sidecarHttpMailFindings,
		plantedTests: []string{"TestLegsFailsOnSidecarHttpLinkingAMailLibrary"},
	},
	{
		row: "legs", item: "a host_*.go file on the sidecar_http leg (§18.10)",
		rule:         (*repository).hostFileFindings,
		plantedTests: []string{"TestLegsFailsOnAHostFileWithoutTheTag"},
	},
	{
		row: "legs", item: "a search_remote_ file on the sidecar_http leg, whose page Worker asks no indexer (§11.14, §18.4)",
		rule:         (*repository).searchRemoteWorkerFindings,
		plantedTests: []string{"TestLegsFailsOnASearchRemoteFileOnTheWorkerLeg"},
	},
	{
		row: "legs", item: "DESIGN-COMPUTE §15.4's browser legs: a root compute family's file on the sidecar_http leg, or an sdk file declaring §15.3's surface on sdk.wasm's js leg",
		rule:         (*repository).computeBrowserLegFindings,
		checkoutTest: "TestComputeStaysOffTheSidecarHttpLeg",
		plantedTests: []string{
			"TestComputeBrowserLegFailsOnAComputeFileWithoutTheTag", "TestComputeBrowserLegFailsOnAnSdkComputeShellOnTheJsLeg",
			"TestComputeBrowserLegFindsProgramBindingsOnTheJsLeg",
		},
	},
	{
		row: "legs", item: "the sidecar_page js leg without a file of the storage service or of the engines' host (storage_*.go, host_*.go) that the apps' js leg compiles, with a server engine's host (host_*.go) that leg does not compile, its root linking a server engine, and its closure without the full connect client (§18.8, §18.10; owner decisions 794 and 816)",
		rule: (*repository).pageLegStoreFindings,
		plantedTests: []string{
			"TestLegsFailsOnAStoreFileOffThePageLeg", "TestLegsFailsOnAStorageServiceUnlikeTheAppsOnThePageLeg",
			"TestLegsFailsOnAnEngineOnThePageLeg", "TestLegsFailsOnAPageLegWithoutConnect",
		},
	},
	{
		row: "legs", item: "a root or protocol file naming sidecar_page that links on the sidecar_http leg or a forwarding leg, which the page tag never moves (§18.10; owner decision 794)",
		rule:         (*repository).pageTagLegFindings,
		plantedTests: []string{"TestLegsFailsOnAPageTagFileOnTheOtherLegs"},
	},
	{
		row: "legs", item: "DESIGN-COMPUTE §7.5's page leg: a root compute family's file the apps' js leg compiles left off the sidecar_page leg, or one on the sidecar_http leg (owner decision 794)",
		rule:         (*repository).pageLegComputeFindings,
		checkoutTest: "TestComputeOnThePageLeg",
		plantedTests: []string{
			"TestComputeOnThePageLegFailsOnAComputeFileOffTheLeg", "TestComputeOnThePageLegFailsOnAComputeFileOnTheHttpLeg",
		},
	},
	{
		row: "legs", item: "from M10, the ios_extension legs compiling an index or search file, or evsindex.proto's or search.proto's descriptors (§18.10, §22.5's §18 row; QD-988)",
		rule: func(self *repository, t testing.TB) []string {
			return rowOff(self.report, self.settings.switches.iosExtensionLinksNoIndex, "iosExtensionLinksNoIndex", self.iosExtensionIndexFindings(t))
		},
		switched: func(switches *rowSwitches) *bool {
			return &switches.iosExtensionLinksNoIndex
		},
		plantedTests: []string{"TestLegsFailsOnAnIndexFileOnTheIosExtensionLeg", "TestLegsFailsOnSearchsProtoOnTheIosExtensionLeg"},
	},
	{
		row: "legs", item: "net/rpc or template packages on ios, android or js",
		rule: (*repository).pruningFindings,
		plantedTests: []string{
			"TestLegsFailsOnNetRpcOnIos", "TestLegsFailsOnTextTemplateOnAndroid", "TestLegsFailsOnHtmlTemplateOnJs",
			"TestLegsFailsOnATemplateSubpackage",
		},
	},
	{
		row: "legs", item: "a dynamic reflect lookup in shipped code (§18.10)",
		rule: (*repository).reflectLookupFindings,
		plantedTests: []string{
			"TestLegsFailsOnADynamicReflectLookup", "TestLegsFailsOnAReflectMethodsIterator", "TestLegsFailsOnAReflectMethodExpression",
			"TestLegsFailsOnAStoredReflectMethodValue", "TestLegsFailsOnALookupThroughAnInterfaceInAFileWithoutReflect",
			"TestLegsFailsOnALookupPromotedFromAnEmbeddedField", "TestLegsFailsOnALookupThroughATypeParameter",
			"TestLegsFailsOnAMethodOfTheLookupsShapeOnAnotherType", "TestLegsFailsOnAReflectLookupOnlyAndroidCompiles",
			"TestLegsFailsOnALegTheReflectRuleCannotCompile",
		},
	},
	{
		row: "legs", item: "a leg that does not compile, on each leg this host has the toolchain for (§22.4's T1)",
		rule: (*repository).legCompileFindings,
		plantedTests: []string{
			"TestLegsFailsOnAFileOnlyWindowsCompiles", "TestLegsFailsOnATestOnlyJsCompiles",
			"TestLegsFailsOnACliFileOnlyWindowsArm64Compiles", "TestLegsFailsOnAPageWorkerFileThatDoesNotCompile",
			"TestLegsFailsOnAnEngineFileOnlyArm64Compiles", "TestLegsFailsOnACgoFileThisHostCompiles",
			"TestLegsFailsOnAFileOnlyAndroidCompiles", "TestLegsLeaveOutOfAnIosLegWhatOnlyABuildWithoutCgoHas",
		},
	},

	{
		row: "legs", item: "the every-leg runner's table and these legs differing, either way (TEST-M1-07)",
		checkoutTest: "TestLegRunnerTableMatchesCheck",
		plantedTests: []string{"TestLegRunnerTableFailsOnADrift"},
	},

	{
		row: "cgo", item: "CgoFiles anywhere in this repository, except keychain_darwin.go",
		rule: (*repository).cgoSourceFindings,
		plantedTests: []string{
			"TestCgoFailsOnACgoFileInTheRoot", "TestCgoFailsOnACgoFileNoLegCompiles", "TestCgoFailsOnAKeychainFileInTheWrongPackage",
		},
	},
	{
		row: "cgo", item: "CgoFiles on a leg, keychain_darwin.go outside §5.10's fallback leg included",
		rule: (*repository).cgoLegFindings,
		plantedTests: []string{
			"TestCgoFailsOnACgoFileOnALeg", "TestCgoFailsOnTheKeychainFileOutsideTheFallbackLeg",
			"TestCgoFailsOnAKeychainFileInAnotherPackageOnTheFallbackLeg", "TestCgoFailsOnANewThirdPartyCgoFile",
		},
	},

	{
		row: "hygiene", item: "replaces other than §4.7's",
		rule: (*repository).replaceFindings,
		plantedTests: []string{
			"TestHygieneFailsOnAnExtraReplace", "TestHygieneFailsOnAMovedReplace", "TestHygieneFailsOnAMissingReplace", "TestHygieneFailsOnAMissingQuicGoReplace",
			"TestHygieneFailsOnAReplaceOfWarp",
			"TestHygieneFailsOnANestedModuleNotRepeatingAReplace", "TestHygieneFailsOnAVersionedReplace",
			"TestHygieneFailsOnAReleaseBranchExtraReplace", "TestHygieneFailsOnAMovedForkReplace",
			"TestHygieneFailsOnAModuleLinkingAForkWithoutItsReplace",
		},
	},
	{
		row: "hygiene", item: "a name that only a fork in third_party/ has, in a file that builds off js, which no project outside compiles (§4.7, QD-193)",
		rule: (*repository).forkOnlyFindings,
		plantedTests: []string{
			"TestHygieneFailsOnATypeOnlyAForkHas", "TestHygieneFailsOnAMethodOnlyAForkHas",
			"TestHygieneFailsOnAForkOnlyNameUnderAnAlias",
		},
	},
	{
		row: "hygiene", item: "go and tool lines other than §4.7's",
		rule:         (*repository).moduleLineFindings,
		plantedTests: []string{"TestHygieneFailsOnAnotherGoLine", "TestHygieneFailsOnAnExtraToolLine"},
	},
	{
		row: "hygiene", item: "a go.work file",
		rule:         (*repository).workFileFindings,
		plantedTests: []string{"TestHygieneFailsOnAGoWorkFile"},
	},
	{
		row: "hygiene", item: "a package beside mlsinterop's own, or a file naming mlsinterop or cli so that the release's rewrite would break it (§4.9)",
		rule: (*repository).untaggedSubpackageFindings,
		plantedTests: []string{
			"TestHygieneAllowsASubpackageOfCli", "TestHygieneFailsOnASubpackageOfMlsinterop", "TestHygieneAllowsACommandBesideMlsinterop",
			"TestHygieneFailsOnAnExternalTestImportingMlsinterop", "TestHygieneFailsOnAQuotedPathOfCliOutsideAnImport",
			"TestHygieneFailsOnAnEscapedQuotedPathOfCli",
		},
	},
	{
		row: "hygiene", item: "a path of this repository that the release's rewrite leaves without its /vN, such as one on a line naming the root beside a subpackage (§4.9; QD-1003)",
		rule: (*repository).unversionedReleasePathFindings,
		plantedTests: []string{
			"TestHygieneFailsOnALineNamingTheRootBesideASubpackage", "TestHygieneFailsOnASubpackageOnALineHoldingAVersion",
		},
	},
	{
		row: "hygiene", item: "a path the go command refuses in a module zip, which makes a tag no consumer can download (§4.9)",
		rule: (*repository).moduleZipFindings,
		plantedTests: []string{
			"TestHygieneFailsOnAReservedWindowsName", "TestHygieneFailsOnACharacterAModuleZipRefuses",
			"TestHygieneFailsOnATrailingDot", "TestHygieneFailsOnAPathInANestedModule",
			"TestHygieneFailsOnTwoPathsThatDifferOnlyInCase",
		},
	},
	{
		row: "hygiene", item: "registry conflicts",
		rule: (*repository).registryFindings,
		plantedTests: []string{
			"TestHygieneFailsOnTwoFilesDeclaringOneMessage", "TestHygieneFailsOnAConflictWithConnect",
			"TestHygieneFailsOnAProtoRegisteredOutsideItsPath", "TestHygieneFailsOnAnotherProtoPackage",
		},
	},
	{
		row: "hygiene", item: "stale generated code",
		rule: (*repository).staleGeneratedFindings,
		plantedTests: []string{
			"TestHygieneFailsOnAProtoEditedAfterGeneration", "TestHygieneFailsOnAHandEditedPbGo", "TestHygieneFailsOnAMissingPbGo",
			"TestHygieneFailsOnAnOrphanPbGo", "TestHygieneFailsOnAnotherPluginVersion", "TestHygieneFailsOnAStalePbGoOnAReleaseBranch",
			"TestHygieneFailsOnGeneratedCodeItCannotRegenerate", "TestHygieneFailsOnAMissingProtoc",
			"TestHygieneFailsOnGeneratedCodeWhoseTestIsGone", "TestHygieneFailsOnAGeneratedFileOffTheIosExtensionListWithoutItsTag",
			"TestHygieneFailsOnAGeneratedFileOnTheIosExtensionListWithTheTag",
		},
	},
	{
		row: "hygiene", item: "a release leg built with sidecar_testhooks: the leg's tags",
		rule: func(self *repository, t testing.TB) []string {
			return self.legTagFindings()
		},
		plantedTests: []string{"TestHygieneFailsOnAReleaseLegWithTheHooksTag", "TestHygieneFailsOnAReleaseLegWithTheLeakTag"},
	},
	{
		row: "hygiene", item: "a release leg built with sidecar_testhooks: the host's GOFLAGS, in the variable and every go env file",
		rule: func(self *repository, t testing.TB) []string {
			return self.hostGoflagsFindings(os.Environ())
		},
		plantedTests: []string{
			"TestHygieneFailsOnTheHooksTagInGoflags", "TestHygieneFailsOnTheHooksTagInTheGoflagsVariable",
			"TestHygieneFailsOnTheHooksTagInTheGoEnvFile", "TestHygieneFailsOnTheHooksTagInAGoEnvFileTheVariableHides",
			"TestHygieneFailsOnTheHooksTagInTheDefaultGoEnvFile", "TestHygieneFailsOnTheHooksTagInGorootsGoEnv",
			"TestHygieneFailsOnAGoflagsSourceItCannotRead",
		},
	},
	{
		row: "hygiene", item: "a release leg built with sidecar_testhooks: a file it compiles that answers to the tag",
		rule: (*repository).legHookFileFindings,
		plantedTests: []string{
			"TestHygieneFailsOnALegLinkingTheRootHookFile", "TestHygieneFailsOnALegLinkingAPackagesHookFile",
			"TestHygieneFailsOnAHookFileAnotherConstraintLetsIn", "TestHygieneFailsOnALegLinkingAFileTheRulesSkip",
			"TestHygieneFailsOnACgoFileAnsweringToTheTag", "TestHygieneFailsOnALegLinkingACgoFileTheRulesSkip",
			"TestHygieneFailsOnAPlusBuildLineTheRulesDoNotRead", "TestHygieneFailsOnATaggedCopyThatIsNotTheCheckouts",
			"TestHygieneFailsOnATaggedCopyHoldingAFileTheCheckoutLacks",
		},
	},
	{
		row: "hygiene", item: "a release leg built with sidecar_testhooks: a package's hook pair",
		rule: (*repository).hookPairFindings,
		plantedTests: []string{
			"TestHygieneFailsOnAPackagesHookWithABody", "TestHygieneFailsOnAPackagesHookWithNoTag",
			"TestHygieneFailsOnAPackagesHookHeldInAVariable", "TestHygieneFailsOnAPackagesHalfMissing",
			"TestHygieneFailsOnAPackagesTaggedHalfNotForwarding", "TestHygieneFailsOnAHookPairInANestedModule",
			"TestHygieneFailsOnAnEntryPointWithoutTheTag", "TestHygieneFailsOnAnEntryPointOutsideTheRoot",
			"TestHygieneFailsOnAHookWithAnotherSignature", "TestHygieneFailsOnADeviceEntryPoint",
			"TestHygieneFailsOnADeviceInstallerWithoutTheTag", "TestHygieneFailsOnADeviceHookWithABody",
			"TestHygieneFailsOnAHookBodyBesideAnEmptyHalf", "TestHygieneFailsOnATaggedHalfBesideOneForwarding",
			"TestHygieneFailsOnAHookWithNoBodyOfItsOwn", "TestHygieneFailsOnAHookDeclaredAsAMethod",
			"TestHygieneFailsOnAnEntryPointDeclaredAsAMethod", "TestHygieneFailsOnAHookHeldInAField",
			"TestHygieneFailsOnAHookPassedAsAParameter", "TestHygieneFailsOnAHookShadowedByALocal",
		},
	},
	{
		row: "hygiene", item: "a release leg built with sidecar_testhooks: a Makefile's build line",
		rule: (*repository).makefileTagFindings,
		plantedTests: []string{
			"TestHygieneFailsOnAMakefileBuildingWithTheTag", "TestHygieneFailsOnAMakefileBuildingBesideATest",
			"TestHygieneFailsOnGomobileBindingWithTheTag", "TestHygieneFailsOnAConsumerMakefileBuildingWithTheTag",
			"TestHygieneFailsOnAMissingConsumerMakefile",
		},
	},
	{
		row: "hygiene", item: "a release leg built with sidecar_testhooks: what the artifact says of itself",
		checkoutTest: "TestHygieneReleaseBinary",
		plantedTests: []string{
			"TestHygieneFailsOnABinaryBuiltWithTheTag", "TestHygieneFailsOnABinaryItCannotRead",
			"TestHygieneFailsOnAUrThisHostBuildsWithTheTag", "TestHygieneFailsOnAGoCommandThatAddsTheTag",
			"TestHygieneFailsOnAUrThisHostCannotBuild",
		},
	},
	{
		row: "hygiene", item: "§22.4's clock rule: time's clock read outside a Clock in the root, an engine, mcp or device, but for a listed exception",
		rule: (*repository).wallClockFindings,
		plantedTests: []string{
			"TestClockFailsOnAWallClockCallInTheRoot", "TestClockFailsOnAWallClockCallInAnEngine",
			"TestClockFailsOnAWallClockCallInDevice", "TestClockFailsOnAWallClockCallInMcp",
			"TestClockFailsOnTheWallClockPassedAsAValue", "TestClockFailsOnAnAliasedTimeImport",
			"TestClockFailsOnACallBesideAListedException", "TestClockFailsOnACallBehindABuildTag",
		},
	},
	{
		row: "hygiene", item: "owner decision 1740's one reader: an id's text taken apart outside sidecar.ParseId and ParseIdDigits, but for a listed exception",
		rule: (*repository).idReaderFindings,
		plantedTests: []string{
			"TestIdRuleFailsOnHexMadeAnId", "TestIdRuleFailsOnAnIdsLength", "TestIdRuleFailsBesideAListedException",
		},
	},
	{
		row: "hygiene", item: "§22.9's conformance ledger: a row with no entry, a peer list the design changed, a pin that is no version, or one moved with no run since (D-TEST-7); and DESIGN-COMPUTE §18's pinned peers: an entry naming no §18 row, or quoting words its row no longer holds",
		checkoutTest: "TestConformanceLedger",
		plantedTests: []string{
			"TestConformanceLedgerFailsOnAChangedPinWithNoRun", "TestConformanceLedgerFailsOnASection229RowWithNoEntry",
			"TestConformanceLedgerFailsOnAChangedPeerList", "TestConformanceLedgerFailsOnARowTheDesignDoesNotHold",
			"TestConformanceLedgerFailsOnLatestAsAPin", "TestConformanceLedgerFailsOnARunMissingWhatItMustRecord",
			"TestConformanceLedgerFailsOnAComputeQuoteTheDesignDropped", "TestConformanceLedgerFailsOnAComputeRowTheDesignDoesNotHold",
		},
	},
	{
		row: "hygiene", item: "INTEGRATION.md §10.8's map guard: a design case with no §10.5 row or a row whose test is missing from §10.10",
		checkoutTest: "TestIntegrationMapCoversTheDesign",
		plantedTests: []string{"TestIntegrationMapFailsOnDesignOrTestDrift"},
	},
	{
		row: "hygiene", item: "test.sh: a failed phase passing or retried, a go test without -count=1, an unknown cadence, a process left behind, a gate run missing a phase (D-TEST-1, R-TEST-9)",
		checkoutTest: "TestTestShPlansEveryModuleOfThisTree",
		plantedTests: []string{
			"TestTestShFailingTestExitsNonZeroWithNoFooter", "TestTestShPhasePassingOnASecondCallStillFails",
			"TestTestShRunsEveryMergePhaseWithCountOne", "TestTestShRefusesAnUnknownCadence",
			"TestTestShLeavesNoProcessBehind", "TestTestShGateFailsOnAPhaseNotRun",
		},
	},
	{
		row: "hygiene", item: "CODESTYLE's tests: a real-time wait in a test, time.Sleep or a timer whose firing is no failing guard, scaled by sidecartest's time factor or not (R-TEST-1; S-GOV-3)",
		rule: (*repository).realTimeWaitFindings,
		plantedTests: []string{
			"TestTestRulesFailOnASleepInATest", "TestTestRulesFailOnANegativeTimeout", "TestTestRulesFailOnASleepInANestedModule",
			"TestTestRulesFailOnATimerHeldAndNeverFailing", "TestTestRulesAllowFailingGuardsAndTheFakeClock",
			"TestTestRulesAllowScaledGuards", "TestTestRulesFailOnAScaledNegativeTimeout", "TestTestRulesFailOnAScaledSleep",
		},
	},
	{
		row: "hygiene", item: "CODESTYLE's tests: t.Run whose result nothing reads, a positive subtest",
		rule:         (*repository).positiveSubtestFindings,
		plantedTests: []string{"TestTestRulesFailOnAPositiveSubtest", "TestTestRulesAllowASubtestExpectedToFail"},
	},
	{
		row: "hygiene", item: "CODESTYLE's test data: a routable address outside the documentation ranges, or a real hostname, but a listed exception (I-13)",
		rule: (*repository).testDataFindings,
		plantedTests: []string{
			"TestTestRulesFailOnARoutableAddress", "TestTestRulesFailOnARoutableIpv6Address", "TestTestRulesFailOnARealHostname",
			"TestTestRulesFailOnAValueBesideAListedException", "TestTestRulesAllowSyntheticData",
		},
	},
	{
		row: "hygiene", item: "testdata/barriers.txt: a testHookBarrier or testHookSecret site it does not list, or a barrier name no inventory can read",
		checkoutTest: "TestBarrierInventoryIsCurrent",
		plantedTests: []string{
			"TestBarrierInventoryFailsOnAnUnlistedSite", "TestBarrierInventoryFailsOnANameItCannotRead",
			"TestBarrierInventoryFailsOnAStaleLine", "TestBarrierInventoryRegeneratesToItself",
		},
	},
	{
		row: "hygiene", item: "§22.6's fuzz registry: a func Fuzz with no row, a row past its milestone with no target, empty or unnamed seeds, a crasher with no regression test, a second implementation its tests do not import, or a §22.6 bullet with no row (D-TEST-4; TEST-M1-10)",
		checkoutTest: "TestFuzzRegistry",
		plantedTests: []string{
			"TestFuzzRegistryFailsOnATargetWithNoRow", "TestFuzzRegistryFailsOnATargetPastItsMilestone",
			"TestFuzzRegistryFailsOnEmptySeeds", "TestFuzzRegistryFailsOnAnUnnamedCorpus", "TestFuzzRegistryFailsOnABulletWithNoRow",
			"TestFuzzRegistryFailsOnASecondImplementationNotImported", "TestFuzzRegistryFailsOnACrasherWithNoRegressionTest",
			"TestFuzzRegistryFailsWhenLandedParts", "TestFuzzRegistryHoldsOnTheCleanFixture",
		},
	},
	{
		row: "hygiene", item: "§22.6's seeds: a registered target no seed of which runs under test.sh's go test, untagged or under sidecar_testhooks (owner decision 101)",
		checkoutTest: "TestFuzzSeedsRunUnderTestSh",
		plantedTests: []string{"TestFuzzSeedsFailOnALoopOverNothing"},
	},
	{
		row: "hygiene", item: "a schedule's Await or Release naming a barrier no site holds, which at run time is only a timeout",
		checkoutTest: "TestScheduleBarriersAllExist",
		plantedTests: []string{"TestScheduleFailsOnATypoedBarrier", "TestScheduleAllowsAConstantBarrierAndItsKey"},
	},
	{
		row: "hygiene", item: "govulncheck findings",
		checkoutTest: "TestHygieneGovulncheck",
		plantedTests: []string{"TestHygieneFailsOnAVulnerableCallOnALeg", "TestHygieneFailsOnAnUnreachableVulnDatabase"},
	},
	{
		row: "hygiene", item: "DESIGN-COMPUTE §28.7's support log registry malformed or a generated registry file out of date",
		checkoutTest: "TestSupportLogRegistryIsCurrent",
		plantedTests: []string{
			"TestSupportLogRegistryFailsOnAPlantedRepeatedNumber", "TestSupportLogRegistryFailsOnAPlantedUndeclaredField",
			"TestSupportLogRegistryFailsWhenComponentsClaimOneNumber", "TestSupportLogRegistryFailsOnAnIdentifierOutsideItsBlock",
			"TestSupportLogRegistryFailsOnAPlantedFreeTextType", "TestSupportLogRegistryFailsOnAPlantedStaleGeneratedFile",
			"TestSupportLogRegistryFailsOnAGeneratedFileWithoutItsRegistry",
		},
	},
	{
		row: "hygiene", item: "DESIGN-COMPUTE §28.7's analyzer: a support log write passing a field that is no constructor its code declares",
		checkoutTest: "TestSupportLogEventsAreDeclared",
		plantedTests: []string{
			"TestSupportLogEventsFailOnAFieldTheCodeDoesNotDeclare", "TestSupportLogEventsFailOnAFieldThatIsNoConstructor",
			"TestSupportLogEventsFailOnASpread", "TestSupportLogEventsFailOnACodeTheRegistryDoesNotDeclare",
			"TestSupportLogEventsFailOnAFieldBuiltAwayFromItsWrite", "TestSupportLogEventsFailOnAFieldLiteral",
			"TestSupportLogEventsFailOnAnInternalBuilder",
		},
	},

	{
		row: "x9", item: "a connect shape §4.6 rejects, defers or leaves for later (C1, C2, C4, C6b, C7, C10, C17)",
		rule: (*repository).x9ShapeFindings,
		plantedTests: []string{
			"TestX9FailsOnAnExportedReservedRegistration", "TestX9FailsOnAFilterOption", "TestX9FailsOnAJsCarrier",
			"TestX9FailsOnATunForwarder", "TestX9FailsOnACallerLaneKey", "TestX9FailsOnAPushMessageType",
			"TestX9FailsOnAGvisorFreeJsTag",
		},
	},
	{
		row: "x9", item: "a connect proto that is not additive against connect's main, or no main to compare (D-REPO-5)",
		rule: (*repository).x9ProtoFindings,
		plantedTests: []string{
			"TestX9FailsOnARenumberedField", "TestX9FailsOnARetypedField", "TestX9FailsOnARemovedEnumValue",
			"TestX9FailsOnARemovedMessage", "TestX9AllowsAnAddedField", "TestX9FailsWithoutConnectsMain",
			"TestX9ReadsTheMainConnectMerged", "TestX9KeepsMainWhenTheBranchesDiverge",
			"TestX9FailsOnASidecarOnlyRetirement", "TestX9KeepsMainReservations",
		},
	},
	{
		row: "x9", item: "a connect change landing before the row it follows, C18's before C13's (§4.18)",
		rule:         (*repository).x9OrderFindings,
		plantedTests: []string{"TestX9FailsOnC18BeforeC13"},
	},
	{
		row: "x9", item: "connect requiring sidecar (R-REPO-2)",
		rule:         (*repository).x9ConnectRequireFindings,
		plantedTests: []string{"TestX9FailsOnConnectRequiringSidecar"},
	},
	{
		row: "x9", item: "a landed connect change no default-off test pins: reported here, refused by TestX9ReadyForMain",
		rule:         (*repository).x9DefaultOffReport,
		plantedTests: []string{"TestX9ReportsAMarkerWithNoDefaultOffTest"},
	},
	{
		row: "x9", item: "what merge-out's TestX9ReadyForMain refuses before connect's main, at the gate's milestone",
		checkoutTest: "TestX9ReadyForMain",
		plantedTests: []string{
			"TestX9ReadyForMainRefusesAMarkerWithNoDefaultOffTest", "TestX9ReadyForMainRefusesARowDueWithNoMarker",
			"TestX9ReadyForMainPassesAReadyConnect",
		},
	},

	{
		row: "size", item: "the forwarding leg adding over §18.10's 7.5 MiB to the ios_extension leg, stripped (Q-SDK-7; owner decisions 215 and 491)",
		checkoutTest: "TestSizeVerdictsHoldTheirLimits",
		plantedTests: []string{"TestSizeFailsOnAForwardingLegOverItsLimit"},
	},
	{
		row: "size", item: "the sidecar_http js leg past §18.10's goal and miss rule",
		checkoutTest: "TestSizeVerdictsHoldTheirLimits",
		plantedTests: []string{"TestSizeFailsOnSidecarHttpOverItsGoal", "TestSizeFailsOnSidecarHttpOverItsMissGate"},
	},
	{
		row: "size", item: "from M13a, the sidecar_page js leg, or the program that runs in its place, past the owner's limit of 200 MB (§18.10; owner decision 1492), or a program that ur.io loads beside it past its own, or with the code of such a program in it, or with more data segments than a browser takes",
		checkoutTest: "TestPageLegLimitIsTheOwners",
		plantedTests: []string{"TestSizeFailsOnSidecarPageOverItsGate", "TestSizeFailsOnAPageProgramOverItsGate", "TestSizeFailsOnCodeOfAnotherProgramInTheMain", "TestSizeFailsOnSidecarPageWithTooManySegments"},
	},
}

// One repository over this checkout for every test here, so each closure is listed once.
var thisCheckout = sync.OnceValues(func() (*repository, error) {
	return openRepository("..", defaultCheckSettings(), defaultBuildLegs())
})

// What this run did not enforce or leaned on, for the end of make check's output. A run that passes
// says so too: a switched-off row or a license exception should not need a failure to be seen.
var (
	runReportLock  sync.Mutex
	runReportLines = map[string]bool{}
)

// This checkout, reporting to the test's log and to the end of the run.
func openThisCheckout(t testing.TB) *repository {
	t.Helper()
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	repository.listAllLegs()
	repository.report = func(format string, arguments ...any) {
		t.Logf(format, arguments...)
		runReportLock.Lock()
		defer runReportLock.Unlock()
		runReportLines[findingf(format, arguments...)] = true
	}
	return repository
}

// Runs the tests, then prints the run's report. make check runs this package in go test's local
// directory mode, which is what lets a passing run's output through.
func TestMain(m *testing.M) {
	code := m.Run()
	lines := slices.Sorted(maps.Keys(runReportLines))
	for _, line := range lines {
		fmt.Println("make check:", line)
	}
	os.Exit(code)
}

// Runs one block row of failsOnRows over this checkout.
func runRow(t *testing.T, row string) {
	t.Helper()
	repository := openThisCheckout(t)
	matched := false
	for _, entry := range failsOnRows {
		if entry.row == row && entry.rule != nil {
			matched = true
			failFindings(t, row, entry.rule(repository, t))
		}
	}
	if !matched {
		t.Fatalf("no rule is in the %s row", row)
	}
}

func TestDeps(t *testing.T) {
	runRow(t, "deps")
}

func TestLayering(t *testing.T) {
	runRow(t, "layering")
}

func TestLegs(t *testing.T) {
	runRow(t, "legs")
}

func TestCgo(t *testing.T) {
	runRow(t, "cgo")
}

func TestHygiene(t *testing.T) {
	runRow(t, "hygiene")
}

// §4.7's last hygiene item. It reaches the module proxy and vuln.go.dev, so a host without them
// fails this rather than passing it.
func TestHygieneGovulncheck(t *testing.T) {
	repository := openThisCheckout(t)
	failFindings(t, "govulncheck", repository.vulnFindings(repository.installGovulncheck(t)))
}

// §22.4's last reading: what an artifact says of itself. make check builds ur as a release step on
// this host builds, with the host's own go configuration rather than the rules' environment, and
// reads it; RELEASE_BINARIES on the make line adds the release's real artifacts. Nothing passes
// RELEASE_BINARIES yet, since run.sh runs make check before it builds anything and builds no ur, so a
// run without it says what it read.
func TestHygieneReleaseBinary(t *testing.T) {
	repository := openThisCheckout(t)
	failFindings(t, "hygiene", hostBinaryFindings(t, repository.module(t, "cli").directory, os.Environ()))
	artifacts := strings.Fields(os.Getenv("RELEASE_BINARIES"))
	if len(artifacts) == 0 {
		repository.report("RELEASE_BINARIES named no artifact, so the artifact reading read only the ur this host builds")
	}
	for _, artifact := range artifacts {
		failFindings(t, "hygiene", releaseBinaryFindings(artifact))
	}
}

// The tests a package declares, read off its own source, for the index below.
func declaredTests(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]bool{}
	fileSet := token.NewFileSet()
	for _, file := range files {
		syntax, err := parser.ParseFile(fileSet, file, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range syntax.Decls {
			if funcDecl, ok := decl.(*ast.FuncDecl); ok && strings.HasPrefix(funcDecl.Name.Name, "Test") {
				tests[funcDecl.Name.Name] = true
			}
		}
	}
	return tests
}

// Every row has a rule and at least one planted test that exists, and every test named for a
// failure is on some row, both ways, so the index cannot drift from what actually runs.
func TestEveryRowHasARuleAndAPlantedViolation(t *testing.T) {
	tests := declaredTests(t)
	indexed := map[string]bool{}
	for _, entry := range failsOnRows {
		if entry.rule == nil && !tests[entry.checkoutTest] {
			t.Errorf("%s has no rule and no test that reads this checkout", entry.item)
		}
		if len(entry.plantedTests) == 0 {
			t.Errorf("%s has no planted test", entry.item)
		}
		for _, name := range entry.plantedTests {
			indexed[name] = true
			if !tests[name] {
				t.Errorf("%s names %s, which does not exist", entry.item, name)
			}
		}
	}
	planted := regexp.MustCompile(`^Test[A-Za-z0-9]+FailsOn`)
	for name := range tests {
		if planted.MatchString(name) && !indexed[name] {
			t.Errorf("%s is on no row", name)
		}
	}
	for _, row := range []string{"deps", "layering", "legs", "cgo", "hygiene", "x9", "size"} {
		if !slices.ContainsFunc(failsOnRows, func(entry failsOnRow) bool { return entry.row == row }) {
			t.Errorf("no rule is in the %s row", row)
		}
	}
}

// §4.18's late rows each stand behind a named switch, and a switch off under a row that holds is a
// rule nobody is enforcing for no reason. A row that does not hold yet may stay off, and says so.
func TestRowsThatStartLaterHoldNow(t *testing.T) {
	repository := openThisCheckout(t)
	switched := 0
	for _, entry := range failsOnRows {
		if entry.switched == nil {
			continue
		}
		switched += 1
		switchOn := entry.switched(&repository.settings.switches)
		if *switchOn {
			continue
		}
		*switchOn = true
		findings := entry.rule(repository, t)
		*switchOn = false
		if len(findings) == 0 {
			t.Errorf("%s holds, so its switch should be on", entry.item)
		}
	}
	if switched != 5 {
		t.Errorf("%d rows stand behind a switch; §4.18 starts three in make check, the ios_extension one as two rows (DESIGN-DETAILS 4.2.3), and QD-988's index split one more", switched)
	}
}

// Each switch governs its own row, in a run with the row's violation planted: off, the row passes
// and reports the finding; on, the row fails on it.
func TestEachSwitchGovernsItsRow(t *testing.T) {
	for _, c := range []struct {
		item  string
		plant func(fixture *fixture)
		legs  []string
	}{
		{
			item: "the sidecar_http js leg's deps including any connect, gVisor or operator-core package (from M1; QD-856, amending owner decision 251 for this leg)",
			plant: func(fixture *fixture) {
				fixture.edit("connect_require.go", "//go:build !sidecar_http\n\n", "")
			},
			legs: []string{sidecarHttpLegName},
		},
		{
			item: "the ios_extension legs compiling a root or protocol file their list does not name, or linking any other package of this repository but device and protocol/bridge (D-SDK-20, DESIGN-DETAILS 4.2.3)",
			plant: func(fixture *fixture) {
				fixture.write("mail_planted.go", "package sidecar\n")
			},
			legs: []string{iosExtensionLegName},
		},
		{
			item: "the ios_extension legs linking a module or package the forwarding leg refuses (DESIGN-DETAILS 4.2.3)",
			plant: func(fixture *fixture) {
				fixture.write("planted.go", "package sidecar\n\nimport _ \"text/template\"\n")
			},
			legs: []string{iosExtensionLegName},
		},
		{
			item: "from M10, a leg selecting a golang.org/x/text other than normalizer 1's",
			plant: func(fixture *fixture) {
				fixture.writeSibling("sdk/js/go.mod", "module @sdk@/js\n\ngo 1.27.5\n\nrequire golang.org/x/text v0.41.0\n")
			},
			legs: []string{"root linux/amd64"},
		},
		{
			item: "from M10, the ios_extension legs compiling an index or search file, or evsindex.proto's or search.proto's descriptors (§18.10, §22.5's §18 row; QD-988)",
			plant: func(fixture *fixture) {
				fixture.write("evs_index_planted.go", "package sidecar\n")
			},
			legs: []string{iosExtensionLegName},
		},
	} {
		index := slices.IndexFunc(failsOnRows, func(entry failsOnRow) bool { return entry.item == c.item })
		if index < 0 {
			t.Fatalf("no row reads %q", c.item)
		}
		entry := failsOnRows[index]
		fixture := newFixture(t)
		fixture.keepLegs(c.legs...)
		c.plant(fixture)

		*entry.switched(&fixture.settings.switches) = false
		repository := fixture.open()
		reports := []string{}
		repository.report = func(format string, arguments ...any) {
			reports = append(reports, findingf(format, arguments...))
		}
		if findings := entry.rule(repository, t); len(findings) != 0 {
			t.Errorf("%s: off, the row failed on %v", c.item, findings)
		}
		if len(reports) < 2 {
			t.Errorf("%s: off, the row reported %v, which lacks its finding", c.item, reports)
		}

		*entry.switched(&fixture.settings.switches) = true
		if findings := entry.rule(fixture.open(), t); len(findings) == 0 {
			t.Errorf("%s: on, the row passed its planted violation", c.item)
		}
	}
}

// A switch off stops the row failing and says so; it does not silence the rule.
func TestASwitchedOffRowReportsWhatItWouldFailOn(t *testing.T) {
	reports := []string{}
	report := func(format string, arguments ...any) {
		reports = append(reports, findingf(format, arguments...))
	}
	findings := rowOff(report, false, "xTextIsNormalizerOnes", []string{"root selects v0.42.0"})
	if len(findings) != 0 {
		t.Errorf("a switched-off row returned %v", findings)
	}
	if !slices.ContainsFunc(reports, func(line string) bool { return strings.Contains(line, "root selects v0.42.0") }) {
		t.Errorf("reports %v lack the finding", reports)
	}
	if findings := rowOff(report, true, "xTextIsNormalizerOnes", []string{"root selects v0.42.0"}); len(findings) != 1 {
		t.Errorf("a switched-on row returned %v", findings)
	}
}

// A quoted first-party path here would be rewritten by the release's sed, and a fixture or table
// would then name a module nothing provides, so make check at release would fail on its own tests. An
// import is rewritten with the module it names, so the one that may stand is of a table under
// sidecartest/ that itself imports nothing of ours: the rules then link none of what they judge.
func TestNoQuotedFirstPartyPathHere(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	pattern := regexp.MustCompile(`"` + regexp.QuoteMeta(urnetworkPrefix))
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		syntax, err := parser.ParseFile(token.NewFileSet(), file, data, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[int]bool{}
		for _, spec := range syntax.Imports {
			importPath, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if name, ok := strings.CutPrefix(importPath, sidecarBasePath+"/sidecartest/"); ok && importsNothingFirstParty(t, filepath.Join("..", "sidecartest", name)) {
				imports[int(spec.Path.Pos())-1] = true
			}
		}
		for _, location := range pattern.FindAllIndex(data, -1) {
			if !imports[location[0]] {
				t.Errorf("%s holds a quoted first-party path at byte %d", file, location[0])
			}
		}
	}
}

// Whether the package in directory imports nothing of ours, its tests aside.
func importsNothingFirstParty(t *testing.T, directory string) bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(directory, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("%s holds no Go file: %v", directory, err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		syntax, err := parser.ParseFile(token.NewFileSet(), file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range syntax.Imports {
			if strings.HasPrefix(spec.Path.Value, `"`+urnetworkPrefix) || strings.HasPrefix(spec.Path.Value, `"`+urfoundationPrefix) {
				return false
			}
		}
	}
	return true
}

// go test's own limit is 10 minutes a package, and smtpproof's circuit tests pass it on a loaded
// machine, which fails make check on the clock and says nothing about the code. So every go test the
// Makefile runs names its limit, and a new one cannot quietly fall back to the default.
func TestMakefileNamesEveryGoTestsTimeout(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for index, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, command := range shellCommandEndPattern.Split(line, -1) {
			if !goTestCommandPattern.MatchString(command) || strings.HasPrefix(strings.TrimSpace(command), "echo") {
				continue
			}
			found += 1
			if !strings.Contains(command, "-timeout") {
				t.Errorf("Makefile:%d: this go test falls back to the 10 minute default: %s", index+1, strings.TrimSpace(command))
			}
		}
	}
	if found == 0 {
		t.Errorf("the Makefile holds no go test, so nothing here read it")
	}
}
