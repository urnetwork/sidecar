//go:build sidecar_check

// What the rules read as policy: the named switches for the rows §4.18 starts after M0, and the
// limits and pins §4.7, §4.9, §18.10 and §11.14 set.

package check

import (
	"fmt"
)

// The named switches. A row the design starts after M0 runs when its switch is on, and each is on
// from the day its row holds, whatever milestone the design names for it, so a track cannot break
// a rule because the milestone that names it has not arrived. Turning one off stops the row failing
// and no more: the row still runs, and rowOff reports what it would have failed on, so nothing
// passes in silence. TestRowsThatStartLaterHoldNow fails a switch left off under a row that holds.
type rowSwitches struct {
	// §18.10 and §4.18, from M1: the sidecar_http js leg links no connect or gVisor package.
	// Held since M0: every root file importing connect carries !sidecar_http.
	sidecarHttpLinksNoConnect bool
	// D-SDK-20, §4.18 and DESIGN-DETAILS 4.2.3, from M4: the ios_extension legs link of this repository only
	// device, protocol/bridge and the files on their list, and none of the modules the forwarding leg refuses.
	// Held since REPO-M4-01 tagged every other root file !ios_extension; before it, by device and
	// protocol/bridge alone.
	iosExtensionHoldsItsList bool
	// §4.7 and §4.18, from M10: every leg selects normalizer 1's golang.org/x/text. Held since M0:
	// connect and all four sdk modules moved to v0.43.0 ahead of the design's dates, and every
	// repository to v0.44.0 together with x/crypto's raise (QD-1385).
	xTextIsNormalizerOnes bool
	// §18.10, §4.18 and DESIGN-DETAILS 4.2.3, from M4: make size holds what the forwarding leg adds to
	// iosExtensionAddedMaxByteCount.
	iosExtensionSizeGate bool
	// §18.10 and §4.18, from M2: make size holds the sidecar_http js leg to its goal and miss rule.
	sidecarHttpSizeGate bool
	// §18.10 and §4.7, from M13a: make size holds the sidecar_page js leg, ur.io's page Worker's main, to the owner's limit
	// (decision 1492). Held since HARN-M13-01 measured it.
	sidecarPageSizeGate bool
	// §18.10 and §22.5's §18 row, from M10: the ios_extension legs compile no index or search file and neither
	// evsindex.pb.go nor search.pb.go (SEARCH-M10-41). Held since QD-988's split (sdk-m10-01-ios-leg-links-index-code)
	// tagged them off the leg and put rpc_search.go's paths behind rpc_search_leg.go.
	iosExtensionLinksNoIndex bool
}

// Read by every rule. There is one value, from defaultCheckSettings; a test may change a copy.
type checkSettings struct {
	switches rowSwitches

	// go.mod's go line on every module (§4.7)
	goVersion string
	// the release's only tool line (§4.7)
	protocGenGoTool string
	// §11.14: one x/text module version on every leg, which the search index's headers record
	normalizerOneXTextVersion string

	// §4.7's allowed licenses, as SPDX ids, each with its text in licenseTextsDirectory. X11 is MIT's
	// text plus only its no-advertising clause (QD-240); MIT-0 is MIT's text without its condition
	// that the notice be kept (QD-1583).
	allowedLicenses []string
	// the most words a license's <<...>> part takes for one copy. A holder's name is a few words, and
	// this bounds what such a part could hide, so it is no longer than a name needs.
	licenseVariableMaxWordCount int
	// how many words a finding quotes from where a license file leaves its licenses' texts
	licenseDepartureWordCount int
	// a module's words beyond its licenses' own, by module path, each read by a person and kept with
	// why it stands: what a file says of which license covers which of its files. Each passage is
	// matched as a license's text is, so a changed word fails the row until someone reads the change.
	licenseNotes map[string]licenseNote
	// cgo files in a third-party package, as <import path>/<file>, each with why it stands. §4.7's
	// cgo row binds this repository's packages (R-REPO-6), and a third-party file is listed here
	// so a new one needs a reader, rather than passing unseen.
	thirdPartyCgoFiles map[string]string

	// the pinned scanner, fetched with go install; a new release is a reviewed bump here
	govulncheckVersion string
	// govulncheck's -db
	vulnDatabase string
	// how many legs scan at once. Non-positive means one at a time.
	vulnScanConcurrency int
	// how many legs compile at once. Each go command already compiles its own packages in parallel,
	// so a few at once overlap only what each does alone, such as loading its modules, and a cold
	// cache holds no more compilers in memory than the machine takes. Non-positive means one at a time.
	legCompileConcurrency int

	// DESIGN-DETAILS 4.2.3 (§18.10, D-SDK-20): the most the forwarding leg, device and protocol/bridge with the
	// root and protocol files on the leg's list, may add to the ios_extension leg, stripped, in bytes. Decided
	// (Q-SDK-7's executable half): 7.5 MiB since QD-973 (owner decision 491), with the replaying config head reader on
	// the leg, against 7,009,216 B measured on 2026-11-15; 6 MiB before it (QD-619, owner decision 215), against
	// 5,040,248 B measured on 2026-11-10, where §18.10 first wrote 4 MiB and D-SDK-20 1 MiB unstripped.
	iosExtensionAddedMaxByteCount int64
	// the linker flags both of make size's ios_extension builds take: sdk/build/Makefile's ios_extension bind ships
	// stripped, and sdk/build/check_apple_size.sh's ceilings read that binary
	iosExtensionLinkerFlags string
	// §18.10, owner decision 22: the sidecar_http js leg's goal, in bytes, stripped and packed as sidecarPageMaxByteCount is
	sidecarHttpGoalByteCount int64
	// §18.10's miss rule: the sdk.wasm gate the leg ships under if it still exceeds the goal at
	// M4's entry, in bytes, which no recorded slip goes past
	sidecarHttpMissByteCount int64
	// set when a Gn-in has recorded the sidecar_http leg's slip past its goal (§18.10): decision 1309 does
	sidecarHttpGoalSlipRecorded bool
	// §18.10 (owner decision 1492): the most that the sidecar_page js leg's main may weigh as a release serves it, stripped
	// and packed (sdk's js/cmd/packwasm) and not compressed, and the same for a program that runs in its place. Only the
	// owner raises it. sidecarHttpMissByteCount stays the extension's Worker's.
	sidecarPageMaxByteCount int64
	// how many data segments a browser takes, the same in V8, SpiderMonkey and JavaScriptCore
	sidecarPageMaxSegmentCount int
	// §18.10: how far past its measured size the gate of a program beside the main sits, in percent of it
	sidecarPageGateMarginPercent int64
	// the programs that ur.io loads beside that main, or in its place, once it needs them
	sidecarPagePrograms []*sidecarPageProgram
	// the linker flags the page leg's gate and its spike build its main with, stripped as §18.10 measures it
	sidecarPageLinkerFlags string
	// the size spike's record (HARN-M13-01), from the root module, which make page-leg-spike writes
	sidecarPageSpikePath string
	// how many times the spike starts each build in Node, its start time the median of them. Non-positive is once.
	sidecarPageSpikeStartRunCount int
	// The sole read-only js stand-in replaced by the verified page controller (QD-2232).
	sidecarPageExcludedComputeFiles map[string]string
	// -iosversion in sdk/build/Makefile, which gomobile turns into -miphoneos-version-min
	iosMinimumVersion string

	// §22.4's clock rule's exceptions (clock_rule_test.go), by file and time function, as "id.go
	// time.Now", each with the day it was granted and why. An exception that matches nothing fails, so
	// the list only shrinks.
	wallClockExceptions map[string]wallClockException
	// the functions that take an id's text apart themselves (id_rule_test.go), by file and function, as "id.go ParseId",
	// each with why. An exception that matches nothing fails, so the list only shrinks.
	idReaderExceptions map[string]idReaderException
	// the test rules' exceptions (tests_rules_test.go): a real-time wait, keyed "<file> time.<function>",
	// and test data that is not synthetic, keyed "<file> <address or hostname>", each with the day it
	// was granted and why. An exception that matches nothing fails, so the lists only shrink.
	realTimeWaitExceptions map[string]testRuleException
	testDataExceptions     map[string]testRuleException
	// go generate's outputs, keyed as the test rules key a file, each to the top-level test of its package that
	// holds it equal to its source and rewrites it: the stale rule passes a listed file while that test exists,
	// which every module's go test runs in make check
	generatedFileTests map[string]string

	// §2.6's Algorithms (signing_inventory_test.go; D-TRUST-14): each place a non-test file a release links uses
	// Ed25519, P-256 or RSA-2048, keyed "<file> <algorithm>", with the §2.6 row it rests under, or the question of
	// one §2.6 has no row for yet, and why (signing_uses_test.go). A use that matches nothing fails, so the list only
	// shrinks.
	curveUses map[string]curveUse
	// §2.6's Algorithms table's rows the list names, each by a short key, as the row's Use cell reads in the design
	// source, which TestHygieneCurveRowsAreSection26 holds it to
	curveRows map[string]string
}

// What a module's license file says beyond its licenses' own words, read by a person.
type licenseNote struct {
	why string
	// each in the file's own words, as a license's text is written in licenseTextsDirectory
	passages []string
}

// The only source of defaults.
func defaultCheckSettings() *checkSettings {
	return &checkSettings{
		switches: rowSwitches{
			sidecarHttpLinksNoConnect: true,
			iosExtensionHoldsItsList:  true,
			xTextIsNormalizerOnes:     true,
			iosExtensionSizeGate:      true,
			sidecarHttpSizeGate:       true,
			sidecarPageSizeGate:       true,
			iosExtensionLinksNoIndex:  true,
		},
		goVersion:                 "1.27.5",
		protocGenGoTool:           "google.golang.org/protobuf/cmd/protoc-gen-go",
		normalizerOneXTextVersion: "v0.44.0",
		allowedLicenses: []string{
			"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "MPL-2.0", "X11", "MIT-0",
		},
		licenseVariableMaxWordCount: 8,
		licenseDepartureWordCount:   12,
		licenseNotes: map[string]licenseNote{
			"gopkg.in/yaml.v3": {
				why: "says which of its files each of its two licenses covers",
				passages: []string{
					"This project is covered by two different licenses: MIT and Apache. #### MIT License #### " +
						"The following files were ported to Go from C files of libyaml, and thus are still covered by " +
						"their original MIT license, with the additional copyright staring in 2011 when the project " +
						"was ported over: apic.go emitterc.go parserc.go readerc.go scannerc.go writerc.go yamlh.go yamlprivateh.go",
					"### Apache License ### All the remaining project files are covered by the Apache license:",
				},
			},
			"gvisor.dev/gvisor": {
				why: "says that some of its files carry MIT's and BSD-3-Clause's texts below its Apache-2.0",
				passages: []string{
					"Some files carry the following license, noted at the top of each file:",
					"Some files carry the \"BSD\" license, noted at the top of each file:",
				},
			},
			"github.com/cyphar/filepath-securejoin": {
				why: "COPYING.md says which of its files each of its two licenses covers, for pkg.go.dev's " +
					"scan, and repeats both texts, which LICENSE.BSD and LICENSE.MPL-2.0 also hold",
				passages: []string{
					"## COPYING ## `SPDX-License-Identifier: BSD-3-Clause AND MPL-2.0` This project is made up of code " +
						"licensed under different licenses. Which code you use will have an impact on whether only one or " +
						"both licenses apply to your usage of this library. Note that **each file** in this project " +
						"individually has a code comment at the start describing the license of that particular file -- " +
						"this is the most accurate license information of this project; in case there is any conflict " +
						"between this document and the comment at the start of a file, the comment shall take precedence. " +
						"The only purpose of this document is to work around [a known technical limitation of " +
						"pkg.go.dev's license checking tool when dealing with non-trivial project licenses][go75067]. " +
						"[go75067]: https://go.dev/issue/75067",
					"### `BSD-3-Clause` ### At time of writing, the following files and directories are licensed under " +
						"the BSD-3-Clause license: * `doc.go` * `join*.go` * `vfs.go` * `internal/consts/*.go` " +
						"* `pathrs-lite/internal/gocompat/*.go` * `pathrs-lite/internal/kernelversion/*.go` The text of " +
						"the BSD-3-Clause license used by this project is the following (the text is also available from " +
						"the [`LICENSE.BSD`](./LICENSE.BSD) file):",
					"### `MPL-2.0` ### All other files (unless otherwise marked) are licensed under the Mozilla Public " +
						"License (version 2.0). The text of the Mozilla Public License (version 2.0) is the following " +
						"(the text is also available from the [`LICENSE.MPL-2.0`](./LICENSE.MPL-2.0) file):",
				},
			},
			"github.com/emirpasic/gods": {
				why:      "heads its second license, ISC's, with the one package that license covers",
				passages: []string{"AVL Tree:"},
			},
			"github.com/go-git/gcfg": {
				why: "breaks its copyright notice across two lines, so the notice's last word falls on a line of its " +
					"own, outside the notice line the comparison leaves out",
				passages: []string{"Authors."},
			},
			"github.com/modelcontextprotocol/go-sdk": {
				why: "says which of its contributions each of its two licenses covers, mid-way from MIT to Apache-2.0, and " +
					"that its documentation, which no build links, is CC-BY-4.0",
				passages: []string{
					"The MCP project is undergoing a licensing transition from the MIT License to the Apache License, " +
						"Version 2.0 (\"Apache-2.0\"). All new code and specification contributions to the project are " +
						"licensed under Apache-2.0. Documentation contributions (excluding specifications) are licensed under " +
						"CC-BY-4.0. Contributions for which relicensing consent has been obtained are licensed under " +
						"Apache-2.0. Contributions made by authors who originally licensed their work under the MIT License " +
						"and who have not yet granted explicit permission to relicense remain licensed under the MIT License. " +
						"No rights beyond those granted by the applicable original license are conveyed for such contributions.",
					"END OF TERMS AND CONDITIONS",
					"Creative Commons Attribution 4.0 International (CC-BY-4.0) Documentation in this project (excluding " +
						"specifications) is licensed under CC-BY-4.0. See https://creativecommons.org/licenses/by/4.0/legalcode " +
						"for the full license text.",
				},
			},
			"github.com/klauspost/compress": {
				why: "names the directories each license in its file covers",
				passages: []string{
					"Files: gzhttp/*",
					"Files: s2/cmd/internal/readahead/*",
					"Files: snappy/* Files: internal/snapref/*",
					"Files: s2/cmd/internal/filepathx/*",
				},
			},
		},
		thirdPartyCgoFiles: map[string]string{
			"github.com/wlynxg/anet/android_api_level_cgo.go": "reads the Android API level; " +
				"through connect's pion stack on the gomobile android leg, which needs CGO_ENABLED=1 anyway",
			"github.com/ebitengine/purego/internal/cgo/dlfcn_cgo_unix.go": "opens the local engine's library, which the " +
				"Android app carries (infer_engine_litert.go): purego has no way to dlopen on Android without cgo. It holds " +
				"dlopen, dlsym, dlclose and dlerror alone, on the gomobile android legs, which need CGO_ENABLED=1 anyway",
		},
		govulncheckVersion:            "v1.9.0",
		vulnDatabase:                  "https://vuln.go.dev",
		vulnScanConcurrency:           8,
		legCompileConcurrency:         4,
		iosExtensionAddedMaxByteCount: 7864320,
		iosExtensionLinkerFlags:       "-s -w",
		sidecarHttpGoalByteCount:      40 * 1024 * 1024,
		sidecarHttpMissByteCount:      74965628,
		sidecarHttpGoalSlipRecorded:   true,
		iosMinimumVersion:             "16.0",

		// 200 MB (§18.10, owner decision 1492)
		sidecarPageMaxByteCount:      200_000_000,
		sidecarPageMaxSegmentCount:   100000,
		sidecarPageGateMarginPercent: 10,
		sidecarPagePrograms: []*sidecarPageProgram{
			{name: "sidecar-store.wasm", target: "build_sidecar_store_wasm", measuredByteCount: 39088098, ownFunctions: []string{
				sidecarBasePath + "/storageengines.",
				sidecarBasePath + "/evsservice.",
				sidecarBasePath + "/gkmservice.",
			}},
			{name: "sidecar-proof.wasm", target: "build_sidecar_proof_wasm", measuredByteCount: 3837930, ownFunctions: []string{
				sidecarBasePath + "/smtpproof.ProveEncodedPart",
				sidecarBasePath + "/zk/vole.Prove",
			}},
			{name: "sidecar-tuning.wasm", target: "build_sidecar_tuning_wasm", measuredByteCount: 19992994, ownFunctions: []string{
				sidecarBasePath + "/tuning.NewTuner",
				sidecarBasePath + "/tuning.CheckClaim",
				sidecarBasePath + "/tuning.ServeProgram",
				sidecarBasePath + "/bench.Check",
			}},
			{name: "sidecar-cloud.wasm", target: "build_sidecar_cloud_wasm", measuredByteCount: 32116314, ownFunctions: []string{
				// not its constructor, whose name begins the one of the page's own side of it, NewCloudProgramPage
				sidecarBasePath + ".(*CloudProgram).",
				sidecarBasePath + ".(*CloudGcpAdapter).",
				sidecarBasePath + ".(*cloudAwsAdapter).",
			}},
			{name: "sidecar-whole.wasm", target: "build_sidecar_whole_wasm", measuredByteCount: 156366077, replacesMain: true, ownFunctions: []string{
				sidecarBasePath + "/storageengines.",
				sidecarBasePath + "/evsservice.",
				sidecarBasePath + "/gkmservice.",
			}},
		},
		sidecarPageLinkerFlags:        "-s -w",
		sidecarPageSpikePath:          "check/testdata/page_leg_spike.json",
		sidecarPageSpikeStartRunCount: 5,
		sidecarPageExcludedComputeFiles: map[string]string{
			pageRosterStandIn: "QD-2232: the page takes RemoteHarnessHost from harness_remote_controller.go. Compiling both would declare it twice.",
		},

		generatedFileTests: map[string]string{
			// Appendix K's wait register, checked against the table and its decided amendments.
			"harness_wait_register.go": "TestHarnessWaitRegisterIsCurrent",
			// mail_operators.yml's list as Go (plan-MAIL-small-readings#18)
			"mail_operators_gen.go": "TestMailOperatorsGenIsCurrent",
			// HTML's named character references as Go, from testdata/index/conformance/entities.json (DESIGN-DETAILS 11.2.6)
			"evs_index_extract_entities.go": "TestIndexReferenceTableIsCurrent",
			// SearchOracle's own copy of the same table, written apart from the index's (DESIGN-DETAILS 11.7; SEARCH-M10-43)
			"sidecartest/search_oracle_entities.go": "TestSearchOracleReferenceTableIsCurrent",
			// DESIGN-COMPUTE §28.7's support log registry as Go, from support/registry.yml, which check/support_log_test.go
			// generates
			"support_log_registry.go": "TestSupportLogRegistryMatchesItsSource",
		},
		idReaderExceptions: map[string]idReaderException{
			"id.go ParseId":                   {why: "the one reader"},
			"id_http.go ParseId":              {why: "the one reader on the leg that links no connect"},
			"evs_repo_named.go repoIdStart":   {why: "the start of an id, for a repository among those that the caller can read"},
			"evs_repo_named.go evsNameStands": {why: "a repository's name that could be taken for an id or its start is no name in a path"},
			"thread_jj.go threadJjChange":     {why: "jj's id of a change, which is written in the letters k to z and is no id of ours"},
			"model/compute_projection_interval_transfer.go computeIntervalTransferMarker": {why: "a transfer's generation is a nonce of 16 bytes and no id"},
		},
		wallClockExceptions: map[string]wallClockException{
			"id.go time.Now": {
				since: "2026-11-08",
				why: "a ULID carries its minter's clock in its high bits by design (CODESTYLE's identifiers), so ids " +
					"order by real creation time and never by a test's clock",
			},
			"id_http.go time.Now": {
				since: "2026-11-15",
				why:   "id.go's exception on its sidecar_http twin, which mints the same ULID (QD-856)",
			},
			"clock.go time.Now":       {since: "2026-11-08", why: "RealClock is the root's real time"},
			"clock.go time.After":     {since: "2026-11-08", why: "RealClock is the root's real time"},
			"clock.go time.AfterFunc": {since: "2026-11-08", why: "RealClock is the root's real time"},
			"clock_http.go time.Now": {
				since: "2026-11-15",
				why:   "clock.go's RealClock on its sidecar_http twin (QD-856)",
			},
			"clock_http.go time.After": {
				since: "2026-11-15",
				why:   "clock.go's RealClock on its sidecar_http twin (QD-856)",
			},
			"clock_http.go time.AfterFunc": {
				since: "2026-11-15",
				why:   "clock.go's RealClock on its sidecar_http twin (QD-856)",
			},
			"device/clock.go time.Now":   {since: "2026-11-08", why: "device.RealClock is the device role's real time"},
			"device/clock.go time.After": {since: "2026-11-08", why: "device.RealClock is the device role's real time"},
			"device/clock.go time.AfterFunc": {
				since: "2026-11-08",
				why:   "device.RealClock is the device role's real time",
			},
			"api_client.go time.Now": {
				since: "2026-11-08",
				why:   "SidecarApi's now defaults to real time, until CORE-M1-08's NewSidecar passes SidecarSettings.Clock",
			},
			"keys_instance.go time.Now": {
				since: "2026-11-08",
				why:   "the instance lock reads real time, until CORE-M1-08's NewSidecar passes SidecarSettings.Clock",
			},
			"keys_instance.go time.After": {
				since: "2026-11-08",
				why:   "the instance lock waits in real time, until CORE-M1-08's NewSidecar passes SidecarSettings.Clock",
			},
			"storage_clock_windows.go time.Now": {
				since: "2026-12-03",
				why: "a holder's deletion view checks the OS's wall clock against its monotonic one for steps (QD-1550, " +
					"storage-plan-holder-clock), and one time.Now is the one reading Windows gives of both together; no " +
					"injected Clock can be the OS's own",
			},
			"storage_clock_other.go time.Now": {
				since: "2026-12-03",
				why:   "storage_clock_windows.go's reading on every OS but linux, darwin and windows (QD-1550)",
			},
		},
		realTimeWaitExceptions: map[string]testRuleException{
			"cli/tun_device_test.go time.Sleep": {
				since: "2026-12-30",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"cli/tun_helper_darwin_test.go time.Sleep": {
				since: "2026-12-30",
				why:   "the daemon opens the tunnel again by itself after its helper died, and says so nowhere: the test looks for the new one, bounded",
			},
			"cli/tun_linux_test.go time.Sleep": {
				since: "2026-12-30",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"cli/ur-tun-helper/real_kernel_linux_test.go time.Sleep": {
				since: "2026-12-30",
				why:   "the real kernel puts its own routes on, and takes in what a packet says, a little later and says so nowhere; only a run as root on a real system asks it, and a longer wait could only find more",
			},
			"cli/ur-tun-helper/windows/helper_test.go time.Sleep": {
				since: "2026-12-30",
				why:   "the stand-in pipe's wait that ends with nobody there, as a real one's does, and a spin would take the processor from the helper under test; its end proves nothing",
			},
			"cli/ur-tun-helper/windows/real_system_windows_test.go time.Sleep": {
				since: "2026-12-30",
				why:   "lets Windows hand over the last packets of a measurement that is only printed; its end proves nothing",
			},
			"urbash/evs_fake_test.go time.Sleep": {
				since: "2026-12-29",
				why:   "an EVS that takes a while to answer and to save, beside a script's commands that run at the same time and go on without a clock of a test; the delay proves nothing, what the script reads and leaves does",
			},
			"urbash/evs_fake_test.go time.After": {
				since: "2026-12-29",
				why:   "as its sleeps: how long the stand-in's answer takes, unless the script ends first",
			},
			"sidecar_wake_ends_test.go time.Sleep": {
				since: "2026-12-28",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"storage_home_run_test.go time.Sleep": {
				since: "2026-12-28",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"enclave_egress_follow_test.go time.Sleep": {
				since: "2026-12-28",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"filedoc/markdown_test.go time.AfterFunc": {
				since: "2026-12-28",
				why:   "the guard of a fuzzing run that hangs: its firing panics with the inputs, which fails the run",
			},
			"harness_subagent_remote_test.go time.Sleep": {
				since: "2026-12-28",
				why:   "moves the fake clock on beside two devices at work, neither of which says when it next waits on that clock, and a spin would take the processor from them; its end proves nothing, and the test's own deadline fails it",
			},
			"cli/agents_upkeep_hooks_test.go time.After": {
				since: "2026-12-28",
				why:   "moves the fake clock on beside a daemon at work on a real disk, which doesn't say when it next waits on that clock; a step's end proves nothing, and the test's own deadline fails it",
			},
			"enclave_container_linux_context_test.go time.AfterFunc": {
				since: "2026-12-28",
				why:   "writes the stand-in of the kernel's cgroup.events a moment later, which the code under test polls in real time as it polls the kernel's",
			},
			"storageengines/recovery_code_counts_test.go time.After": {
				since: "2026-12-28",
				why:   "looks again at storage engines at work on a real disk, and a spin would take the processor from them; its end only takes the next look, and the test's own deadline fails it",
			},
			"cli/cmd_enclave_change_test.go time.AfterFunc": {
				since: "2026-12-23",
				why:   "the person approves once urSettings.CallTimeout has run out, a context's deadline on a real socket that no clock of a test moves; the approval's firing proves nothing, the act's own end does",
			},
			"cli/cmd_enclave_egress_test.go time.AfterFunc": {
				since: "2026-12-23",
				why:   "as cmd_enclave_change_test.go: an approval that comes after urSettings.CallTimeout",
			},
			"cli/cmd_enclave_launch_test.go time.After": {
				since: "2026-12-23",
				why:   "as cmd_enclave_change_test.go: an instance whose boot outlasts urSettings.CallTimeout",
			},
			"cli/cmd_evs_repo_test.go time.After": {
				since: "2026-12-23",
				why:   "the daemon answers once urSettings.CallTimeout has run out, a context's deadline on a real socket that no clock of a test moves; the answer's delay proves nothing, the caller's own end does",
			},
			"cli/cmd_harness_compact_test.go time.AfterFunc": {
				since: "2026-12-27",
				why:   "as cmd_evs_repo_test.go: a summary that outlasts urSettings.CallTimeout",
			},
			"cli/cmd_harness_test.go time.After": {
				since: "2026-12-27",
				why:   "the fake daemon's poll without news, of events or of a compaction, ends after the WaitMs it was asked for, as the daemon's does, or the terminal's own CallTimeout would end the view first; its firing proves nothing",
			},
			"cli/cmd_import_change_test.go time.After": {
				since: "2026-12-23",
				why:   "as cmd_evs_repo_test.go: a removal that outlasts urSettings.CallTimeout",
			},
			"cli/commands_timeout_test.go time.After": {
				since: "2026-12-25",
				why:   "as cmd_evs_repo_test.go: a request that waits past urSettings.CallTimeout, which stands still meanwhile",
			},
			"cli/app_daemon_e2e_test.go time.After": {
				since: "2026-12-25",
				why:   "waits for a file that a child process writes, which no barrier of this process can say; its end only takes the next look",
			},
			"cli/cmd_admin_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a person who takes longer at the computer's prompt than a call may take, whose limit is the real connection's own; a call that doesn't wait for them ends first and fails the test",
			},
			"cli/cmd_devices_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a person who takes longer at the computer's prompt than a call may take, whose limit is the real connection's own; a call that doesn't wait for them ends first and fails the test",
			},
			"cli/cmd_keys_ssh_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a person who takes longer at the computer's prompt than a call may take, whose limit is the real connection's own; a call that doesn't wait for them ends first and fails the test",
			},
			"cli/cmd_mail_address_test.go time.After": {
				since: "2026-12-25",
				why:   "answers after half of the time that a call may take, which is the real connection's own",
			},
			"cli/cmd_status_standing_test.go time.After": {
				since: "2026-12-25",
				why:   "moves the fake clock on beside a daemon at work on a real disk, none of which says when it next waits on that clock, and a spin would take the processor from it; a step's end proves nothing, and the test's own deadline fails it",
			},
			"cli/cmd_storage_move_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a person who takes longer at the computer's prompt than a call may take, whose limit is the real connection's own; a call that doesn't wait for them ends first and fails the test",
			},
			"cli/daemon_go_apps_join_test.go time.After": {
				since: "2026-12-26",
				why:   "asks a daemon and a second device over their real sockets again, neither of which says when it is done, and a spin would take the processor from them; its end only takes the next look, and the test's own deadline fails it",
			},
			"cli/daemon_harness_websearch_test.go time.After": {
				since: "2026-12-25",
				why:   "moves the fake clock on beside a search over the daemon's real socket, none of which says when it next waits on that clock, and a spin would take the processor from it; a step's end proves nothing, and the test's own deadline fails it",
			},
			"cli/in_app_e2e_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "kills a child process at a moment of its work that chance picks, and holds what is on its disk to be whole after every one; the wait's end proves nothing",
			},
			"cli/in_app_process_test.go time.After": {
				since: "2026-12-25",
				why:   "the guard of a wait on a child process, whose end answers that it came too late, which fails the test that asked",
			},
			"cli/in_app_test.go time.After": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"cli/logout_island_test.go time.After": {
				since: "2026-12-25",
				why:   "moves the fake clock on beside storage engines at work on a real disk, none of which says when it next waits on that clock, and a spin would take the processor from it; a step's end proves nothing, and the test's own deadline fails it",
			},
			"cli/phone_island_test.go time.After": {
				since: "2026-12-25",
				why:   "moves the fake clock on beside storage engines at work on a real disk, none of which says when it next waits on that clock, and a spin would take the processor from it; a step's end proves nothing, and the test's own deadline fails it",
			},
			"cli/presence_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a stand-in for a person who takes 2 s at the prompt, longer than a call may take, whose time is the real connection's own",
			},
			"cli/record_vault_member_test.go time.After": {
				since: "2026-12-25",
				why:   "moves the fake clock on beside daemons at work on a real disk, none of which says when it next waits on that clock, and a spin would take the processor from it; a step's end proves nothing, and the test's own deadline fails it",
			},
			"cli/storage_second_whole_hooks_test.go time.After": {
				since: "2026-12-25",
				why:   "looks again at storage engines at work on a real disk, and a spin would take the processor from them; its end proves nothing, and the test's own deadline fails it",
			},
			"cli/storage_upgrade_whole_hooks_test.go time.After": {
				since: "2026-12-25",
				why:   "looks again at storage engines at work on a real disk, and a spin would take the processor from them; its end proves nothing, and the test's own deadline fails it",
			},
			"cli/ur_process_test.go time.After": {
				since: "2026-12-25",
				why:   "tries again for a lock that another process holds, which no barrier of this process can say; its end only takes the next look",
			},
			"evs_read_slow_test.go time.After": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"evs_read_slow_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"git_fs_pipe_test.go time.After": {
				since: "2026-12-25",
				why:   "the guard of an open that must not wait on a pipe, whose end answers false, which fails the caller, and the pause between two openings of the pipe's other end",
			},
			"git_host_open_test.go time.After": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"git_host_open_test.go time.AfterFunc": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"go_app_world_test.go time.NewTimer": {
				since: "2026-12-25",
				why:   "moves the fake clock on where nothing changed for 20 ms, since a timer of the core's may be what the test waits for; its end proves nothing, and the test's own guard fails it",
			},
			"goapp/tool_process_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a stand-in tool's process whose whole work is to stay, so that only its starter's end can end it; the sleep's end clears a leftover and proves nothing",
			},
			"goappengine/engine_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "the engine times a program's slow turn by the real clock (SlowTurnTimeout), which the loop must outlast before it is stopped",
			},
			"goappengine/program_test.go time.AfterFunc": {
				since: "2026-12-25",
				why:   "ends a load a moment into its compile, which has no hook inside; the load must answer the same wherever the end meets it",
			},
			"harness_many_export_test.go time.NewTicker": {
				since: "2026-12-25",
				why:   "the probe of many agents at work runs beside real programs and a real disk for a length of real time; a tick sends the next piece of a stand-in model's answer and proves nothing",
			},
			"harness_many_export_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "the probe of many agents at work runs beside real programs and a real disk for a length of real time; the pause only comes before the next look, and what is missing after 30 s is counted against it",
			},
			"harness_many_test.go time.NewTicker": {
				since: "2026-12-25",
				why:   "the probe of many agents at work runs beside real programs and a real disk for a length of real time; a tick sets the record's clock to the system's and proves nothing",
			},
			"infer_engine_litert_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a stand-in library call that takes a millisecond, so that one that doesn't wait for it meets it and fails the test; its end proves nothing",
			},
			"mail_on_approval_daemon_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"oauth_daemon_connect_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "pauses between two tries at a real loopback port, each of which uses up a port of the system's; and leaves the daemon the time to see a real connection end",
			},
			"smtpedgeservice/proof_stream_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a stand-in check that takes 2 ms, so that a check past the limit meets it and fails the test; its end proves nothing",
			},
			"smtpproof/measure_vole_test.go time.NewTicker": {
				since: "2026-12-25",
				why:   "the measurement reads the memory held at each tick of real time; the firing only takes the next sample and proves nothing",
			},
			"smtpproof/mx_fixture_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "holds a part back a moment after the MX's late record came, so that a sender that doesn't wait for the part goes past it and fails the test; its end proves nothing",
			},
			"smtpproof/proofprocess/process_linux_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a stand-in proof process whose whole work is to stay, so that only its starter's end can end it; the sleep's end clears a leftover and proves nothing",
			},
			"smtpproof/send_world_test.go time.NewTicker": {
				since: "2026-12-25",
				why:   "the engine's clock follows the real one, so that its waits and limits run beside real proofs as they do in service; a tick proves nothing",
			},
			"storage_move_run_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"storageengines/first_repository_test.go time.After": {
				since: "2026-12-25",
				why:   "moves the fake clock on beside storage engines at work on a real disk, none of which says when it next waits on that clock, and a spin would take the processor from it; a step's end proves nothing, and the test's own deadline fails it",
			},
			"storageengines/memory_test.go time.After": {
				since: "2026-12-25",
				why:   "the memory probe reads the heap every so often in real time; the firing only takes the next sample and proves nothing",
			},
			"storageengines/restore_alone_test.go time.After": {
				since: "2026-12-25",
				why:   "moves the fake clock on beside storage engines at work on a real disk, none of which says when it next waits on that clock, and a spin would take the processor from it; a step's end proves nothing, and the test's own deadline fails it",
			},
			"storageengines/restore_alone_whole_test.go time.After": {
				since: "2026-12-25",
				why:   "asks again whether the mail comes on, which storage engines at work on a real disk decide, and a spin would take the processor from them; its end proves nothing, and the test's own deadline fails it",
			},
			"work_join_test.go time.After": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"work_join_test.go time.AfterFunc": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"work_join_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"infer_engine_end_windows_test.go time.Sleep": {
				since: "2026-12-25",
				why:   "a stand-in helper process whose whole work is to stay, so that only its starter's end can end it; the sleep's end clears a leftover and proves nothing",
			},
			"evs_heap_probe_test.go time.After": {
				since: "2026-12-02",
				why:   "the heap probe waits a millisecond of real time between two stopped-world collections, so the call it measures runs between its samples; the firing only takes the next sample and proves nothing",
			},
			"sidecartest/case_close_test.go time.Sleep": {
				since: "2026-12-30",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
			"sidecartest/gkmschedule/recovery_retry_test.go time.After": {
				since: "2026-12-26",
				why:   "asks again for keys that two devices' key services wrap on their own, neither of which says when it is done, and a spin would take the processor from them; its end only takes the next look, and the test's own deadline fails it",
			},
			"sidecartest/localstack/stack_test.go time.Sleep": {
				since: "2026-11-09",
				why:   "redissuite on §22.4's local stack waits out a real Redis's own TTLs, whose clock no test can move",
			},
			"sidecartest/fault/fs145_app_test.go time.After": {
				since: "2026-12-23",
				why:   "FS-145's app asks its daemon again each fs145ClientPoll, as the apps do over a create they follow; its firing only takes the next look and is no proof",
			},
			"socket_stream_fake_test.go time.NewTimer": {
				since: "2026-11-09",
				why:   "the fake socket pipe honors a real deadline the code under test sets, as net.Conn's contract has it; its firing is no proof",
			},
			"cli/daemon_search_record_filters_test.go time.After": {
				since: "2026-12-28",
				why:   "searches again over a daemon's real socket until the index of a run that it pushes by itself is there, and a spin would take the processor from it; its end only takes the next look, and the test's own deadline fails it",
			},
			"directory_wake_paths_test.go time.After": {
				since: "2026-12-28",
				why:   "moves the fake clock on beside a device at work on a real disk, which doesn't say when it next waits on that clock; a step's end proves nothing, and a test whose upkeep never comes runs into the go tool's own limit",
			},
			"storage_component_test.go time.Sleep": {
				since: "2026-12-29",
				why:   "the test runs in a testing/synctest bubble, whose time stands still until every goroutine in it waits, so the wait is exact and takes no real time",
			},
		},
		testDataExceptions: map[string]testRuleException{
			"cli/cmd_compute_person_test.go checkout.stripe.com": {
				since: "2026-12-28",
				why:   "ComputeClientSettings.CheckoutHosts, Stripe's own host, which the test holds and nothing dials",
			},
			"cli/cmd_doctor_engine_test.go ur-engine.app": {
				since: "2026-12-28",
				why:   "the Mac engine's bundle directory, a file name and no host",
			},
			"cli/cmd_doctor_engine_test.go ur.app": {
				since: "2026-12-28",
				why:   "the Mac app's bundle directory, a file name and no host",
			},
			"cli/cmd_licenses_test.go github.com": {
				since: "2026-12-31",
				why:   "the address of a Go module that `ur licenses` prints from its own list, which nothing dials",
			},
			"cli/enclave_egress_room_linux_test.go 168.63.129.16": {
				since: "2026-12-28",
				why:   "Azure's platform address, which the egress rules name by itself; nothing is dialed",
			},
			"cli/tun_darwin_test.go 1.0.0.0": {
				since: "2026-12-30",
				why:   "an address at or inside the edge of the routes that ur tun holds for the whole internet; the test reads the route to it, and nothing is dialed",
			},
			"cli/tun_darwin_test.go 12.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/tun_darwin_test.go 126.255.255.255": {
				since: "2026-12-30",
				why:   "an address at or inside the edge of the routes that ur tun holds for the whole internet; the test reads the route to it, and nothing is dialed",
			},
			"cli/tun_darwin_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "an address at or inside the edge of the routes that ur tun holds for the whole internet; the test reads the route to it, and nothing is dialed",
			},
			"cli/tun_darwin_test.go 2000::": {
				since: "2026-12-30",
				why:   "another VPN's or our own half of the internet, which the helper must know by its exact prefix; nothing is dialed",
			},
			"cli/tun_darwin_test.go 2001:4860:4860::8888": {
				since: "2026-12-30",
				why:   "an address at or inside the edge of the routes that ur tun holds for the whole internet; the test reads the route to it, and nothing is dialed",
			},
			"cli/tun_darwin_test.go 8.8.8.8": {
				since: "2026-12-30",
				why:   "an address at or inside the edge of the routes that ur tun holds for the whole internet; the test reads the route to it, and nothing is dialed",
			},
			"cli/tun_linux_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/tun_linux_test.go 2000::": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/tun_own_address_darwin_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/tun_windows_test.go 8.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 1.0.0.0": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 12.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "another VPN's or our own half of the internet, which the helper must know by its exact prefix; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 16.0.0.0": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 2.0.0.0": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 2000::": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 32.0.0.0": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 4.0.0.0": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 64.0.0.0": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_darwin_test.go 8.0.0.0": {
				since: "2026-12-30",
				why:   "a part of the whole internet's routes, which ur tun holds in place of a default route and the test reads back; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_linux_test.go 12.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/ur-tun-helper/helper_linux_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/ur-tun-helper/real_kernel_darwin_test.go 1.1.1.1": {
				since: "2026-12-30",
				why:   "the way to a public address over the kernel's real routes, which only a person's run as root on a Mac asks for (§17.11); nothing is sent",
			},
			"cli/ur-tun-helper/real_kernel_darwin_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "the way to a public address over the kernel's real routes, which only a person's run as root on a Mac asks for (§17.11); nothing is sent",
			},
			"cli/ur-tun-helper/real_kernel_darwin_test.go 2001:4860:4860::8888": {
				since: "2026-12-30",
				why:   "the way to a public address over the kernel's real routes, which only a person's run as root on a Mac asks for (§17.11); nothing is sent",
			},
			"cli/ur-tun-helper/real_kernel_darwin_test.go 2606:4700:4700::1111": {
				since: "2026-12-30",
				why:   "the way to a public address over the kernel's real routes, which only a person's run as root on a Mac asks for (§17.11); nothing is sent",
			},
			"cli/ur-tun-helper/real_kernel_darwin_test.go 8.8.8.8": {
				since: "2026-12-30",
				why:   "the way to a public address over the kernel's real routes, which only a person's run as root on a Mac asks for (§17.11); nothing is sent",
			},
			"cli/ur-tun-helper/windows/helper_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/ur-tun-helper/windows/helper_test.go 2000::": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cli/ur-tun-helper/windows/helper_test.go 8.0.0.0": {
				since: "2026-12-30",
				why:   "a half or a part of the internet that another program's routes hold, which ur tun must know by its exact prefix; nothing is dialed",
			},
			"cloud_release_values_test.go templates-example.s3.us-east-2.amazonaws.com": {
				since: "2026-12-28",
				why:   "an example bucket in the URL form that the cloud template rule reads; nothing is fetched",
			},
			"compute_client_person_test.go checkout.stripe.com": {
				since: "2026-12-28",
				why:   "ComputeClientSettings.CheckoutHosts, Stripe's own host, which the test holds and nothing dials",
			},
			"compute_tier_renewal_test.go checkout.stripe.com": {
				since: "2026-12-28",
				why:   "ComputeClientSettings.CheckoutHosts, Stripe's own host, which the test holds and nothing dials",
			},
			"computeservice/routes_openapi_test.go compute.bringyour.com": {
				since: "2026-12-28",
				why:   "the service's own host as its api/*.yml names it, which the test holds the routes to",
			},
			"device/bridge_egress_spec_test.go 168.63.129.16": {
				since: "2026-12-28",
				why:   "Azure's platform address, which the egress rules name by itself; nothing is dialed",
			},
			"dnsservice/open_api_test.go dns.bringyour.com": {
				since: "2026-12-28",
				why:   "the service's own host as its api/*.yml names it, which the test holds the routes to",
			},
			"dnsservice/zone_alias_mail_test.go 11.22.33.44": {
				since: "2026-12-28",
				why:   "an address the no-mail view's alias answers with, a routable one as a published web name's is; nothing is dialed",
			},
			"evs_repo_named_test.go net": {
				since: "2026-12-30",
				why:   "the word that a usage line has in the network's place (ur://<net>/…), typed as it stands; no host",
			},
			"fetch_enclave_egress_test.go 168.63.129.16": {
				since: "2026-12-28",
				why:   "Azure's platform address, which the egress rules name by itself; nothing is dialed",
			},
			"filedoc/filedoc_harm_test.go schemas.openxmlformats.org": {
				since: "2026-12-28",
				why:   "the XML namespaces that Office files name, which are names and are never fetched",
			},
			"filedoc/picture_test.go ns.adobe.com": {
				since: "2026-12-28",
				why:   "the XMP namespace that pictures name, which is a name and is never fetched",
			},
			"filedoc/word_test.go schemas.openxmlformats.org": {
				since: "2026-12-28",
				why:   "the XML namespaces that Office files name, which are names and are never fetched",
			},
			"filedoc/workbook_test.go schemas.openxmlformats.org": {
				since: "2026-12-28",
				why:   "the XML namespaces that Office files name, which are names and are never fetched",
			},
			"fill/site_test.go a.b.ur.io": {
				since: "2026-12-28",
				why:   "a site under the product's own, which the matching rules are held to",
			},
			"fill/site_test.go co.uk": {
				since: "2026-12-28",
				why:   "a real public suffix's site, which the public suffix list alone tells apart from another's; nothing is dialed",
			},
			"fill/site_test.go com": {
				since: "2026-12-28",
				why:   "a real public suffix's site, which the public suffix list alone tells apart from another's; nothing is dialed",
			},
			"fill/site_test.go other.co.uk": {
				since: "2026-12-28",
				why:   "a real public suffix's site, which the public suffix list alone tells apart from another's; nothing is dialed",
			},
			"fill/site_test.go our.io": {
				since: "2026-12-28",
				why:   "a real public suffix's site, which the public suffix list alone tells apart from another's; nothing is dialed",
			},
			"fill/site_test.go shop.co.uk": {
				since: "2026-12-28",
				why:   "a real public suffix's site, which the public suffix list alone tells apart from another's; nothing is dialed",
			},
			"fill/site_test.go sidecar.ur.io": {
				since: "2026-12-28",
				why:   "the key origin's host, which the matching and relying-party rules are held to",
			},
			"fill/site_test.go ur.io": {
				since: "2026-12-28",
				why:   "the product's own site as a login's or passkey's site, which the matching and relying-party rules are held to",
			},
			"fill/site_test.go www.my-shop.co.uk": {
				since: "2026-12-28",
				why:   "a real public suffix's site, which the public suffix list alone tells apart from another's; nothing is dialed",
			},
			"mail_browser_test.go sidecar.ur.io": {
				since: "2026-12-28",
				why:   "the key origin's host, which the matching and relying-party rules are held to",
			},
			"mail_browser_test.go ur.io": {
				since: "2026-12-28",
				why:   "the product's own site as a login's or passkey's site, which the matching and relying-party rules are held to",
			},
			"mail_fill_copy_test.go sidecar.ur.io": {
				since: "2026-12-28",
				why:   "the key origin's host, which the matching and relying-party rules are held to",
			},
			"mail_fill_copy_test.go ur.io": {
				since: "2026-12-28",
				why:   "the product's own site as a login's or passkey's site, which the matching and relying-party rules are held to",
			},
			"mail_fill_test.go ur.io": {
				since: "2026-12-28",
				why:   "the product's own site as a login's or passkey's site, which the matching and relying-party rules are held to",
			},
			"mail_passkey_test.go sidecar.ur.io": {
				since: "2026-12-28",
				why:   "the key origin's host, which the matching and relying-party rules are held to",
			},
			"mail_passkey_test.go ur.io": {
				since: "2026-12-28",
				why:   "the product's own site as a login's or passkey's site, which the matching and relying-party rules are held to",
			},
			"sidecartest/specroutes/spec_pair_test.go compute.bringyour.com": {
				since: "2026-12-28",
				why:   "the service's own host as its api/*.yml names it, which the test holds the routes to",
			},
			"sidecartest/specroutes/spec_pair_test.go dns.bringyour.com": {
				since: "2026-12-28",
				why:   "the service's own host as its api/*.yml names it, which the test holds the routes to",
			},
			"sidecartest/specroutes/spec_pair_test.go evs.bringyour.com": {
				since: "2026-12-28",
				why:   "the service's own host as its api/*.yml names it, which the test holds the routes to",
			},
			"sidecartest/specroutes/spec_pair_test.go gkm.bringyour.com": {
				since: "2026-12-28",
				why:   "the service's own host as its api/*.yml names it, which the test holds the routes to",
			},
			"sidecartest/specroutes/spec_pair_test.go sockets.bringyour.com": {
				since: "2026-12-28",
				why:   "the service's own host as its api/*.yml names it, which the test holds the routes to",
			},
			"tls_names_own_test.go letsencrypt.org": {
				since: "2026-12-28",
				why:   "a CA's CAA issuer domain name as RFC 8659 records carry it; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 100.128.0.0": {
				since: "2026-12-30",
				why:   "the first address outside a private range, which the helper must refuse; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 100.63.255.255": {
				since: "2026-12-30",
				why:   "the first address outside a private range, which the helper must refuse; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 11.0.0.1": {
				since: "2026-12-30",
				why:   "the first address outside a private range, which the helper must refuse; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 12.0.0.0": {
				since: "2026-12-30",
				why:   "a range beside what ur tun's helper takes for a part of the whole internet, so that the test reads that edge; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 128.0.0.0": {
				since: "2026-12-30",
				why:   "half of the internet as one route, which the helper must refuse; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 172.32.0.1": {
				since: "2026-12-30",
				why:   "the first address outside a private range, which the helper must refuse; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 192.169.0.1": {
				since: "2026-12-30",
				why:   "the first address outside a private range, which the helper must refuse; nothing is dialed",
			},
			"tunhelper/tunhelper_test.go 2600::": {
				since: "2026-12-30",
				why:   "a range beside what ur tun's helper takes for a part of the whole internet, so that the test reads that edge; nothing is dialed",
			},
			"websearch_brave_test.go parallelmpp.dev": {
				since: "2026-12-28",
				why:   "Parallel's payment host as the engine's policy names it; nothing is dialed",
			},
			"websearch_brave_test.go search.agent.s.brave.app": {
				since: "2026-12-28",
				why:   "Brave's payment host as the engine's policy names it; nothing is dialed",
			},
			"check/compute_placement_test.go chatgpt.com": {
				since: "2026-12-28",
				why:   "plan_views.go's link to the usage page that a person opens themselves, which TestPlanFilesNameNoVendorHost names; nothing is sent there",
			},
			"acl_policy_host_test.go acme.com": {
				since: "2026-11-09",
				why:   "§8's worked example names acme.com, which the test reproduces as the design writes it",
			},
			"api_hosts_test.go ur.io": {
				since: "2026-11-09",
				why:   "a path into mmm's ur.io checkout, a directory name and no host",
			},
			"bridge_file_test.go 128.0.0.0": {
				since: "2026-12-23",
				why:   "the upper half of the IPv4 space, a /1 the wideness rule refuses, as device/bridge_table_test.go's; no host",
			},
			"attest_policy_release_embed_test.go apt.ur.io": {
				since: "2026-12-25",
				why:   "the build pins the compute policy's serving path at apt.ur.io (attest_policy_pin.go), which the test holds the build to; nothing is fetched",
			},
			"check/fixture_test.go mozilla.org": {
				since: "2026-11-09",
				why:   "the MPL's own notice, which names its URL, in a fixture license",
			},
			"check/fixture_test.go www.apache.org": {
				since: "2026-11-09",
				why:   "the Apache-2.0 notice, which names its URL, in a fixture license",
			},
			"check/planted_hygiene_test.go pkg.go.dev": {
				since: "2026-11-09",
				why:   "a vulnerability report's link as govulncheck prints it, planted",
			},
			"cli/cmd_account_test.go ur.io": {
				since: "2026-12-25",
				why:   "ur account prints ur.io's account pages, whose host the test holds; none is opened",
			},
			"cli/cmd_compute_sign_in_test.go checkout.stripe.com": {
				since: "2026-12-23",
				why:   "ur opens a checkout only on ComputeClientSettings.CheckoutHosts, Stripe's own host, which nothing here dials",
			},
			"cli/cmd_keys_ssh_test.go openssh.com": {
				since: "2026-12-14",
				why:   "OpenSSH's algorithm names, ssh-mldsa44-ed25519@openssh.com among them, which the SSH wire format fixes; no host",
			},
			"cli/cmd_update_release_test.go github.com": {
				since: "2026-12-25",
				why:   "ur's releases come from github.com/urnetwork/sidecar (owner decision 1149), whose addresses the test holds as they are written; nothing is fetched",
			},
			"cli/harness_console_skills_test.go github.com": {
				since: "2026-12-19",
				why:   "§43.15 names the featured obra/superpowers repository. The console must show its GitHub URL before consent.",
			},
			"cli/presence_webauthn_test.go ur.io": {
				since: "2026-12-25",
				why:   "§16.6 fixes the relying party ur.io and its origin, which each ceremony signs",
			},
			"cloud_aws_sigv4_test.go example.amazonaws.com": {
				since: "2026-12-16",
				why:   "AWS's published Signature Version 4 test suite, whose host is part of each signed vector",
			},
			"cloud_aws_sigv4_test.go iam.amazonaws.com": {
				since: "2026-12-16",
				why:   "IAM's published ListUsers signing example, whose host is part of its signed vector and canonical hash",
			},
			"cloud_aws_template_test.go rolesanywhere.amazonaws.com": {
				since: "2026-12-16",
				why:   "the IAM service principal the AWS template's role must trust (§11.3), a format constant and no host dialed",
			},
			"computeservice/provider_chutes_catalog_test.go llm.chutes.ai": {
				since: "2026-12-25",
				why:   "provider_chutes_catalog.go pins the host of Chutes' catalog, which the test holds the request to; its own transport answers",
			},
			"daemon_ssh_key_test.go openssh.com": {
				since: "2026-12-14",
				why:   "OpenSSH's algorithm names, sk-ssh-ed25519@openssh.com and ssh-mldsa44-ed25519@openssh.com, which the SSH wire format fixes; no host",
			},
			"device/bridge_table_test.go 1.0.0.0": {
				since: "2026-11-09",
				why:   "a longest-prefix lookup's boundary under 0.0.0.0/1, not a host; BRIDGE's owner moves it to documentation space where the table allows",
			},
			"device/bridge_table_test.go 128.0.0.0": {
				since: "2026-11-09",
				why:   "128.0.0.0/1's boundary in a longest-prefix lookup, not a host",
			},
			"device/bridge_table_test.go 198.51.0.0": {
				since: "2026-11-09",
				why:   "a /16 around 198.51.100.0/24 to prove the longer prefix wins, which needs space outside the documentation /24",
			},
			"device/bridge_table_test.go 198.51.101.0": {
				since: "2026-11-09",
				why:   "the /16 above's address outside the documentation /24, which the lookup must send to the /16",
			},
			"device/bridge_table_test.go 198.51.7.7": {
				since: "2026-11-09",
				why:   "the /16 above's address outside the documentation /24, which the lookup must send to the /16",
			},
			"dnsservice/copy_rows_test.go 11.22.33.44": {
				since: "2026-11-09",
				why:   "§12.7's record validator refuses documentation space, so an accepted A record needs a routable address; DNS's owner may move it to a documented test address the validator allows",
			},
			"dnsservice/edge_test.go 11.22.33.44": {
				since: "2026-11-09",
				why:   "§12.7's record validator refuses documentation space, so an accepted A record needs a routable address",
			},
			"dnsservice/sign_test.go 11.22.33.44": {
				since: "2026-11-09",
				why:   "§12.7's record validator refuses documentation space, so an accepted A record needs a routable address",
			},
			"dnsservice/validate_fuzz_test.go 2000::": {
				since: "2026-11-09",
				why:   "a fuzz seed at global unicast's first address, which §12.7's validator must accept",
			},
			"dnsservice/zone_test.go 11.22.33.44": {
				since: "2026-11-09",
				why:   "§12.7's record validator refuses documentation space, so an accepted A record needs a routable address",
			},
			"dnsservice/zone_test.go 2a0f:ffff::7": {
				since: "2026-11-09",
				why:   "§12.7's record validator refuses documentation space, so an accepted AAAA record needs a routable address",
			},
			"dnsservice/zone_alias_test.go 11.22.33.44": {
				since: "2026-11-15",
				why:   "§12.7's A rules refuse documentation space, so a user's or a direct MX's answered A record needs a routable address",
			},
			"dnsservice/zone_scope_test.go 11.22.33.44": {
				since: "2026-11-15",
				why:   "§12.7's A rules refuse documentation space, so a user's answered A record under a Team scope needs a routable address",
			},
			"dnsservice/zone_alias_test.go 2a0f:ffff::7": {
				since: "2026-11-15",
				why:   "§12.7's A rules refuse documentation space, so a direct MX's accepted AAAA address needs a routable one",
			},
			"enclave_image_test.go github.com": {
				since: "2026-12-23",
				why:   "the image's jj comes from its project's own release downloads (DESIGN-THIRD-PASS.md 52.3), and the test holds enclave/image/jj.lock to that source; no host is dialed",
			},
			"enclave_image_test.go snapshot\\.debian\\.org": {
				since: "2026-12-14",
				why:   "the pattern the image's snapshot.conf must match: §11.5 builds ur-enclave from pinned snapshot.debian.org timestamps, which the release pipeline fetches; the test reads the file and dials nothing",
			},
			"enclave_stream_rpc_test.go ur.io": {
				since: "2026-12-19",
				why:   "QD-2165 (D-TEE-15) fixes the SSH request names origin@ur.io and origin-shaped-v1@ur.io for ordinary and verified enclave connections. The suffix identifies the request type and is never dialed.",
			},
			"git_host_open_test.go openssh.com": {
				since: "2026-12-25",
				why:   "OpenSSH's channel and request names, auth-agent@openssh.com and hostkeys-00@openssh.com, which its protocol fixes; no host",
			},
			"go_app_dial_test.go 2606:4700::1111": {
				since: "2026-12-25",
				why:   "the dial takes public addresses alone and refuses 2001:db8::/32 with every other range that isn't one; nothing is dialed",
			},
			"go_app_dial_test.go 2607:f8b0:1:2::1": {
				since: "2026-12-25",
				why:   "the dial takes public addresses alone and refuses 2001:db8::/32 with every other range that isn't one; nothing is dialed",
			},
			"go_app_dial_test.go 2607:f8b0:1:2::9": {
				since: "2026-12-25",
				why:   "the dial takes public addresses alone and refuses 2001:db8::/32 with every other range that isn't one; nothing is dialed",
			},
			"go_app_dial_test.go 2607:f8b0:3::1": {
				since: "2026-12-25",
				why:   "the dial takes public addresses alone and refuses 2001:db8::/32 with every other range that isn't one; nothing is dialed",
			},
			"go_app_dial_test.go api.bringyour.com": {
				since: "2026-12-25",
				why:   "the dial refuses our own services by name, whose names the test holds as they are; nothing is dialed",
			},
			"go_app_dial_test.go ur.io": {
				since: "2026-12-25",
				why:   "the dial refuses our own services by name, whose names the test holds as they are; nothing is dialed",
			},
			"go_app_test.go device.info": {
				since: "2026-12-25",
				why:   "a method of a Go app's pipe, device.info, and no host",
			},
			"mail_page_doh_test.go cloudflare-dns.com": {
				since: "2026-12-25",
				why:   "mail_page_doh.go pins the resolvers that a page asks, which the test holds the list to; none is asked",
			},
			"mail_page_doh_test.go dns10.quad9.net": {
				since: "2026-12-25",
				why:   "mail_page_doh.go pins the resolvers that a page asks, which the test holds the list to; none is asked",
			},
			"infer_manifest_test.go huggingface.co": {
				since: "2026-12-25",
				why:   "the release's own manifest names where each model file came from, and the test holds that to this publisher and one commit; nothing asks the host",
			},
			"mxedgeservice/caps_test.go 203.0.114.1": {
				since: "2026-11-09",
				why:   "routable, one /24 past 203.0.113.0/24: MAIL's owner moves it into 203.0.113.0/24",
			},
			"mxedgeservice/closed_handshake_test.go 203.0.114.9": {
				since: "2026-11-09",
				why:   "routable, one /24 past 203.0.113.0/24: MAIL's owner moves it into 203.0.113.0/24",
			},
			"mxedgeservice/service_test.go 203.0.114.9": {
				since: "2026-11-09",
				why:   "routable, one /24 past 203.0.113.0/24: MAIL's owner moves it into 203.0.113.0/24",
			},
			"oauth_definition_test.go accounts.google.com": {
				since: "2026-11-29",
				why:   "DESIGN-COMPUTE §25.4's table fixes Google's issuer and endpoint hosts, which the test holds the staging definition's fixture to",
			},
			"oauth_definition_test.go login.microsoftonline.com": {
				since: "2026-11-29",
				why:   "DESIGN-COMPUTE §25.4's table fixes Microsoft's issuer, its tenant template and its discovery, which the test holds the staging definition's fixture to",
			},
			"oauth_definition_test.go oauth2.googleapis.com": {
				since: "2026-11-29",
				why:   "DESIGN-COMPUTE §25.4's table fixes Google's endpoint hosts, which the test holds the staging definition's fixture to",
			},
			"oauth_definition_test.go openidconnect.googleapis.com": {
				since: "2026-11-29",
				why:   "DESIGN-COMPUTE §25.4's table fixes Google's endpoint hosts, which the test holds the staging definition's fixture to",
			},
			"oauth_definition_test.go www.googleapis.com": {
				since: "2026-11-29",
				why:   "DESIGN-COMPUTE §25.4's table fixes Google's API host and its calendar scopes, which name it, which the test holds the staging definition's fixture to",
			},
			"presence_auth_data_test.go ur.io": {
				since: "2026-11-09",
				why:   "§16.6's presence profile fixes ur.io as the WebAuthn relying party id, a format constant",
			},
			"program_import_change_test.go github.com": {
				since: "2026-12-19",
				why:   "§43.6 resolves owner/repo to GitHub. The §43.16 comparison fixture accepts only that source and its two pinned commits.",
			},
			"program_import_change_test.go registry.npmjs.org": {
				since: "2026-12-23",
				why:   "§43.6's import adds the npm channel's own registry to the hosts a setup may open; the test reads that row and dials nothing",
			},
			"program_import_delist_test.go github.com": {
				since: "2026-12-23",
				why:   "§43.6's shorthand owner/repo and its GitHub URL name one source, and a delisting covers both spellings",
			},
			"program_import_featured_get_test.go registry.npmjs.org": {
				since: "2026-12-19",
				why:   "The review must disclose the §43.15 npm registry even with setup off.",
			},
			"program_import_featured_test.go registry.npmjs.org": {
				since: "2026-12-19",
				why:   "The §43.15 npm setup entry must match the registry in the reviewed host list.",
			},
			"program_import_featured_tree_test.go github.com": {
				since: "2026-12-19",
				why:   "§43.15 binds a featured tree to its GitHub repository. A different owner on the same host must fail.",
			},
			"program_import_public_test.go api.github.com": {
				since: "2026-12-19",
				why:   "The §43.16 comparison of GitHub commits must address the GitHub API.",
			},
			"program_import_public_test.go bitbucket.org": {
				since: "2026-12-19",
				why:   "§43.6 accepts Bitbucket pages. Its archive uses the get path and a twelve-character commit prefix in the root.",
			},
			"program_import_public_test.go codeberg.org": {
				since: "2026-12-19",
				why:   "§43.6 recognizes a Codeberg page without a .git suffix and fetches the archive on that host.",
			},
			"program_import_public_test.go codeload.github.com": {
				since: "2026-12-19",
				why:   "The GitHub archive for §43.6 uses the codeload host listed in §43.15.",
			},
			"program_import_public_test.go github.com": {
				since: "2026-12-19",
				why:   "The §43.6 GitHub repository URL must resolve to the separate archive host.",
			},
			"program_import_public_test.go gitlab.com": {
				since: "2026-12-19",
				why:   "§43.6 accepts GitLab pages. Its archive stays on GitLab and names the pinned commit in both directory and filename.",
			},
			"provider_key_address_test.go 192.175.48.1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (192.175.48.0/24, AS112), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 192.31.196.1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (192.31.196.0/24, AS112), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 192.52.193.1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (192.52.193.0/24, AMT), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 192.88.99.1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (192.88.99.0/24, 6to4 relays), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2001:0:4136:e378:8000:63bf:3fff:fdd2": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2001::/32, Teredo), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2001:0:a00:1::1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2001::/32, Teredo), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2001:10::1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2001:10::/28, ORCHID), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2001:1::1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2001:1::1/128, Port Control Protocol), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2001:20::1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2001:20::/28, ORCHIDv2), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2002:0808:0808::1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2002::/16, 6to4), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2002:0a00:0001::1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2002::/16, 6to4), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2002:7f00:0001::": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2002::/16, 6to4), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2002:c0a8:0101::1": {
				since: "2026-12-25",
				why:   "IANA's special-purpose registry has the range (2002::/16, 6to4), which the check of a provider's address must refuse; only the check reads it",
			},
			"provider_key_address_test.go 2606:4700:4700::1111": {
				since: "2026-12-25",
				why:   "the check of a provider's address must take a public IPv6 address, and it refuses documentation space; only the check reads it",
			},
			"provider_key_address_test.go 2a00:1450:4001:82a::200e": {
				since: "2026-12-25",
				why:   "the check of a provider's address must take a public IPv6 address, and it refuses documentation space; only the check reads it",
			},
			"provider_key_address_test.go a.bringyour.com": {
				since: "2026-12-25",
				why:   "provider_key_address.go refuses URnetwork's own names as a person's provider, by this list; the test reads the refusal and dials nothing",
			},
			"provider_key_address_test.go api.x.ai": {
				since: "2026-12-25",
				why:   "provider_key_definition.go lists the provider's domains, at which an address is refused for the provider itself; the test reads the refusal and dials nothing",
			},
			"provider_key_address_test.go chatgpt.com": {
				since: "2026-12-25",
				why:   "provider_key_definition.go lists the provider's domains, at which an address is refused for the provider itself; the test reads the refusal and dials nothing",
			},
			"provider_key_address_test.go notanthropic.com": {
				since: "2026-12-25",
				why:   "a name that only ends as a listed provider's domain does, which the check must take for another host; nothing is dialed",
			},
			"provider_key_address_test.go ur.io": {
				since: "2026-12-25",
				why:   "provider_key_address.go refuses URnetwork's own names as a person's provider, by this list; the test reads the refusal and dials nothing",
			},
			"provider_key_fixture_test.go api.anthropic.com": {
				since: "2026-12-25",
				why:   "provider_key_definition.go pins the host that a person's key goes to; the tests' own internet answers at it, so nothing is dialed",
			},
			"provider_key_fixture_test.go api.grok.com": {
				since: "2026-12-25",
				why:   "provider_key_definition.go pins the host that a person's key goes to; the tests' own internet answers at it, so nothing is dialed",
			},
			"provider_key_fixture_test.go api.openai.com": {
				since: "2026-12-25",
				why:   "provider_key_definition.go pins the host that a person's key goes to; the tests' own internet answers at it, so nothing is dialed",
			},
			"provider_key_fixture_test.go generativelanguage.googleapis.com": {
				since: "2026-12-25",
				why:   "provider_key_definition.go pins the host that a person's key goes to; the tests' own internet answers at it, so nothing is dialed",
			},
			"provider_key_fixture_test.go openrouter.ai": {
				since: "2026-12-25",
				why:   "provider_key_definition.go pins the host that a person's key goes to; the tests' own internet answers at it, so nothing is dialed",
			},
			"program_import_words_test.go github.com": {
				since: "2026-12-23",
				why:   "§43.6 resolves owner/repo to its GitHub URL, which the review of a renamed import shows",
			},
			"program_import_words_test.go www.apache.org": {
				since: "2026-12-23",
				why:   "the Apache-2.0 licence's own text, which names its URL, as the import reads it",
			},
			"record_presence_test.go app.ur.io": {
				since: "2026-11-09",
				why:   "a subdomain of §16.6's relying party id, which the profile must refuse",
			},
			"record_presence_test.go ur.io": {
				since: "2026-11-09",
				why:   "§16.6's presence profile fixes ur.io as the WebAuthn relying party id, a format constant",
			},
			"sidecartest/localstack/blobs_sign_test.go examplebucket.s3.amazonaws.com": {
				since: "2026-11-09",
				why:   "AWS's published Signature Version 4 example, whose host is part of the signed vector",
			},
			"tls_caa_test.go letsencrypt.org": {
				since: "2026-11-09",
				why:   "§13.8's CAA issuer domain, a format constant",
			},
			"tlsedgeservice/sni_test.go 1.2.3.4": {
				since: "2026-11-09",
				why:   "an address literal a ClientHello must not carry as SNI; TLS's owner may move it to documentation space",
			},
		},
		curveUses: defaultCurveUses(),
		curveRows: defaultCurveRows(),
	}
}

// One row's result under its switch: its findings when the switch is on. Off, the findings go to
// the report and the row passes, so a run says what it did not enforce.
func rowOff(report func(format string, arguments ...any), switchOn bool, name string, findings []string) []string {
	if switchOn {
		return findings
	}
	report("row %s is switched off, and would report %d findings", name, len(findings))
	for _, finding := range findings {
		report("  %s: %s", name, finding)
	}
	return nil
}

// As fmt.Sprintf; a short name keeps the rules' finding lines on one line.
func findingf(format string, arguments ...any) string {
	return fmt.Sprintf(format, arguments...)
}
