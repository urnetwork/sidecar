//go:build sidecar_check

// make size's sidecar_page js leg (§18.10, §4.9; owner decision 794): ur.io's page Worker's main, sdk's
// cmd/sidecarwasm built GOOS=js -tags sidecar_page, stripped and packed as a release serves it (sdk's cmd/packwasm
// builds it and leaves out what a page doesn't read), against the owner's limit (decision 1492), and against the number of
// data segments a browser takes. Unlike the sidecar_http leg's probe, which keeps the root's whole exported surface alive
// and reads high, this builds the main itself, since the limit is for the main. The verdict and the spike's record are read here, which make check runs;
// the build is make size's (size_gate_test.go), and the spike's own run is make page-leg-spike's
// (page_leg_spike_test.go).

package check

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The page Worker's main, from the sibling sdk.
const (
	sidecarPageMainModule    = "sdk/js"
	sidecarPageMainPattern   = "./cmd/sidecarwasm"
	sidecarPageMainDirectory = "sdk/js/cmd/sidecarwasm"
	// what sdk's js/Makefile builds and packs the main with
	sidecarPagePackPattern = "./cmd/packwasm"
)

// The spike's record, check/testdata/page_leg_spike.json (HARN-M13-01; §18.10's size spike): what was built, how it
// measured, and the gate the measurement sets.
type pageLegSpike struct {
	Version int `json:"version"`
	// the day it was measured and the toolchain that built it
	Date string `json:"date"`
	Go   string `json:"go"`
	// what was built: the main's package, its target and tags, and the flags its stripped build took
	Main                string   `json:"main"`
	Goos                string   `json:"goos"`
	Goarch              string   `json:"goarch"`
	Tags                []string `json:"tags"`
	StrippedLinkerFlags string   `json:"stripped_linker_flags"`
	// the environment Node ran each build with, the page Worker's loader's
	NodeGoEnv map[string]string `json:"node_go_env"`
	Node      string            `json:"node"`
	// the full connect client's build and the C17-shaped one
	Builds []*pageLegSpikeBuild `json:"builds"`
	// a tool-using turn's linear memory
	Turn *pageLegSpikeTurn `json:"turn"`
	// which client the page leg takes, and why
	Choice string `json:"choice"`
}

// One build the spike measured.
type pageLegSpikeBuild struct {
	// full or c17
	Name string `json:"name"`
	// what its connect client is
	Client              string `json:"client"`
	UnstrippedByteCount int64  `json:"unstripped_byte_count"`
	StrippedByteCount   int64  `json:"stripped_byte_count"`
	// gVisor's packages in its closure
	GvisorPackageCount int `json:"gvisor_package_count"`
	// from the module's bytes to the main publishing its global, each run, and their median
	StartMilliseconds       []float64 `json:"start_milliseconds"`
	StartMedianMilliseconds float64   `json:"start_median_milliseconds"`
	// linear memory once the main has published its global
	BootLinearMemoryByteCount int64 `json:"boot_linear_memory_byte_count"`
}

// The spike's tool-using turn.
type pageLegSpikeTurn struct {
	Measured bool `json:"measured"`
	// what ran, or why nothing did
	What string `json:"what"`
	// the turn program's own size, unstripped, whose data its linear memory holds beside the heap
	ProgramUnstrippedByteCount int64 `json:"program_unstripped_byte_count,omitempty"`
	// linear memory once the turn ended, and the Go heap the program read then
	LinearMemoryByteCount int64 `json:"linear_memory_byte_count,omitempty"`
	HeapInUseByteCount    int64 `json:"heap_in_use_byte_count,omitempty"`
	HeapSysByteCount      int64 `json:"heap_sys_byte_count,omitempty"`
}

// The build of that name, or nil.
func (self *pageLegSpike) build(name string) *pageLegSpikeBuild {
	for _, build := range self.Builds {
		if build.Name == name {
			return build
		}
	}
	return nil
}

// A size as a person reads it, to the byte: 200 MB, or 200.000001 MB.
func megabytes(byteCount int64) string {
	return strconv.FormatFloat(float64(byteCount)/1e6, 'f', -1, 64) + " MB"
}

// The gate a stripped size and a margin set: the size plus margin percent of it, rounded up.
func pageLegGateByteCount(strippedByteCount int64, marginPercent int64) int64 {
	return (strippedByteCount*(100+marginPercent) + 99) / 100
}

// The spike's record from the root module.
func (self *repository) readPageLegSpike() (*pageLegSpike, error) {
	data, err := os.ReadFile(filepath.Join(self.moduleDirectory, filepath.FromSlash(self.settings.sidecarPageSpikePath)))
	if err != nil {
		return nil, err
	}
	spike := &pageLegSpike{}
	if err := json.Unmarshal(data, spike); err != nil {
		return nil, fmt.Errorf("%s: %w", self.settings.sidecarPageSpikePath, err)
	}
	return spike, nil
}

// What a page loads of the page Worker's main, as a release serves it.
type sidecarPageSize struct {
	byteCount int64
	// how many parts its data section has
	segmentCount int
	// the program that it was packed from, which still has every function's whole name
	unpacked []byte
}

// Whether the program has a function whose name begins so, start being development's spelling: a release's names have its
// /vN element behind the module's path. Go's table of names ends each with a zero.
func (self *sidecarPageSize) hasFunction(start string) bool {
	for _, modulePath := range []string{sidecarBasePath + "/smtpproof", sidecarBasePath} {
		if rest, ok := strings.CutPrefix(start, modulePath); ok {
			return regexp.MustCompile(`\x00` + regexp.QuoteMeta(modulePath) + `(?:/v[0-9]+)?` + regexp.QuoteMeta(rest)).Match(self.unpacked)
		}
	}
	return bytes.Contains(self.unpacked, []byte("\x00"+start))
}

// §18.10's gate, and a browser's limit on the segments: past one fails, so exactly it passes.
func (self *checkSettings) sidecarPageSizeFindings(size *sidecarPageSize) []string {
	findings := []string{}
	if size.byteCount > self.sidecarPageMaxByteCount {
		findings = append(findings, findingf("the sidecar_page js leg's main is %s stripped and packed, over its limit of %s, which only the owner raises (§18.10; owner decision 1492)",
			megabytes(size.byteCount), megabytes(self.sidecarPageMaxByteCount)))
	}
	if size.segmentCount > self.sidecarPageMaxSegmentCount {
		findings = append(findings, findingf("the sidecar_page js leg's main has %d data segments, and a browser refuses a program with more than %d (§18.10)",
			size.segmentCount, self.sidecarPageMaxSegmentCount))
	}
	return findings
}

// A program that ur.io loads beside the page Worker's main, or in its place, once it needs it (§18.10): the key origin's
// loader starts it, and sdk's js/Makefile builds it as it builds the main.
type sidecarPageProgram struct {
	// the file that the key origin serves
	name string
	// what sdk's js/Makefile builds it by
	target string
	// what it weighed when it was cut from the main, packed
	measuredByteCount int64
	// whether it is the main itself with more in it, which runs in the main's place. It has the main's limit then
	replacesMain bool
	// how the names begin of functions that it has and the main must not have: what it was cut from the main for
	ownFunctions []string
}

// What a page loads when it needs it stays out of what it loads each time: one call to it from the main would bring all of
// it back, and the main's own gate would see that only once its room is used up.
func (self *checkSettings) sidecarPageSlipFindings(main *sidecarPageSize) []string {
	findings := []string{}
	for _, program := range self.sidecarPagePrograms {
		if program.replacesMain {
			continue
		}
		for _, start := range program.ownFunctions {
			if main.hasFunction(start) {
				findings = append(findings, findingf("the sidecar_page js leg's main has %s, which %s is there for (§18.10): find the call that links it, and ask that program instead",
					start, program.name))
			}
		}
	}
	return findings
}

// A name that its own program no longer has would let its code slip back unseen.
func sidecarPageOwnFunctionFindings(program *sidecarPageProgram, size *sidecarPageSize) []string {
	findings := []string{}
	for _, start := range program.ownFunctions {
		if !size.hasFunction(start) {
			findings = append(findings, findingf("%s has no function whose name begins with %s: name what it has now in sidecarPagePrograms", program.name, start))
		}
	}
	return findings
}

// The most that such a program may weigh: the main's own limit in its place, and beside it what it measured plus
// sidecarPageGateMarginPercent, by which what doesn't belong in it shows.
func (self *checkSettings) sidecarPageProgramMaxByteCount(program *sidecarPageProgram) int64 {
	if program.replacesMain {
		return self.sidecarPageMaxByteCount
	}
	return pageLegGateByteCount(program.measuredByteCount, self.sidecarPageGateMarginPercent)
}

// Such a program's gate, and a browser's limit on its segments.
func (self *checkSettings) sidecarPageProgramFindings(program *sidecarPageProgram, size *sidecarPageSize) []string {
	findings := []string{}
	if gate := self.sidecarPageProgramMaxByteCount(program); size.byteCount > gate {
		if program.replacesMain {
			findings = append(findings, findingf("%s is %s packed, over its limit of %s, which only the owner raises (§18.10; owner decision 1492)",
				program.name, megabytes(size.byteCount), megabytes(gate)))
		} else {
			findings = append(findings, findingf("%s is %s packed, over its limit of %s, its measured size plus %d%% (§18.10): look for what it links that isn't its own, as a package's init does",
				program.name, megabytes(size.byteCount), megabytes(gate), self.sidecarPageGateMarginPercent))
		}
	}
	if size.segmentCount > self.sidecarPageMaxSegmentCount {
		findings = append(findings, findingf("%s has %d data segments, and a browser refuses a program with more than %d (§18.10)",
			program.name, size.segmentCount, self.sidecarPageMaxSegmentCount))
	}
	return findings
}

// How many segments the data section of a wasm module has, as a browser counts them.
func wasmDataSegmentCount(module []byte) (int, error) {
	const header, dataSectionId = "\x00asm\x01\x00\x00\x00", 11
	rest, ok := bytes.CutPrefix(module, []byte(header))
	if !ok {
		return 0, errors.New("this is no wasm module")
	}
	for 0 < len(rest) {
		id := rest[0]
		byteCount, headerByteCount := binary.Uvarint(rest[1:])
		if headerByteCount <= 0 || uint64(len(rest)-1-headerByteCount) < byteCount {
			return 0, errors.New("the module ends in the middle of a section")
		}
		body := rest[1+headerByteCount:][:byteCount]
		if id == dataSectionId {
			segmentCount, countByteCount := binary.Uvarint(body)
			if countByteCount <= 0 {
				return 0, errors.New("the data section has no count")
			}
			return int(segmentCount), nil
		}
		rest = rest[1+headerByteCount+int(byteCount):]
	}
	return 0, errors.New("the module has no data section")
}

// Builds the page Worker's main on the page leg with linkerFlags, none for an unstripped build, and overlay, empty for
// none, and answers its size and where it is.
func (self *repository) buildSidecarPageMain(t testing.TB, linkerFlags string, overlay string) (int64, string) {
	t.Helper()
	directory := self.siblingPath(sidecarPageMainModule)
	binaryPath := filepath.Join(t.TempDir(), "sidecar.wasm")
	arguments := []string{"build", "-tags=" + sidecarPageTag, "-o", binaryPath}
	if linkerFlags != "" {
		arguments = append(arguments, "-ldflags="+linkerFlags)
	}
	if overlay != "" {
		arguments = append(arguments, "-overlay="+overlay)
	}
	environment := goEnvironment("GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0")
	if _, err := runGo(directory, environment, append(arguments, sidecarPageMainPattern)...); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(binaryPath)
	if err != nil {
		t.Fatal(err)
	}
	return info.Size(), binaryPath
}

// The page Worker's main, stripped and packed as sdk's make build_sidecar_page_wasm does, as its gate reads it.
func (self *repository) measureSidecarPage(t testing.TB, overlay string) *sidecarPageSize {
	t.Helper()
	directory := t.TempDir()
	packedPath, unpackedPath := filepath.Join(directory, "sidecar.wasm"), filepath.Join(directory, "sidecar.unpacked.wasm")
	arguments := []string{"run", sidecarPagePackPattern, "build", "-o", packedPath, "-unpacked", unpackedPath}
	if overlay != "" {
		arguments = append(arguments, "-overlay", overlay)
	}
	arguments = append(arguments, "--", "-tags="+sidecarPageTag, "-trimpath", "-ldflags="+self.settings.sidecarPageLinkerFlags, sidecarPageMainPattern)
	output, err := runGo(self.siblingPath(sidecarPageMainModule), goEnvironment(), arguments...)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("packed: %s", bytes.TrimSpace(output))
	return readSidecarPageSize(t, packedPath, unpackedPath)
}

// Builds a program that ur.io loads beside that main as a release does, by its target in sdk's js/Makefile, and answers what
// a page loads of it.
func (self *repository) measureSidecarPageProgram(t testing.TB, program *sidecarPageProgram) *sidecarPageSize {
	t.Helper()
	directory := t.TempDir()
	command := exec.Command("make", "--no-print-directory", program.target, "PROGRAM_DIRECTORY="+directory)
	command.Dir = self.siblingPath(sidecarPageMainModule)
	command.Env = goEnvironment()
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("make %s: %v\n%s", program.target, err, output)
	}
	return readSidecarPageSize(t, filepath.Join(directory, program.name),
		filepath.Join(directory, strings.TrimSuffix(program.name, ".wasm")+".unpacked.wasm"))
}

func readSidecarPageSize(t testing.TB, packedPath string, unpackedPath string) *sidecarPageSize {
	t.Helper()
	module, err := os.ReadFile(packedPath)
	if err != nil {
		t.Fatal(err)
	}
	segmentCount, err := wasmDataSegmentCount(module)
	if err != nil {
		t.Fatal(err)
	}
	unpacked, err := os.ReadFile(unpackedPath)
	if err != nil {
		t.Fatal(err)
	}
	return &sidecarPageSize{byteCount: int64(len(module)), segmentCount: segmentCount, unpacked: unpacked}
}

// The verdict at the owner's limit (decision 1492), and what the size spike recorded of the leg.
func TestPageLegLimitIsTheOwners(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	settings := repository.settings
	if settings.sidecarPageMaxByteCount != 200_000_000 {
		t.Errorf("the page's program may weigh %s, and the owner's limit is 200 MB", megabytes(settings.sidecarPageMaxByteCount))
	}
	if settings.sidecarPageGateMarginPercent != 10 {
		t.Errorf("a program beside it may grow by %d%%, and §18.10 sets 10%%", settings.sidecarPageGateMarginPercent)
	}
	wantFindings(t, settings.sidecarPageSizeFindings(&sidecarPageSize{byteCount: settings.sidecarPageMaxByteCount, segmentCount: settings.sidecarPageMaxSegmentCount}))
	spike, err := repository.readPageLegSpike()
	if err != nil {
		t.Fatal(err)
	}
	full := spike.build("full")
	if full == nil || full.StrippedByteCount <= 0 {
		t.Fatalf("%s records no full build's stripped size", settings.sidecarPageSpikePath)
	}
	if spike.Goos != "js" || spike.Goarch != "wasm" || len(spike.Tags) != 1 || spike.Tags[0] != sidecarPageTag ||
		spike.StrippedLinkerFlags != settings.sidecarPageLinkerFlags || !strings.HasSuffix(spike.Main, "/js/cmd/sidecarwasm") {
		t.Errorf("the spike measured %s on %s/%s tags %v stripped with %q, not the page leg's main as its gate builds it",
			spike.Main, spike.Goos, spike.Goarch, spike.Tags, spike.StrippedLinkerFlags)
	}
	c17 := spike.build("c17")
	if c17 == nil || c17.GvisorPackageCount != 0 || full.GvisorPackageCount == 0 || c17.StrippedByteCount <= 0 {
		t.Errorf("the record lacks the C17-shaped build beside the full one, with no gVisor package where the full one has them")
	}
	if spike.Turn == nil || spike.Turn.What == "" {
		t.Errorf("the record says nothing of the tool-using turn")
	}
}

// One byte past the gate fails, naming the decision that set it.
func TestSizeFailsOnSidecarPageOverItsGate(t *testing.T) {
	settings := defaultCheckSettings()
	findings := settings.sidecarPageSizeFindings(&sidecarPageSize{byteCount: settings.sidecarPageMaxByteCount + 1})
	wantFindings(t, findings, "is 200.000001 MB stripped and packed, over its limit of 200 MB")
	if len(findings) == 1 && !strings.Contains(findings[0], "owner decision 1492") {
		t.Errorf("the finding does not name the decision its limit stands on: %v", findings)
	}
	if gate := pageLegGateByteCount(1000, 10); gate != 1100 {
		t.Errorf("1000 B plus 10%% is %d B", gate)
	}
	if gate := pageLegGateByteCount(1001, 10); gate != 1102 {
		t.Errorf("1001 B plus 10%%, rounded up, is %d B", gate)
	}
}

// The same for the other programs: one beside it is held to its own measured size, one in its place to the main's limit, and
// the finding names its file.
func TestSizeFailsOnAPageProgramOverItsGate(t *testing.T) {
	settings := defaultCheckSettings()
	for _, program := range settings.sidecarPagePrograms {
		gate := pageLegGateByteCount(program.measuredByteCount, settings.sidecarPageGateMarginPercent)
		if program.replacesMain {
			gate = settings.sidecarPageMaxByteCount
		}
		if program.measuredByteCount <= 0 || !program.replacesMain && settings.sidecarPageMaxByteCount <= gate {
			t.Errorf("%s: a measured size of %d B is no reason for a program beside the main", program.name, program.measuredByteCount)
		}
		wantFindings(t, settings.sidecarPageProgramFindings(program, &sidecarPageSize{byteCount: gate, segmentCount: settings.sidecarPageMaxSegmentCount}))
		wantFindings(t, settings.sidecarPageProgramFindings(program, &sidecarPageSize{byteCount: gate + 1}),
			fmt.Sprintf("%s is %s packed, over its limit of %s", program.name, megabytes(gate+1), megabytes(gate)))
		wantFindings(t, settings.sidecarPageProgramFindings(program, &sidecarPageSize{segmentCount: settings.sidecarPageMaxSegmentCount + 1}),
			fmt.Sprintf("%s has %d data segments", program.name, settings.sidecarPageMaxSegmentCount+1))
	}
}

// Code that a program beside the main is there for fails the gate as soon as the main links any of it, however small it is,
// and so does a name that the program itself no longer has.
func TestSizeFailsOnCodeOfAnotherProgramInTheMain(t *testing.T) {
	settings := defaultCheckSettings()
	main := &sidecarPageSize{unpacked: []byte("go:buildid\x00github.com/urnetwork/sidecar/zk/vole.FormatId\x00github.com/urnetwork/sidecar/smtpproof.(*Prover).Measure\x00")}
	wantFindings(t, settings.sidecarPageSlipFindings(main))
	for _, program := range settings.sidecarPagePrograms {
		if len(program.ownFunctions) == 0 {
			t.Errorf("%s: nothing says which code it is there for", program.name)
		}
		if program.replacesMain {
			// what it has over the main is a program's beside the main too, which names it
			continue
		}
		for _, start := range program.ownFunctions {
			slipped := &sidecarPageSize{unpacked: append(bytes.Clone(main.unpacked), start+"Slipped\x00"...)}
			wantFindings(t, settings.sidecarPageSlipFindings(slipped), "main has "+start+", which "+program.name+" is there for")
		}
		whole := &sidecarPageSize{unpacked: []byte("\x00" + strings.Join(program.ownFunctions, "Kept\x00") + "\x00")}
		wantFindings(t, sidecarPageOwnFunctionFindings(program, whole))
		wants := []string{}
		for _, start := range program.ownFunctions {
			wants = append(wants, program.name+" has no function whose name begins with "+start)
		}
		wantFindings(t, sidecarPageOwnFunctionFindings(program, main), wants...)
	}
	released := &sidecarPageSize{unpacked: []byte("\x00" + sidecarBasePath + releaseSuffix + "/storageengines.New\x00" +
		sidecarBasePath + "/smtpproof" + releaseSuffix + ".ProveEncodedPart\x00")}
	wantFindings(t, settings.sidecarPageSlipFindings(released), "/storageengines., which sidecar-store.wasm is there for",
		"/smtpproof.ProveEncodedPart, which sidecar-proof.wasm is there for")
}

// One segment past what a browser takes fails too, and the segments are counted in the module's own data section.
func TestSizeFailsOnSidecarPageWithTooManySegments(t *testing.T) {
	settings := defaultCheckSettings()
	wantFindings(t, settings.sidecarPageSizeFindings(&sidecarPageSize{segmentCount: settings.sidecarPageMaxSegmentCount + 1}),
		fmt.Sprintf("has %d data segments", settings.sidecarPageMaxSegmentCount+1))

	// a custom section, then a data section that says 300 segments
	module := append([]byte("\x00asm\x01\x00\x00\x00"), 0, 3, 2, 'g', 'o', 11, 4, 0xac, 0x02, 0, 0)
	if segmentCount, err := wasmDataSegmentCount(module); segmentCount != 300 || err != nil {
		t.Errorf("%d segments were read, not 300: %v", segmentCount, err)
	}
	for _, broken := range [][]byte{nil, module[:8], module[:13], module[:len(module)-1], []byte("another file")} {
		if segmentCount, err := wasmDataSegmentCount(broken); err == nil {
			t.Errorf("%d segments were read from %q", segmentCount, broken)
		}
	}
}
