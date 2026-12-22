//go:build !js

// computetest.FakeSkillScanners (INTEGRATION.md §10.8 item 15; IMP-13, IMP-23): stand-ins for the release's two scanners,
// one for skills and one for MCP servers, and for the job that runs them each day on every pinned commit and compares
// each repository's default branch with its pin.
//
// Scan answers a scanner's report on one tree, clean unless the test set a finding at that commit (Find). Observe runs
// both and adds the repository's branch and signals, and Bundle writes what `sidecarctl compute policy review-skills`
// reads, so a test takes a finding from the scan to the queue a person reviews with the real command. Every scan is
// logged (Calls); a scanner may fail at a commit (Fail), which counts.
//
// A scan is of a tree: one whose digest is not its pin's is ErrFakeScannerTree, and a scanner that isn't one of the two
// is ErrFakeScannerUnscripted, in Find and Fail too, which Err names. Safe for concurrent use.

package computetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

var (
	// A scan asked of no scanner the release has.
	ErrFakeScannerUnscripted = errors.New("computetest: no such scanner")
	// A scan of a tree that is not the pinned one.
	ErrFakeScannerTree = errors.New("computetest: the scanned tree is not the pin's")
	// What a failing scanner answers.
	ErrFakeScannerFailed = errors.New("computetest: the scanner failed, as the test asked")
)

// The two scanners (identifiers).
const (
	FakeScannerSkills = "skills"
	FakeScannerMcp    = "mcp"
)

// A scanner's report on one pinned tree.
type FakeScan struct {
	Scanner    string `json:"scanner"`
	Version    string `json:"version"`
	Date       string `json:"date"`
	Commit     string `json:"commit"`
	TreeSha256 string `json:"tree_sha256"`
	// Whether it found a security problem.
	Security bool `json:"security"`
}

// A day's evidence on one featured skill.
type FakeObservation struct {
	Name          string         `json:"name"`
	Repository    string         `json:"repository"`
	Date          string         `json:"date"`
	Pinned        []FakePackLeaf `json:"pinned"`
	Scans         []FakeScan     `json:"scans"`
	DefaultCommit string         `json:"default_commit"`
	Current       []FakePackLeaf `json:"current"`
	Signals       []string       `json:"signals"`
}

// The scanners' settings (QD-702).
type FakeSkillScannersSettings struct {
	// What each report names as its scanner's version.
	Version string
}

// The defaults, the only place one is set.
func DefaultFakeSkillScannersSettings() *FakeSkillScannersSettings {
	return &FakeSkillScannersSettings{Version: "fixture-1"}
}

// What NewFakeSkillScanners builds on.
type FakeSkillScannersArgs struct {
	// Nil takes DefaultFakeSkillScannersSettings.
	Settings *FakeSkillScannersSettings
	// Its day dates each report. Nil starts a fake clock at the shared default start.
	Clock sidecar.Clock
}

// See the file header.
type FakeSkillScanners struct {
	settings *FakeSkillScannersSettings
	clock    sidecar.Clock

	stateLock sync.Mutex
	// by scanner and commit
	findings map[[2]string]bool
	failures map[[2]string]int
	failed   int
	calls    []FakeScan
	problems []error
}

// Scanners that find nothing yet.
func NewFakeSkillScanners(args *FakeSkillScannersArgs) *FakeSkillScanners {
	if args == nil {
		args = &FakeSkillScannersArgs{}
	}
	self := &FakeSkillScanners{settings: args.Settings, clock: args.Clock, findings: map[[2]string]bool{}, failures: map[[2]string]int{}}
	if self.settings == nil {
		self.settings = DefaultFakeSkillScannersSettings()
	}
	if self.clock == nil {
		self.clock = sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	}
	return self
}

// Has scanner report a security problem at commit from now on.
func (self *FakeSkillScanners) Find(scanner string, commit string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.knownWithLock(scanner) {
		self.findings[[2]string{scanner, commit}] = true
	}
}

// Has scanner fail at commit the next count times.
func (self *FakeSkillScanners) Fail(scanner string, commit string, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.knownWithLock(scanner) {
		self.failures[[2]string{scanner, commit}] = count
	}
}

// Whether scanner is one of the two, noting one that isn't: what it was set to do would never happen.
func (self *FakeSkillScanners) knownWithLock(scanner string) bool {
	if scanner == FakeScannerSkills || scanner == FakeScannerMcp {
		return true
	}
	self.problems = append(self.problems, fmt.Errorf("%w: %q", ErrFakeScannerUnscripted, scanner))
	return false
}

// How many scans failed because Fail asked.
func (self *FakeSkillScanners) FailedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.failed
}

// Every report given, in order.
func (self *FakeSkillScanners) Calls() []FakeScan {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.calls)
}

// The scans no test scripted, joined; nil where there is none.
func (self *FakeSkillScanners) Err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return errors.Join(self.problems...)
}

// Scans the files at a pin, reading them and running nothing.
func (self *FakeSkillScanners) Scan(scanner string, pin sidecar.ProgramFeaturedSource, files FakePackFiles) (FakeScan, error) {
	digest, err := files.Digest()
	if err != nil {
		return FakeScan{}, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case scanner != FakeScannerSkills && scanner != FakeScannerMcp:
		err = fmt.Errorf("%w: %q", ErrFakeScannerUnscripted, scanner)
	case digest != pin.TreeSha256:
		err = fmt.Errorf("%w: %s at %s", ErrFakeScannerTree, pin.Name, pin.Commit)
	}
	if err != nil {
		self.problems = append(self.problems, err)
		return FakeScan{}, err
	}
	key := [2]string{scanner, pin.Commit}
	if 0 < self.failures[key] {
		self.failures[key] -= 1
		self.failed += 1
		return FakeScan{}, fmt.Errorf("%w: %s at %s", ErrFakeScannerFailed, scanner, pin.Commit)
	}
	scan := FakeScan{Scanner: scanner, Version: self.settings.Version, Date: self.clock.Now().UTC().Format(time.DateOnly),
		Commit: pin.Commit, TreeSha256: digest, Security: self.findings[key]}
	self.calls = append(self.calls, scan)
	return scan, nil
}

// A repository's default branch as the daily job read it.
type FakeDefaultBranch struct {
	// Its commit; empty for a repository that is gone, whose Files are nil.
	Commit string
	Files  FakePackFiles
	// What the job noticed beside the diff: new-binary, new-install-script, advisory, popularity-jump, look-alikes,
	// directory-removal, owner-changed or renamed. A repository that is gone adds dead-repository.
	Signals []string
}

// The day's evidence on one pin: both scanners on its files, and the default branch beside them.
func (self *FakeSkillScanners) Observe(pin sidecar.ProgramFeaturedSource, pinned FakePackFiles, branch *FakeDefaultBranch) (*FakeObservation, error) {
	observation := &FakeObservation{Name: pin.Name, Repository: pin.Repository, Date: self.clock.Now().UTC().Format(time.DateOnly),
		Pinned: pinned.Leaves(), Current: branch.Files.Leaves(), DefaultCommit: branch.Commit, Signals: append([]string{}, branch.Signals...)}
	if branch.Commit == "" {
		observation.Signals = append(observation.Signals, "dead-repository")
	}
	for _, scanner := range []string{FakeScannerMcp, FakeScannerSkills} {
		scan, err := self.Scan(scanner, pin, pinned)
		if err != nil {
			return nil, err
		}
		observation.Scans = append(observation.Scans, scan)
	}
	return observation, nil
}

// The bundle the review command reads on its standard input.
func FakeObservationBundle(observations ...*FakeObservation) ([]byte, error) {
	if observations == nil {
		observations = []*FakeObservation{}
	}
	return json.Marshal(observations)
}
