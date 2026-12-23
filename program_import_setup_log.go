//go:build !ios_extension && !sidecar_http

// The log of an import's setup and the page of one that failed (§43.9, D-IMP-6; §43.7's `failed`). Each phase leaves
// lines in the product's own words: what it checked, each host the setup reached with its bytes, each host it tried that
// the review did not name. What a program of the pack printed is never among them, since a pack writes what it likes.
//
// A page shows a setup from its approval on, and keeps one that failed until its person's Retry or a later Get of its
// name. Retry is a Get of the same review: it asks for its approval again, since the failed one's enclave is gone.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// The first step a setup's page shows, before the first phase: the approved enclave starts.
const programImportStepStart = "start"

// One line of a setup's log.
type ProgramImportLogLine struct {
	// start, fetch, setup, install or snapshot.
	Phase string `json:"phase"`
	Text  string `json:"text"`
}

// A setup as its page reads it while it runs. Safe for concurrent use; the zero value waits for its approval, and a nil
// one keeps nothing.
type programImportSetupTrack struct {
	stateLock sync.Mutex
	// Empty until the approval is given and spent.
	phase string
	log   []ProgramImportLogLine
	usage []ProgramImportUsage
	// Called as each phase begins, nil for none.
	entered func()
}

// Names the setup's *programImportSetupTrack in its context.
type programImportTrackKey struct{}

// Moves the setup to phase, and tells who follows it.
func (self *programImportSetupTrack) enter(phase string) {
	if self == nil {
		return
	}
	entered := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.phase = phase
		return self.entered
	}()
	if entered != nil {
		entered()
	}
}

// Adds a line to the phase under way.
func (self *programImportSetupTrack) note(format string, args ...any) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.log = append(self.log, ProgramImportLogLine{Phase: self.phase, Text: fmt.Sprintf(format, args...)})
}

// Adds the setup's hosts, one line for each.
func (self *programImportSetupTrack) reached(usage []ProgramImportUsage) {
	if self == nil {
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.usage = slices.Clone(usage)
	}()
	for _, entry := range usage {
		if entry.Denied {
			self.note("Tried to reach %s, which the review does not name. It got no address.", entry.Host)
		} else {
			self.note("Reached %s: %d bytes.", entry.Host, entry.Bytes)
		}
	}
}

// The phase under way, its log and its hosts so far.
func (self *programImportSetupTrack) read() (string, []ProgramImportLogLine, []ProgramImportUsage) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.phase, slices.Clone(self.log), slices.Clone(self.usage)
}

// Moves the attempt, and what its page shows, to phase.
func (self *ProgramImportProgress) enter(phase string) {
	self.Phase = phase
	self.track.enter(phase)
}

// A setup that is under way or failed, as the person's own device holds it.
type programImportSetupView struct {
	// Of the record; a Retry names it.
	revision  Id
	reference *ProgramImportReference
	offer     ProgramImportOffer
	// The phase under way, or "failed".
	phase string
	// importFailure's code and the reason behind it, for a failed one.
	failure string
	reason  string
	log     []ProgramImportLogLine
	usage   []ProgramImportUsage
}

// Only the personal service of the device that made the Get follows a setup and keeps a failed one.
type programImportSetupHost interface {
	// Shows the setup of reference from now on. The answer takes how it ended. One that replaces an installed import, and
	// fails, leaves that import's own log and no page.
	followImportSetup(reference *ProgramImportReference, offer ProgramImportOffer, track *programImportSetupTrack, replaces bool) func(ctx context.Context, state *ProgramImportProgress, err error)
	// The setups under way and the failed ones, of that name where one is given, newest last.
	importSetups(ctx context.Context, name string) ([]*programImportSetupView, error)
	// The log and hosts of the setup that installed reference, both nil where this device has none.
	installedSetup(ctx context.Context, reference *ProgramImportReference) ([]ProgramImportLogLine, []ProgramImportUsage)
}

// The canonical form of a value that is written and digested, and never read back. programCanonicalJson refuses one its
// own decoding does not give back alike, as raw members and a protobuf message in it never are.
func programImportCanonicalJson(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrProgramImportChanged
	}
	return CanonicalJson(raw)
}

// The digest a Retry of exactly this failed setup carries.
func (self *programImportSetupView) review() (ProgramSha256, error) {
	raw, err := programImportCanonicalJson(struct {
		Action    string
		Revision  Id
		Reference *ProgramImportReference
		Offer     ProgramImportOffer
	}{Action: "import.setup.retry", Revision: self.revision, Reference: self.reference, Offer: self.offer})
	if err != nil {
		return ProgramSha256{}, err
	}
	return sha256.Sum256(raw), nil
}

// The setup's page. Nothing of it can be talked to, and it has no month: it has no enclave of its own any more.
func (self *programImportSetupView) row() (*ProgramImportProgress, error) {
	row := &ProgramImportProgress{
		Phase: self.phase, Reference: self.reference.clone(), SetupLog: slices.Clone(self.log), Usage: slices.Clone(self.usage),
		Live: &ProgramImportLive{SetupStep: self.phase},
	}
	if self.phase != "failed" {
		return row, nil
	}
	step, sentence := importFailure(self.failure)
	row.Live.SetupStep, row.Live.Log = step, strings.TrimSpace(sentence+" "+self.reason)
	review, err := self.review()
	if err != nil {
		return nil, err
	}
	row.Live.Actions = []ProgramImportAction{{Action: "retry", Review: review}}
	return row, nil
}

// Adds each installed import's setup log, and the pages of the setups that no installed import replaced.
func (self *ProgramSettings) withImportSetups(ctx context.Context, name string, rows []*ProgramImportProgress) ([]*ProgramImportProgress, error) {
	host, ok := self.ImportHost.(programImportSetupHost)
	if !ok {
		return rows, nil
	}
	installed := map[string]*ProgramImportProgress{}
	for _, row := range rows {
		installed[row.Reference.Name] = row
		row.SetupLog, row.Usage = host.installedSetup(ctx, row.Reference)
	}
	setups, err := host.importSetups(ctx, name)
	if err != nil {
		return nil, err
	}
	for _, setup := range setups {
		if row := installed[setup.reference.Name]; row != nil {
			if setup.phase != "failed" && row.Live != nil {
				// an update, or Set up again, runs beside the installed import
				row.SetupLog, row.Usage, row.Live.SetupStep = setup.log, setup.usage, setup.phase
			}
			continue
		}
		row, err := setup.row()
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// The one failed setup of that name, nil where an import of the name is installed or none failed.
func (self *ProgramSettings) failedImportSetup(ctx context.Context, name string) (*programImportSetupView, error) {
	host, ok := self.ImportHost.(programImportSetupHost)
	if !ok {
		return nil, nil
	}
	if _, err := self.savedPacks(ctx, name); !errors.Is(err, ErrProgramNotFound) {
		return nil, err
	}
	setups, err := host.importSetups(ctx, name)
	if err != nil || len(setups) != 1 || setups[0].phase != "failed" {
		return nil, err
	}
	return setups[0], nil
}

// The person's Retry of a failed setup: a Get of the same review, at the price they saw, with an approval of its own.
func (self *ProgramSettings) retryImportSetup(ctx context.Context, failed *programImportSetupView, review ProgramSha256) (*ProgramImportProgress, error) {
	current, err := failed.review()
	if err != nil {
		return nil, err
	}
	if current != review {
		return nil, ErrProgramImportChanged
	}
	if _, err := self.GetPack(ctx, failed.reference.clone(), &failed.offer, true); err != nil {
		return nil, err
	}
	latest, _, _, err := self.currentImport(ctx, failed.reference.Name)
	return latest, err
}
