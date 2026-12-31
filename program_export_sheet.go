//go:build !ios_extension && !sidecar_http

// Export verbatim's review sheet and its write (DESIGN-COMPUTE §29.7; R-PROG-3, D-PROG-2, D-PROG-3; PROG-M13-08), the
// person's acts on their own device, never an agent's (§29.6), for the daemon's program.export.review and
// program.export (program_export_daemon.go), ur program export and the sdk's ReviewExport and Export:
//
//	review   the member's own verified definition of the program, read from their vault with its first version's
//	         signed capture time, frozen at once: every text field passes the held credentials and the record's
//	         redaction rules (program_export.go), each match replaced whole by [removed] and counted by rule on the
//	         sheet, never shown. The sheet names its agents and models and what was removed, and a review id, random
//	         and single use, which expires after ProgramSettings.ReviewTtl. Nothing is written at review
//	export   the confirmed review id: exactly the frozen definition the sheet showed, scanned again (a value that has
//	         become a held credential since refuses the write), through the device's bounded .agentx staging, unsigned
//	         (QD-1642). A change to the program after its review does not reach the file; an expired or spent review
//	         is ErrProgramExportReviewExpired. ExportFile publishes the file at a path where none stands, through a
//	         private temporary file beside it, and removes that file on any failure
//	history  the verified, projected sessions and explicitly chosen files, held to this review's counts,
//	         source revision and exact digest (program_history_review.go)
//
// A tagged sidecar acts for no person and refuses both (ErrProgramTaggedSidecar, §29.12). Each review keeps its member's
// signed scope and is checked against it again at each chunk written. Safe for concurrent use.

package sidecar

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// The compute component that holds a Sidecar's export reviews.
const programExportComponentName = "program.export"

// An .agentx file's media type (§29.8).
const AgentxMediaType = "application/vnd.urnetwork.agentx"

var (
	// The review is spent, expired or was never made here: review the program again.
	ErrProgramExportReviewExpired = errors.New("export_review_expired: the export review expired or was already used")
	// A legacy source has no verified history reader.
	ErrProgramExportHistoryUnavailable = errors.New("history_unavailable: the history of the program's runs can't be read here; leave it out, or use another of your devices")
	// The destination is not an absolute path where no file stands.
	ErrProgramExportDestination = errors.New("export_destination: the export needs an absolute path where no file stands")
)

// What a review asks.
type ProgramExportArgs struct {
	ProgramId Id `json:"program_id"`
	// History and files are separate choices. A derived archive also requires explicit citations.
	History   bool     `json:"history,omitempty"`
	Proposal  string   `json:"proposal,omitempty"`
	Citations []string `json:"citations,omitempty"`
	Binary    []string `json:"binary,omitempty"`
}

// One agent on the sheet.
type ProgramExportSheetAgent struct {
	Name  string `json:"name"`
	Model string `json:"model"`
}

// The matches one rule removed.
type ProgramExportRemoved struct {
	// A redaction rule's id (RedactRuleIds), or credential for a held credential (SecretMatchCredential).
	Rule  string `json:"rule"`
	Count int    `json:"count"`
}

// The review sheet: what Export writes, exactly. It carries no instruction text and no value a scan matched.
type ProgramExportReview struct {
	// Random and single use; it acts on this sheet alone, until Expires.
	ReviewId  string      `json:"review_id"`
	ProgramId Id          `json:"program_id"`
	Kind      ProgramKind `json:"kind"`
	// The name as the file will carry it, after the scans.
	Name   string                    `json:"name"`
	Agents []ProgramExportSheetAgent `json:"agents"`
	// Reviewed history, goal and choices. AgentxByteCount is the compressed byte count for this selection.
	History         bool                  `json:"history"`
	Goal            string                `json:"goal,omitempty"`
	Binary          []ProgramExportBinary `json:"binary,omitempty"`
	Counts          []*ProgramShareCount  `json:"counts,omitempty"`
	AgentxByteCount int64                 `json:"agentx_byte_count,omitempty"`
	// By rule, the most first.
	Removed      []ProgramExportRemoved `json:"removed"`
	RemovedCount int                    `json:"removed_count"`
	Expires      time.Time              `json:"expires"`
}

// What Export wrote.
type ProgramExportResult struct {
	ProgramId Id `json:"program_id"`
	// The file ExportFile published; empty for a writer's.
	Path      string `json:"path,omitempty"`
	ByteCount int64  `json:"byte_count"`
	// The file's SHA-256, lowercase hex: the source an import names (§29.9).
	Sha256    string `json:"sha256"`
	MediaType string `json:"media_type"`
}

// What a review reads: the member's verified definition, its first version's capture time, and the member's signed
// scope the review is held to.
type programExportSource struct {
	version Id
	program *Program
	created time.Time
	scope   *MemberTeamScope
}

// One review held for its Export.
type programExportHeld struct {
	review *programExportReview
	sheet  *ProgramExportReview
}

// A Sidecar's export reviews (see the file header).
type ProgramExport struct {
	host      *Sidecar
	limits    programExportSettings
	binaryKey [sha256.Size]byte
	project   programHistoryProjector
	// The program's definition as a review reads it.
	read func(ctx context.Context, id Id) (*programExportSource, error)

	stateLock  sync.Mutex
	reviews    map[string]*programExportHeld
	editors    map[string]*programEditorHeld
	model      func(context.Context) (*ProgramEditorReview, error)
	runEditor  func(context.Context, *ProgramEditorReview, *programEditorTools) error
	saveEditor func(context.Context, *Program, map[string]string) (Id, error)
	history    func(context.Context, *programExportReview) (*programHistorySet, error)
}

// Registers the reviews' holder.
func init() {
	registerComputeComponent(programExportComponentName, newProgramExport, (*ProgramExport).close)
}

// The holder over host's own vault; nothing is read at construction.
func newProgramExport(host *Sidecar) (*ProgramExport, error) {
	if host == nil {
		return nil, errProgramExportUnavailable
	}
	exporter := newProgramExportOver(host, host.programExportRead)
	exporter.history = host.programHistory
	return exporter, nil
}

// The holder over read, as tests build it.
func newProgramExportOver(host *Sidecar, read func(ctx context.Context, id Id) (*programExportSource, error)) *ProgramExport {
	exporter := &ProgramExport{host: host, binaryKey: sha256.Sum256([]byte(rand.Text())), limits: defaultProgramExportSettings(), read: read, reviews: map[string]*programExportHeld{}, editors: map[string]*programEditorHeld{},
		model: host.programEditorModel, runEditor: host.runProgramEditor, saveEditor: host.saveProgramEditor}
	if guard, ok := any(host).(programEditorRedactor); ok {
		exporter.project = guard
	}
	return exporter
}

// Forgets every review, so none outlives the Sidecar.
func (self *ProgramExport) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.reviews)
	clear(self.editors)
}

// This Sidecar's export reviews.
func (self *Sidecar) ProgramExport() (*ProgramExport, error) {
	return sidecarComputeComponent[ProgramExport](self, programExportComponentName)
}

// The member's verified definition of id from their own vault, with the agents a prompt program's runs launched
// (program_launched.go), its first version's capture time and their signed scope. ErrProgramNotFound where the member has no definition of id.
func (self *Sidecar) programExportRead(ctx context.Context, id Id) (*programExportSource, error) {
	if self.settings.Program == nil {
		return nil, errProgramExportUnavailable
	}
	store, err := self.ProgramStore()
	if err != nil {
		return nil, err
	}
	vault, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	// a keychain write or another check that holds what the capture reads is no answer about the person
	settled, _, end := serviceCallContext(ctx, self.settings.Program.ReviewCheckTimeout, self.settings.ClockOrReal())
	defer end()
	scope, err := self.settleMemberTeamScope(settled, self.memberTeamScopeCaptureOf(ctx), vault.memberId)
	if err != nil {
		return nil, ErrProgramVaultUnavailable
	}
	version, err := store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if version == nil || version.Program == nil || version.Program.Id != id {
		return nil, ErrProgramNotFound
	}
	created, err := programExportCreated(ctx, store, vault.vaultId, version)
	if err != nil {
		return nil, err
	}
	runs, err := self.Runs()
	if err != nil {
		return nil, err
	}
	program, err := store.withLaunchedAgents(ctx, vault.vaultId, runs, version.Program)
	if err != nil {
		return nil, err
	}
	if current, err := store.readableVaultScope(); err != nil || current != vault {
		return nil, ErrProgramVaultUnavailable
	}
	return &programExportSource{version: version.EntryId, program: program, created: created, scope: scope}, nil
}

// The signed capture time of the program's first version, found by following version's links back through the vault's
// complete verified history, so a later favorite, trust or rename never moves the manifest's created (§29.8). Taken
// from the export candidate's controller (85ef67b1). It is of what its own sync read: another's, cut off since the
// version was read, would leave the history incomplete, and the export refused though nothing in the vault is amiss.
func programExportCreated(ctx context.Context, store *ProgramStore, vaultId Id, version *ProgramVersion) (time.Time, error) {
	var created time.Time
	programId := version.Program.Id
	err := store.record.Reader().syncPinned(ctx, vaultId, func(log *recordReadLog, _ *recordPins) {
		if log == nil || !log.complete {
			return
		}
		entries := map[Id]*RecordReadEntry{}
		for _, entry := range log.ordered {
			if entry.Kind() == RecordKindProgram && (entry.State == RecordEntryLive || entry.State == RecordEntryRedacted) {
				entries[entry.EntryId] = entry
			}
		}
		for id := version.EntryId; ctx.Err() == nil; {
			entry := entries[id]
			if entry == nil {
				return
			}
			// a link seen twice is a cycle, which never reaches a first version
			delete(entries, id)
			link := store.programHistoryEntry(entry, false)
			if link == nil || link.version == nil || link.version.Program == nil || link.version.Program.Id != programId {
				return
			}
			if link.replaces == nil {
				if millis := entry.Header.Header.GetTimeMillis(); 0 < millis {
					created = time.UnixMilli(millis).UTC()
				}
				return
			}
			id = *link.replaces
		}
	})
	if err != nil {
		return time.Time{}, err
	}
	if created.IsZero() {
		return time.Time{}, ErrProgramVaultUnavailable
	}
	return created, nil
}

// Reviews args' program for export: the person's act, confirmed in the app's UI or on /dev/tty (see the file header).
// The sheet is held for its Export until it expires.
func (self *ProgramExport) Review(ctx context.Context, args *ProgramExportArgs, confirmed bool) (*ProgramExportReview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if args == nil || args.ProgramId == (Id{}) {
		return nil, fmt.Errorf("%w: no program to export", ErrProgramInvalid)
	}
	if args.History && self.history == nil {
		return nil, ErrProgramExportHistoryUnavailable
	}
	if listenersSidecarTagged(self.host) {
		return nil, ErrProgramTaggedSidecar
	}
	source, err := self.read(ctx, args.ProgramId)
	if err != nil {
		return nil, err
	}
	review, sheet, err := self.host.reviewProgramExportDefinition(ctx, source.scope, source.program, source.created, self.limits)
	if err != nil {
		return nil, err
	}
	if err := self.reviewArchive(ctx, args, source, review, sheet); err != nil {
		return nil, err
	}
	reviewId := rand.Text()
	testHookSecret("program.export.review", []byte(reviewId))
	shown := &ProgramExportReview{
		ReviewId: reviewId, ProgramId: review.definition.Id, Kind: review.definition.Kind, Name: review.definition.Name,
		Agents: []ProgramExportSheetAgent{}, Removed: []ProgramExportRemoved{}, Expires: review.expires,
	}
	if archive := review.archive; archive != nil {
		shown.History, shown.Goal, shown.Binary, shown.Counts = archive.history, archive.goal, slices.Clone(archive.binary), archive.counts
		measure := &programExportMeasure{output: io.Discard, hash: sha256.New()}
		if err := self.host.withProgramAgentxStaging(ctx, func(ctx context.Context, stage *agentxStaging, settings *ProgramSettings) error {
			return review.writeFrozen(ctx, review.scope, stage, measure)
		}); err != nil {
			return nil, err
		}
		shown.AgentxByteCount = measure.byteCount
	}
	for _, agent := range sheet.agents {
		shown.Agents = append(shown.Agents, ProgramExportSheetAgent{Name: agent.name, Model: agent.model})
	}
	for rule, count := range sheet.removedByRule {
		shown.Removed = append(shown.Removed, ProgramExportRemoved{Rule: rule, Count: count})
		shown.RemovedCount += count
	}
	slices.SortFunc(shown.Removed, func(a ProgramExportRemoved, b ProgramExportRemoved) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Rule, b.Rule))
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.host.settings.ClockOrReal().Now()
	for id, held := range self.reviews {
		if !now.Before(held.review.expires) {
			delete(self.reviews, id)
		}
	}
	if self.limits.reviewMaxCount <= len(self.reviews) {
		return nil, fmt.Errorf("%w: %d export reviews are open; export or let one expire first", errProgramExportUnavailable,
			len(self.reviews))
	}
	testHookBarrier("program.export.held.before", "")
	self.reviews[reviewId] = &programExportHeld{review: review, sheet: shown}
	testHookBarrier("program.export.held.after", "")
	copied := *shown
	copied.Binary = slices.Clone(shown.Binary)
	copied.Counts = nil
	for _, count := range shown.Counts {
		detached := *count
		copied.Counts = append(copied.Counts, &detached)
	}
	copied.Agents, copied.Removed = slices.Clone(shown.Agents), slices.Clone(shown.Removed)
	return &copied, nil
}

// Takes reviewId's review out, spent whatever the export's outcome.
func (self *ProgramExport) take(reviewId string) (*programExportHeld, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.reviews[reviewId]
	if held == nil {
		return nil, ErrProgramExportReviewExpired
	}
	delete(self.reviews, reviewId)
	if !self.host.settings.ClockOrReal().Now().Before(held.review.expires) {
		return nil, ErrProgramExportReviewExpired
	}
	return held, nil
}

// Counts and hashes what reaches the destination.
type programExportMeasure struct {
	output    io.Writer
	hash      hash.Hash
	byteCount int64
}

// Forwards p, measuring what the destination took.
func (self *programExportMeasure) Write(p []byte) (int, error) {
	n, err := self.output.Write(p)
	self.hash.Write(p[:n])
	self.byteCount += int64(n)
	return n, err
}

// Writes exactly what reviewId's sheet showed to output: the person's act, as for Review. On an error output may hold
// part of the archive, which the caller discards.
func (self *ProgramExport) Export(ctx context.Context, reviewId string, output io.Writer, confirmed bool) (*ProgramExportResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if output == nil {
		return nil, ErrProgramExportDestination
	}
	if listenersSidecarTagged(self.host) {
		return nil, ErrProgramTaggedSidecar
	}
	held, err := self.take(reviewId)
	if err != nil {
		return nil, err
	}
	measure := &programExportMeasure{output: output, hash: sha256.New()}
	testHookBarrier("program.export.write.before", "")
	err = self.host.withProgramAgentxStaging(ctx, func(ctx context.Context, stage *agentxStaging, settings *ProgramSettings) error {
		return held.review.writePrivate(ctx, held.review.scope, stage, measure)
	})
	testHookBarrier("program.export.write.after", "")
	if err != nil {
		return nil, err
	}
	return &ProgramExportResult{
		ProgramId: held.sheet.ProgramId, ByteCount: measure.byteCount, Sha256: hex.EncodeToString(measure.hash.Sum(nil)),
		MediaType: AgentxMediaType,
	}, nil
}

// Exports reviewId's sheet to path: an absolute path where no file stands, published whole or not at all through a
// private temporary file in its directory, which is removed on any failure (see Export).
func (self *ProgramExport) ExportFile(ctx context.Context, reviewId string, path string, confirmed bool) (*ProgramExportResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.HasSuffix(path, string(filepath.Separator)) {
		return nil, ErrProgramExportDestination
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return nil, ErrProgramExportDestination
	}
	directory, base := filepath.Split(path)
	temporary, err := os.CreateTemp(directory, "."+base+".*.partial")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProgramExportDestination, err)
	}
	defer os.Remove(temporary.Name())
	result, err := self.Export(ctx, reviewId, temporary, true)
	if err == nil {
		err = temporary.Sync()
	}
	if closeErr := temporary.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	// a link never replaces a file that appeared meanwhile
	if err := os.Link(temporary.Name(), path); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrProgramExportDestination, err)
	}
	result.Path = path
	return result, nil
}
