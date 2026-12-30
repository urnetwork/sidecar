//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.7's context, title, change and blob rows (RECORD.md sections 4.3 and 6.4):
//
//	context   stage 1 at a run's SessionStart, with the harness, its version where the payload names one (Cursor's
//	          cursor_version), model, permission_mode, the newest session ids, the project and branch (`.ur`'s
//	          project, else the worktree's top-level name; git's branch), the title where known, and the
//	          instruction files the harness loads by scope, name, hash and size, never their text, and the hash of
//	          the entries `ur install` sealed for it (HarnessConfigHashes.ConfigSha256), none where it is not
//	          installed; stage 2 at a later event where the model or mode changed, and at Claude Code's InstructionsLoaded, with the file it
//	          names among them
//	title     Claude Code's session_title at SessionStart or UserPromptSubmit when set, else the first user
//	          prompt's first line, 120 B after redaction, for the run card and the context entry
//	prompts   each UserPromptSubmit's prompt, redacted, in a stage 2 entry's prompts as it arrives (QD-900), while
//	          the run's prompts, joined one a line, stay within RunCardPromptByteCount (2 KiB): what a vault's run
//	          card reads of them (RECORD.md 7.4), so a card is a function of the record and no transcript format
//	          enters it; a prompt past that is cut, then writes nothing
//	change    each hook's scan of MCP-M3-20's restore point: the commits since the last scan, the counts by
//	          attribution and each changed path with its hashes, mode and attribution
//	blob      the after bytes of each changed file within Ingest.FileByteCount, redacted, with the hash of the bytes
//	          as sealed, after redaction; a hash already stored is not stored again; a file past the cap goes in the
//	          change row with no hash, an oversize gap; one evs push per tree and multi-part pushes are the writer's
//	          (EVS1-M2-26)
//
// Every file hash these entries carry is of the bytes as sealed, after redaction, never the bytes' own, which the
// restore point alone keeps (RECORD.md section 5's file hashes; ingest_sealed_hash.go). Instruction files are read for
// their hash alone, taken after redaction, and their names are their base names.

package mcp

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// RECORD.md section 6.4's identifiers this file writes: an instruction file's scope and a change's capture bits. The
// caps it cuts a context or change entry to are Ingest's settings (QD-702).
const (
	ingestInstructionScopeManaged = 1
	ingestInstructionScopeUser    = 2
	ingestInstructionScopeProject = 3
	ingestChangeCaptureHooks      = 1
	ingestChangeCaptureScan       = 2
	// Claude Code's event for an instruction file it loaded
	ingestInstructionsLoadedEvent = "InstructionsLoaded"
)

// The context rows: stage 1 at SessionStart, stage 2 when the model or mode changes, and the title when it arrives.
func (self *Ingest) captureContextWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent, payload []byte) {
	state := run.state
	if title := ingestPayloadString(payload, "session_title"); title != "" {
		self.setTitleWithLock(ctx, run, redactor, title)
	}
	switch {
	case event.Kind == HookEventSessionStart || !state.Started:
		// a harness that reports no start opens its run at its first event
		stage := uint32(1)
		if state.Started {
			if event.Kind != HookEventSessionStart {
				return
			}
			// a SessionStart on a run already started: a resume, restated
			stage = 2
		}
		if !state.Started {
			state.StartedMillis = self.clock.Now().UnixMilli()
			state.Started = true
			// a card's inputs, redacted before they are kept or sealed (ingest_runcard.go)
			project, branch := self.projectAndBranch(ctx, event.Cwd)
			state.Project = self.redactFieldWithLock(ctx, run, redactor, project, self.settings.ProjectByteCount)
			state.Branch = self.redactFieldWithLock(ctx, run, redactor, branch, self.settings.ContextBranchByteCount)
			state.AgentLabel = self.cardLabelWithLock(ctx, run, redactor, self.agentLabel(event.Cwd))
		}
		state.Model = self.redactFieldWithLock(ctx, run, redactor, event.Model, self.settings.ContextModelByteCount)
		state.PermissionMode = event.PermissionMode
		run.dirty = true
		self.appendContextWithLock(ctx, run, redactor, stage, event, payload, nil)
		if stage == 1 {
			self.lifecycleStartWithLock(ctx, run)
		}
	default:
		changed := false
		if model := self.redactFieldWithLock(ctx, run, redactor, event.Model, self.settings.ContextModelByteCount); model != "" && model != state.Model {
			state.Model = model
			changed = true
		}
		if event.PermissionMode != "" && event.PermissionMode != state.PermissionMode {
			state.PermissionMode = event.PermissionMode
			changed = true
		}
		if event.HarnessEvent == ingestInstructionsLoadedEvent {
			// the instructions in force changed: restated with the loaded file by hash
			changed = true
		}
		if changed {
			run.dirty = true
			self.appendContextWithLock(ctx, run, redactor, 2, event, payload, nil)
		}
	}
}

// The run's who, what and where to the lifecycle: all RunStarted carries, and all of a session that leaves the
// ingest for the directory (I-20).
func (self *Ingest) lifecycleStartWithLock(ctx context.Context, run *ingestRun) {
	if self.lifecycle == nil {
		return
	}
	state := run.state
	self.lifecycle.RunStarted(ctx, run.networkId, &RunLifecycleStart{
		RunId:      run.runId,
		Harness:    state.Harness,
		AgentLabel: state.AgentLabel,
		Model:      state.Model,
		Title:      state.Title,
		Project:    state.Project,
		Branch:     state.Branch,
	})
}

// One context entry of stage, carrying prompts, the redacted user prompts that arrived with it (stage 2 alone), nil
// for none.
func (self *Ingest) appendContextWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, stage uint32, event *HookEvent, payload []byte, prompts []string) {
	state := run.state
	if field := mcpHarnesses[event.Harness].versionField; field != "" {
		version := self.redactFieldWithLock(ctx, run, redactor, ingestPayloadString(payload, field), self.settings.ContextHarnessVersionByteCount)
		if version != "" && version != state.HarnessVersion {
			state.HarnessVersion = version
			run.dirty = true
		}
	}
	settings := self.settings
	harnessVersion, _ := ingestCut([]byte(state.HarnessVersion), settings.ContextHarnessVersionByteCount)
	sessionIds := []string{}
	if runs, err := run.network.Runs(); err == nil {
		if file, err := runs.Get(run.runId); err == nil {
			sessionIds = slices.Clone(file.SessionIds)
			if len(harnessVersion) != 0 && file.HarnessVersion != string(harnessVersion) {
				// for an agent's report of a failure alone, which without it names the harness and no version
				runs.SetHarnessVersion(ctx, run.runId, string(harnessVersion))
			}
		}
	}
	if len(sessionIds) == 0 && state.SessionId != "" {
		sessionIds = []string{state.SessionId}
	}
	// the newest, a non-positive count keeping none
	if sessionIdCount := max(settings.ContextSessionIdCount, 0); sessionIdCount < len(sessionIds) {
		sessionIds = sessionIds[len(sessionIds)-sessionIdCount:]
	}
	for i, sessionId := range sessionIds {
		cut, _ := ingestCut([]byte(sessionId), settings.ContextSessionIdByteCount)
		sessionIds[i] = string(cut)
	}
	self.redactCaptureWithLock(run, redactor)
	model, _ := ingestCut([]byte(state.Model), settings.ContextModelByteCount)
	mode, _ := ingestCut([]byte(state.PermissionMode), settings.ContextPermissionModeByteCount)
	project, _ := ingestCut([]byte(state.Project), settings.ProjectByteCount)
	branch, _ := ingestCut([]byte(state.Branch), settings.ContextBranchByteCount)
	loaded := (*protocol.InstructionFile)(nil)
	if event.HarnessEvent == ingestInstructionsLoadedEvent {
		loaded = self.loadedInstructionFile(redactor, payload)
	}
	files, truncations := self.instructionFiles(redactor, event.Cwd, loaded)
	sealed, _ := self.appendEntryWithLock(ctx, run, &ingestEntry{
		kind:   sidecar.RecordKindContext,
		source: sidecar.RecordSourceHook,
		body: &protocol.ContextBody{
			Stage:            stage,
			Harness:          state.Harness,
			HarnessVersion:   string(harnessVersion),
			AgentLabel:       state.AgentLabel,
			SessionIds:       sessionIds,
			Model:            string(model),
			PermissionMode:   string(mode),
			Project:          string(project),
			Branch:           string(branch),
			Title:            state.Title,
			InstructionFiles: files,
			ConfigSha256:     self.server.Binder().contextConfigSha256(event.Harness, event.Cwd),
			Truncations:      truncations,
			Prompts:          prompts,
		},
		coverageSource: sidecar.RecordCoverageSourceHooks,
	})
	// A harness without SessionStart (including Codex) opens its session with its first
	// event. Never take a later tool's working directory as the session's own.
	adapter := mcpHarnesses[event.Harness].hook
	if event.Kind == HookEventSessionStart || stage == 1 && adapter != nil && !adapter.ReportsSessionStart() {
		state.ThreadFolder = ""
		run.threadAssistant = ""
		if sealed != nil && !event.Unknown && !event.Drifted {
			state.ThreadFolder = event.Cwd
		}
	}
}

// Sets the run's title once: its first line, ContextTitleByteCount (120 B) after redaction.
func (self *Ingest) setTitleWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, title string) {
	if run.state.Title != "" {
		return
	}
	line, _, _ := strings.Cut(strings.TrimSpace(title), "\n")
	redacted := self.redact(ctx, run, redactor, []byte(line))
	cut, _ := ingestCutRedacted(redactor, redacted, self.settings.ContextTitleByteCount)
	if len(cut) == 0 {
		return
	}
	run.state.Title = string(cut)
	run.dirty = true
	if run.state.Started {
		// the title arrived after the run's start: restated to the lifecycle
		self.lifecycleStartWithLock(ctx, run)
	}
}

// The run's title and prompts as the list stands now: each context entry of the run holds the title again, and the person
// may have redacted a value of either since they were kept.
func (self *Ingest) redactCaptureWithLock(run *ingestRun, redactor *sidecar.Redactor) {
	where := &sidecar.RedactWhere{RunId: &run.runId, Place: ingestRedactPlace}
	if redacted, _ := redactor.RedactAt(where, []byte(run.state.Title)); string(redacted) != run.state.Title {
		cut, _ := ingestCutRedacted(redactor, redacted, self.settings.ContextTitleByteCount)
		run.state.Title = string(cut)
		run.dirty = true
	}
	if redacted, _ := redactor.RedactAt(where, []byte(run.state.Prompts)); string(redacted) != run.state.Prompts {
		run.state.Prompts = string(redacted)
		run.dirty = true
	}
}

// A UserPromptSubmit: the title from the first prompt when none is set, and the prompt itself, redacted, in a stage 2
// context entry of its own as it arrives (§16.7's context row; QD-900), which a vault's run card reads (RECORD.md
// 7.4) and RunCapture.Prompts mirrors. Only the run's first RunCardPromptByteCount of prompts is written, joined one a
// line as a card joins them, since a card reads no more; past it a prompt writes nothing. The prompt is redacted whole
// before it is cut, so no cut splits a secret the redactor would have matched, and nothing unredacted is written.
func (self *Ingest) capturePromptWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent, payload []byte) {
	prompt := ingestPayloadString(payload, "prompt")
	if prompt == "" {
		return
	}
	self.setTitleWithLock(ctx, run, redactor, prompt)
	state := run.state
	room := self.settings.RunCardPromptByteCount - len(state.Prompts)
	if len(state.Prompts) != 0 {
		// the line that joins it to the prompts before
		room -= 1
	}
	if room <= 0 {
		return
	}
	redacted := self.redact(ctx, run, redactor, []byte(prompt))
	cut, _ := ingestCutRedacted(redactor, redacted, int64(room))
	if len(cut) == 0 {
		return
	}
	if len(state.Prompts) != 0 {
		state.Prompts += "\n"
	}
	state.Prompts += string(cut)
	run.dirty = true
	self.appendContextWithLock(ctx, run, redactor, 2, event, payload, []string{string(cut)})
}

// §16.11's project key and git's branch for a worktree: `.ur`'s project where one is set, else the top level's base
// name; the branch from `git rev-parse --abbrev-ref HEAD`, empty off a branch or outside a repository.
func (self *Ingest) projectAndBranch(ctx context.Context, cwd string) (string, string) {
	if cwd == "" {
		return "", ""
	}
	project := ""
	if found, err := sidecar.FindSidecarProject(cwd, self.home); err == nil && found != nil && found.Project != "" {
		project = found.Project
	}
	branch := ""
	if self.restore != nil {
		if top, err := self.restore.runGit(ctx, cwd, "rev-parse", "--show-toplevel"); err == nil {
			if project == "" {
				project = filepath.Base(strings.TrimSpace(string(top)))
			}
			if ref, err := self.restore.runGit(ctx, cwd, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
				branch = strings.TrimSpace(string(ref))
				if branch == "HEAD" {
					branch = ""
				}
			}
		}
	}
	if project == "" {
		project = filepath.Base(cwd)
	}
	return project, branch
}

// The agent label `.ur` sets for the project, else none.
func (self *Ingest) agentLabel(cwd string) string {
	if cwd == "" {
		return ""
	}
	found, err := sidecar.FindSidecarProject(cwd, self.home)
	if err != nil || found == nil {
		return ""
	}
	if _, err := sidecar.ParseSidecarAgent(found.Agent); err != nil {
		return ""
	}
	return found.Agent
}

// The file an InstructionsLoaded names, by hash after redaction and size, its base name cut to
// ContextInstructionFileNameByteCount: its file_path read for the hash alone, its scope from memory_type (Managed,
// User, else the project's). Nil where the payload names no readable regular file.
func (self *Ingest) loadedInstructionFile(redactor *sidecar.Redactor, payload []byte) *protocol.InstructionFile {
	path := ingestPayloadString(payload, "file_path")
	if path == "" || !filepath.IsAbs(path) {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	scope := uint32(ingestInstructionScopeProject)
	switch ingestPayloadString(payload, "memory_type") {
	case "Managed":
		scope = ingestInstructionScopeManaged
	case "User":
		scope = ingestInstructionScopeUser
	}
	return self.hashInstructionFile(redactor, scope, path)
}

// The instruction files under cwd and the home, by scope, base name, hash and size, at most
// ContextInstructionFileCount (64), with a truncation warning for each past it, up to ContextTruncationCount (16). A
// directory among the names lists its files. loaded, the file an InstructionsLoaded named, goes first when the lists
// do not already hold it.
func (self *Ingest) instructionFiles(redactor *sidecar.Redactor, cwd string, loaded *protocol.InstructionFile) ([]*protocol.InstructionFile, []string) {
	settings := self.settings
	files := []*protocol.InstructionFile{}
	truncations := []string{}
	add := func(scope uint32, absolute string) {
		info, err := os.Lstat(absolute)
		if err != nil {
			return
		}
		if info.IsDir() {
			entries, err := os.ReadDir(absolute)
			if err != nil {
				return
			}
			for _, entry := range entries {
				if entry.Type().IsRegular() {
					if hashed := self.hashInstructionFile(redactor, scope, filepath.Join(absolute, entry.Name())); hashed != nil {
						files = append(files, hashed)
					}
				}
			}
			return
		}
		if !info.Mode().IsRegular() {
			return
		}
		if hashed := self.hashInstructionFile(redactor, scope, absolute); hashed != nil {
			files = append(files, hashed)
		}
	}
	if cwd != "" {
		for _, name := range self.settings.InstructionProjectFileNames {
			add(ingestInstructionScopeProject, filepath.Join(cwd, filepath.FromSlash(name)))
		}
	}
	if self.home != "" {
		for _, name := range self.settings.InstructionUserFileNames {
			add(ingestInstructionScopeUser, filepath.Join(self.home, filepath.FromSlash(name)))
		}
	}
	if loaded != nil && !slices.ContainsFunc(files, func(file *protocol.InstructionFile) bool {
		return file.Name == loaded.Name && bytes.Equal(file.Sha256, loaded.Sha256)
	}) {
		files = append([]*protocol.InstructionFile{loaded}, files...)
	}
	if fileCount := max(settings.ContextInstructionFileCount, 0); fileCount < len(files) {
		for _, file := range files[fileCount:] {
			if len(truncations) < settings.ContextTruncationCount {
				name, _ := ingestCut([]byte(file.Name), settings.ContextTruncationNameByteCount)
				truncations = append(truncations, string(name)+": not listed")
			}
		}
		files = files[:fileCount]
	}
	return files, truncations
}

// One instruction file by hash and size, its text never kept, its base name cut to
// ContextInstructionFileNameByteCount: the hash of its bytes after redaction, read within FileByteCount, and none past
// it (ingest_sealed_hash.go).
func (self *Ingest) hashInstructionFile(redactor *sidecar.Redactor, scope uint32, absolute string) *protocol.InstructionFile {
	file, err := os.Open(absolute)
	if err != nil {
		return nil
	}
	defer file.Close()
	sealed, size, ok := ingestSealedFileHash(redactor, file, self.settings.FileByteCount)
	if !ok {
		return nil
	}
	name, _ := ingestCut([]byte(filepath.Base(absolute)), self.settings.ContextInstructionFileNameByteCount)
	return &protocol.InstructionFile{Scope: scope, Name: string(name), Sha256: sealed, Size: size}
}

// A hook's scan of the restore point: a change entry with each path's hashes and attribution, and a blob for each
// changed file's after bytes within the cap.
func (self *Ingest) captureScanWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, event *HookEvent, payload []byte) {
	if self.restore == nil {
		return
	}
	scan, err := self.restore.NoteEvent(ctx, run.network, run.networkId, run.runId, event, payload)
	if err != nil {
		self.log.Warningf("[ingest]a scan did not run: %s", err)
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return
	}
	// the run's worktree, watched for file events once its point holds one (ingest_fsevents.go)
	self.watchRunRoot(run)
	if scan == nil {
		return
	}
	self.captureScanResultWithLock(ctx, run, redactor, scan)
}

// A local editor may offer the last independently attributed version
// an in-place save displaced. The restore point owns the full history.
type ingestFileObserver interface {
	FileObservedWrite(name string, digest, sealed []byte)
}

// Only a named edit or shell write from a verified scan may be offered.
// Pass a hash alone for the history notice if any bytes were withheld.
func ingestObserveFile(observer ingestFileObserver, point *RestorePoint, change *RestoreChange, sealed []byte) {
	if observer == nil || point == nil || !filepath.IsAbs(point.root) || change.After == nil || change.After.Kind != RestoreKindFile {
		return
	}
	if change.Attribution != RestoreAttributionEdit && change.Attribution != RestoreAttributionShell {
		return
	}
	name := filepath.FromSlash(change.Path)
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
		return
	}
	observer.FileObservedWrite(filepath.Join(point.root, name), change.After.Sha256, sealed)
}

// A scan's change entry and blobs: nothing for a scan that found no change and no commit. Answers each changed path's
// after hash as sealed (ingest_sealed_hash.go), by the scan's path, for the file event that ran the scan.
func (self *Ingest) captureScanResultWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor, scan *RestoreScan) map[string][]byte {
	if !slices.Contains(run.state.Sources, sidecar.RecordCoverageSourceScan) {
		run.state.Sources = append(run.state.Sources, sidecar.RecordCoverageSourceScan)
		run.dirty = true
	}
	sealedAfters := map[string][]byte{}
	if len(scan.Changes) == 0 && len(scan.Commits) == 0 {
		return sealedAfters
	}
	if scan.Truncated {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
	}
	// the point whose ledger notes each after's sealed hash, for the path's next before
	point := (*RestorePoint)(nil)
	if self.restore != nil {
		point, _ = self.restore.Point(run.networkId, run.runId)
	}
	// cut as the context entry's is: a worktree's base name can pass the format's 128 B, and the writer would refuse
	// the whole change
	project, _ := ingestCut([]byte(run.state.Project), self.settings.ProjectByteCount)
	body := &protocol.ChangeBody{
		Project:    string(project),
		BaseCommit: scan.BaseCommit,
		Commits:    scan.Commits,
		PathCount:  uint32(scan.PathCount),
		Capture:    ingestChangeCaptureHooks | ingestChangeCaptureScan,
	}
	observer, _ := run.network.(ingestFileObserver)
	for _, change := range scan.Changes {
		// the path a card reads, redacted once for the row, its blob and the run's touched paths (ingest_runcard.go)
		path := self.cardPathWithLock(ctx, run, redactor, change.Path)
		self.touchWithLock(run, path)
		// the hashes of the bytes as sealed, never the bytes' own, which the restore point keeps (RECORD.md section 5)
		afterSha256, redacted, matches := ingestSealedAfter(point, redactor, change)
		row := &protocol.ChangedPath{
			Path:        path,
			AfterSha256: afterSha256,
			Mode:        change.After.Mode,
			Attribution: uint32(change.Attribution),
		}
		if change.BeforeKnown && change.Before != nil {
			row.BeforeSha256 = self.sealedBefore(ctx, point, redactor, change)
		}
		// whatever was redacted: a listed value the person has not answered for, or keeps, is sealed as written
		self.noteListedFileWithLock(run, redactor, change)
		if point != nil && afterSha256 != nil {
			point.noteSealedAfter(change.Path, scan.ToSeq, change.After, afterSha256)
		}
		sealedAfters[change.Path] = afterSha256
		switch change.Attribution {
		case RestoreAttributionEdit:
			body.EditCount += 1
		case RestoreAttributionShell:
			body.ShellCount += 1
		default:
			body.ForeignCount += 1
		}
		if change.After.Kind == RestoreKindFile {
			if change.AfterBytes == nil {
				// past FileByteCount: its bytes cut, and with them any hash after redaction
				self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapOversize)
			} else if entryId := self.captureBlobWithLock(ctx, run, change, path, afterSha256, redacted, matches); entryId != nil {
				row.BlobEntryId = entryId
			}
			if observer != nil {
				var sealed []byte
				if change.AfterBytes != nil && path == change.Path && len(matches) == 0 && slices.Contains(run.state.BlobHashes, hex.EncodeToString(afterSha256)) {
					sealed = redacted
					if len(redacted) == 0 {
						sealed = []byte{}
					}
				}
				ingestObserveFile(observer, point, change, sealed)
			}
		}
		body.Paths = append(body.Paths, row)
	}
	self.appendWithLock(ctx, run, &ingestEntry{
		kind:           sidecar.RecordKindChange,
		source:         sidecar.RecordSourceObserved,
		body:           body,
		coverageSource: sidecar.RecordCoverageSourceScan,
	})
	self.noteCommitsWithLock(ctx, run, redactor, point, scan.Commits)
	return sealedAfters
}

// A changed file's after bytes as a blob, once per sealed hash, under path, the change row's redacted path: redacted,
// the after bytes as sealed, sealedSha256 their hash, and matches what was redacted in them. Its entry id for the
// change row, nil where none was written.
func (self *Ingest) captureBlobWithLock(ctx context.Context, run *ingestRun, change *RestoreChange, path string, sealedSha256 []byte, redacted []byte, matches []sidecar.RedactMatch) []byte {
	state := run.state
	hashHex := hex.EncodeToString(sealedSha256)
	if slices.Contains(state.BlobHashes, hashHex) {
		return nil
	}
	for range matches {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapRedaction)
	}
	entryId := []byte(nil)
	writer, err := self.writers(run.network)
	if err != nil {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return nil
	}
	if !self.budgetWithLock(ctx, run, int64(len(redacted))) {
		return nil
	}
	runId := run.runId
	refs, err := writer.Append(&sidecar.RecordDraft{
		Kind:       sidecar.RecordKindBlob,
		Source:     sidecar.RecordSourceObserved,
		RunId:      &runId,
		TimeMillis: self.clock.Now().UnixMilli(),
		Body: &protocol.BlobBody{
			Path:     path,
			Content:  redacted,
			Sha256:   sealedSha256,
			Redacted: len(matches) != 0,
			// the bytes as sealed, as the hash is (QD-1925): the file's own size less the content would give the
			// redacted values' length
			Size: uint64(len(redacted)),
		},
	})
	if err != nil {
		self.log.Warningf("[ingest]a blob was not appended: %s", err)
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
		return nil
	}
	for _, ref := range refs {
		if ref.Spooled {
			continue
		}
		if state.FirstSeq == 0 || ref.Seq < state.FirstSeq {
			state.FirstSeq = ref.Seq
		}
		if state.LastSeq < ref.Seq {
			state.LastSeq = ref.Seq
		}
		entryId = ref.EntryId[:]
	}
	state.BlobHashes = append(state.BlobHashes, hashHex)
	if count := max(self.settings.IngestBlobHashCount, 1); count < len(state.BlobHashes) {
		state.BlobHashes = state.BlobHashes[len(state.BlobHashes)-count:]
	}
	run.dirty = true
	return entryId
}

// Charges byteCount to the run's hour, RunHourInterval: false, and an oversize gap, past RunHourByteCount.
func (self *Ingest) budgetWithLock(ctx context.Context, run *ingestRun, byteCount int64) bool {
	state := run.state
	now := self.clock.Now().UnixMilli()
	if state.HourStartMillis == 0 || now-state.HourStartMillis >= self.settings.RunHourInterval.Milliseconds() {
		state.HourStartMillis = now
		state.HourByteCount = 0
		run.dirty = true
	}
	if self.settings.RunHourByteCount < state.HourByteCount+byteCount {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapOversize)
		return false
	}
	state.HourByteCount += byteCount
	run.dirty = true
	return true
}

// A private record target for exactly one authenticated hook session.
// No tool input can supply this object or choose the destination run.
type attachedRecordTarget struct {
	ingest  *Ingest
	run     *ingestRun
	harness string
	session string
	taint   func(context.Context) error
	private func(context.Context) error
}

var errAttachedRecord = errors.New("no current session record for the attached task")

// The assistant's captured text of the turn, a task's result once it ended.
func (self *attachedRecordTarget) finalAnswer() string {
	self.run.runLock.Lock()
	defer self.run.runLock.Unlock()
	return self.run.threadAssistant
}

// At dispatch write one stage-2 identity entry to the ordinary record
// writer. Do not retain task text even as a title, prompt or instruction.
// An uncertain write consumes this attempt without executing the task.
func (self *attachedRecordTarget) start(ctx context.Context, origin sidecar.AttachedTaskOrigin) error {
	if self == nil || self.ingest == nil || self.run == nil || self.taint == nil || self.session == "" ||
		origin.ThreadId == (sidecar.AgentThreadId{}) || origin.SidecarId == (sidecar.Id{}) || origin.MemberId == (sidecar.Id{}) {
		return errAttachedRecord
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if origin.Tainted {
		if err := self.taint(ctx); err != nil {
			return err
		}
	}
	run := self.run
	if err := settleRunRecord(ctx, run); err != nil {
		return fmt.Errorf("%w: %w", errAttachedRecord, err)
	}
	run.runLock.Lock()
	defer run.runLock.Unlock()
	state := run.state
	if state == nil || !state.Started || state.Covered || state.Bypass || state.Harness != self.harness ||
		state.SessionId != self.session || run.attached[origin.ThreadId] {
		return fmt.Errorf("%w: the session's run takes no entry now", errAttachedRecord)
	}
	body := &protocol.ContextBody{Stage: 2, Harness: state.Harness, Run: &protocol.AttachedRun{
		ThreadId: slices.Clone(origin.ThreadId[:]), SidecarId: origin.SidecarId.Bytes(), MemberId: origin.MemberId.Bytes(),
		Agent: string(origin.Agent), Tainted: origin.Tainted,
	}}
	if err := sidecar.RecordBodyValidate(sidecar.RecordKindContext, body); err != nil {
		return err
	}
	if run.attached == nil {
		run.attached = map[sidecar.AgentThreadId]bool{}
	}
	run.attached[origin.ThreadId] = true
	defer self.ingest.saveRunWithLock(run)
	ref, ok := self.ingest.appendEntryWithLock(ctx, run, &ingestEntry{
		kind: sidecar.RecordKindContext, source: sidecar.RecordSourceHook, body: body, coverageSource: sidecar.RecordCoverageSourceHooks,
	})
	if !ok || ref == nil {
		return fmt.Errorf("%w: the entry is not sealed yet", errAttachedRecord)
	}
	return nil
}

// A device's first entries wait in the spool until its record has read its own
// stream's head, and a later one waits behind them. A task starts only on a
// sealed entry, so the record gets ready first, and what waits seals ahead of
// it. No run lock is held here: the record reads the network.
func settleRunRecord(ctx context.Context, run *ingestRun) error {
	network, ok := run.network.(McpRecordNetwork)
	if !ok {
		return nil
	}
	record, err := network.Record()
	if err != nil {
		return err
	}
	return record.DrainSpool(ctx)
}
