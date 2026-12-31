//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The record of an install that is being written (§16.7). HarnessInstallPlan.Write puts it under
// <state>/harness/installs, synced, before the first of the install's files, and takes it away once the seal is on
// disk. So an install that a kill, a full disk or a lost terminal stopped is known: which files it was about to write,
// what each one was, and what ur makes of it. ur uninstall and a second ur install put them back from it, and ur doctor
// names it.
//
// A file that is neither as it was nor as ur made it is the person's since. It stays, and is named. A link stays a link:
// what it leads to is what is written and what is put back.
//
// A gateway's grant is made before the files, since they name its network and port. RecordHarnessGatewayGrant names it
// here before the daemon makes it, so a stopped install leaves no grant that nobody knows of.
//
// The record holds what the files held, keys included. It is 0600 in a 0700 directory, and no error, log line or output
// says any of it.
//
// The telemetry pair is not in it: it is the instance's, which every harness's install shares, and it goes with the last
// of them (RetireHarnessTelemetry). What a stop left of writing it goes with the record.

package mcp

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

const (
	harnessInstallRecordDirectoryName = "installs"
	harnessInstallRecordVersion       = 1
	// a record's bound, in files at the config's own
	harnessInstallRecordFileCount = 64
	// between a staged file's name and its random suffix
	harnessInstallStageInfix = ".ur-install-"
)

// One install's record.
type harnessInstallRecord struct {
	Version          int    `json:"version"`
	Harness          string `json:"harness"`
	ProjectDirectory string `json:"project_directory,omitempty"`
	// The harness's files, in the order they are written.
	Files []*harnessInstallRecordFile `json:"files"`
	// ur's own beside the seal, which is the first.
	State []*harnessInstallRecordFile `json:"state"`
	// The directories that were missing, each before the ones in it.
	Directories []string `json:"directories"`
	// The grant an install with the gateway makes, nil for none.
	Gateway *HarnessUnfinishedGateway `json:"gateway,omitempty"`
	// The agent label of the gateway in the seal this install writes, "" for a seal without one. The grant of any other
	// is not this install's, and stays named when it ends.
	SealedAgent string `json:"sealed_agent,omitempty"`

	path string
	// The most bytes it may take.
	byteCount int64
	// It was on disk already: a writer that stopped may have left its stages beside the files.
	resumed bool
}

// One file of a record: what it was, and what ur makes of it.
type harnessInstallRecordFile struct {
	Path string `json:"path"`
	// The directory Path is in, with every link on the way resolved.
	Directory string `json:"directory"`
	// What the link at Path leads to, "" where Path is no link.
	Target  string `json:"target,omitempty"`
	Existed bool   `json:"existed"`
	Before  []byte `json:"before,omitempty"`
	// The mode of a file that was there.
	Mode os.FileMode `json:"mode,omitempty"`
	// SHA-256 of what ur writes, hex; "" where ur removes the file.
	After string `json:"after,omitempty"`
}

// The grant an unfinished install may have made: the network it was asked for, as ur install was given it, and the
// harness and agent label it is for. Standing are the grants of both that were there already.
type HarnessUnfinishedGateway struct {
	Network  string       `json:"network,omitempty"`
	Harness  string       `json:"harness"`
	Agent    string       `json:"agent"`
	Standing []sidecar.Id `json:"standing,omitempty"`
}

// What a file of a record is now.
type harnessInstallRecordState int

const (
	// as it was before the install
	harnessInstallFileBefore harnessInstallRecordState = iota
	// as ur made it
	harnessInstallFileWritten
	// changed since, by the person or the harness
	harnessInstallFileChanged
)

// An install that stopped before its end.
type HarnessUnfinishedInstall struct {
	Harness string
	// "" for the person's own files.
	ProjectDirectory string
	// The files ur changed, which Undo puts back.
	Restored []string
	// The files ur made, which Undo removes.
	Removed []string
	// The files that changed since ur wrote them or was about to, which Undo leaves.
	Changed []string
	// The grant the install may have made, nil for none. The caller revokes it.
	Gateway *HarnessUnfinishedGateway
	// Another ur is writing it now: it is no stopped one, and Undo refuses.
	Running bool
	// Why its record does not read, with the file and what to do about it; nil for one that does. Nothing else but
	// Harness is known then, and Undo refuses.
	Unreadable error

	stateDirectory string
	path           string
	ingest         *sidecar.SidecarIngestSettings
}

// Whether the install is projectDirectory's, "" for the person's own files. The record's name says it where the record
// does not read.
func (self *HarnessUnfinishedInstall) In(projectDirectory string) bool {
	if self.Unreadable != nil {
		return self.path == harnessInstallRecordPath(self.stateDirectory, self.Harness, projectDirectory)
	}
	return self.ProjectDirectory == projectDirectory
}

// Whether a project's folder is not there any more.
func HarnessProjectGone(projectDirectory string) bool {
	if projectDirectory == "" {
		return false
	}
	_, err := os.Lstat(projectDirectory)
	return errors.Is(err, os.ErrNotExist)
}

func harnessInstallRecordPath(stateDirectory string, harness string, projectDirectory string) string {
	seal := &HarnessSeal{Harness: harness, ProjectDirectory: projectDirectory}
	return filepath.Join(stateDirectory, harnessSealDirectoryName, harnessInstallRecordDirectoryName, filepath.Base(seal.path(stateDirectory)))
}

// The lock every install and uninstall of the instance takes to write. sidecar.ErrStorageHeld where another process
// holds it. The platform releases it with the process, so a killed install holds none.
func lockHarnessInstalls(stateDirectory string) (io.Closer, error) {
	store, err := sidecar.NewStorageOsFs(filepath.Join(stateDirectory, harnessSealDirectoryName))
	if err != nil {
		return nil, err
	}
	root, err := store.OpenStorageRoot("skills")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Lock("install.lock")
}

// The record at path, nil where there is none.
func readHarnessInstallRecord(path string, ingest *sidecar.SidecarIngestSettings) (*harnessInstallRecord, error) {
	if err := harnessCheckSkillPath(path); err != nil {
		return nil, err
	}
	limits := *ingest
	limits.HarnessConfigByteCount = harnessInstallRecordFileCount * ingest.HarnessConfigByteCount
	content, _, exists, err := harnessReadFile(path, &limits)
	if err != nil || !exists {
		return nil, err
	}
	written := struct {
		Version int `json:"version"`
	}{}
	if json.Unmarshal(content, &written) == nil && harnessInstallRecordVersion < written.Version {
		return nil, harnessConfigError("a newer ur wrote the record of a stopped install, %s: update ur, then try again", path)
	}
	// the decoder's error could quote what the record holds
	damaged := harnessConfigError("the record of a stopped install does not read: %s. It holds what the files were before ur install: check them, then delete it", path)
	record := &harnessInstallRecord{}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(record) != nil || record.Version != harnessInstallRecordVersion || record.Harness == "" {
		return nil, damaged
	}
	for _, file := range slices.Concat(record.Files, record.State) {
		if file == nil || !filepath.IsAbs(file.Path) || !filepath.IsAbs(file.Directory) || file.Target != "" && !filepath.IsAbs(file.Target) {
			return nil, damaged
		}
	}
	record.path, record.byteCount, record.resumed = path, limits.HarnessConfigByteCount, true
	return record, nil
}

// The record at path, or a new one of the install.
func openHarnessInstallRecord(path string, harness string, projectDirectory string, ingest *sidecar.SidecarIngestSettings) (*harnessInstallRecord, error) {
	record, err := readHarnessInstallRecord(path, ingest)
	if record != nil || err != nil {
		return record, err
	}
	return &harnessInstallRecord{Version: harnessInstallRecordVersion, Harness: harness, ProjectDirectory: projectDirectory,
		path: path, byteCount: harnessInstallRecordFileCount * ingest.HarnessConfigByteCount}, nil
}

// Puts the record on disk, synced, its directory's name too.
func (self *harnessInstallRecord) write() error {
	encoded, err := json.Marshal(self)
	if err != nil {
		return errors.New("the install's record does not encode")
	}
	if self.byteCount < int64(len(encoded)) {
		return harnessConfigError("the files to change are too large to record")
	}
	if err := harnessCheckSkillPath(self.path); err != nil {
		return err
	}
	if err := harnessWriteFile(self.path, encoded, 0o600, true); err != nil {
		return fmt.Errorf("the install's record: %w", err)
	}
	// the names of the directories the first record makes
	seals := filepath.Dir(filepath.Dir(self.path))
	for _, directory := range []string{seals, filepath.Dir(seals)} {
		harnessSyncPath(directory)
	}
	return nil
}

// A directory's own durability, where the platform syncs one.
func harnessSyncPath(directory string) {
	if handle, err := os.Open(directory); err == nil {
		handle.Sync()
		handle.Close()
	}
}

// Takes the record away, and its directory with the last one. What a writer that was stopped staged beside it goes first:
// left behind, it would name an unfinished install for good.
func (self *harnessInstallRecord) remove() error {
	if err := removeHarnessRecordStages(self.path); err != nil {
		return err
	}
	if self.ProjectDirectory == "" {
		// a project's install writes no pair, and the others' writers hold the lock this one holds
		if err := removeHarnessRecordStages(HarnessTelemetryPath(filepath.Dir(filepath.Dir(filepath.Dir(self.path))))); err != nil {
			return err
		}
	}
	if err := os.Remove(self.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	harnessInstallStep(self.path)
	directory := filepath.Dir(self.path)
	harnessSyncPath(directory)
	os.Remove(directory)
	return nil
}

func (self *harnessInstallRecord) file(path string) *harnessInstallRecordFile {
	for _, file := range self.Files {
		if file.Path == path {
			return file
		}
	}
	return nil
}

// path's directory with its links resolved, and the directories of it that are missing, each before the ones in it.
func harnessInstallDirectory(directory string) (string, []string, error) {
	missing := []string{}
	for {
		real, err := filepath.EvalSymlinks(directory)
		if err == nil {
			for i := len(missing) - 1; 0 <= i; i -= 1 {
				real = filepath.Join(real, missing[i])
				missing[i] = real
			}
			slices.Reverse(missing)
			return real, missing, nil
		}
		parent := filepath.Dir(directory)
		if !errors.Is(err, os.ErrNotExist) || parent == directory {
			return "", nil, err
		}
		if _, linkErr := os.Lstat(directory); linkErr == nil {
			// a link that leads nowhere
			return "", nil, err
		}
		missing = append(missing, filepath.Base(directory))
		directory = parent
	}
}

// A file as it stands now, to record before it is written.
func (self *harnessInstallRecord) stand(path string, ingest *sidecar.SidecarIngestSettings) (*harnessInstallRecordFile, error) {
	directory, missing, err := harnessInstallDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	for _, name := range missing {
		if !slices.Contains(self.Directories, name) {
			self.Directories = append(self.Directories, name)
		}
	}
	target, err := harnessInstallTarget(path)
	if err != nil {
		return nil, err
	}
	content, mode, existed, err := harnessReadFile(path, ingest)
	if err != nil {
		return nil, err
	}
	return &harnessInstallRecordFile{Path: path, Directory: directory, Target: target, Existed: existed, Before: content, Mode: mode}, nil
}

// file, a stand now that ur is about to make after, "" for its removal, in the record. Where an install that stopped
// already made this of it, it is what that one found.
func (self *harnessInstallRecord) add(files *[]*harnessInstallRecordFile, file *harnessInstallRecordFile, after string) {
	digest := ""
	if file.Existed {
		digest = harnessWrittenSkill(file.Before)
	}
	file.After = after
	for i, prior := range *files {
		if prior.Path != file.Path {
			continue
		}
		if prior.Target == file.Target && prior.Directory == file.Directory && prior.After == digest {
			file.Existed, file.Before, file.Mode = prior.Existed, prior.Before, prior.Mode
		}
		(*files)[i] = file
		return
	}
	*files = append(*files, file)
}

// What ur makes of a planned file whose bytes now are content: the plan's, or its edits again where the harness wrote
// the file since. A file taken whole is never planned again; its writer refuses it.
func (self *HarnessInstallPlan) recordedAfter(file *HarnessFilePlan, content []byte, existed bool) (string, error) {
	if file.Remove {
		return "", nil
	}
	after := file.After
	if file.file != nil && (existed != file.Existed || !bytes.Equal(content, file.Before)) {
		switch file.file.kind.(type) {
		case *harnessSkillFile, *claudePluginFile:
		default:
			var err error
			after, err = harnessApplyTemplate(file.file, content, self.template, self.args.Ingest)
			if err != nil {
				return "", err
			}
		}
	}
	return harnessWrittenSkill(after), nil
}

// ur's own files an install writes beside the seal, the seal first.
func (self *HarnessInstallPlan) recordedStatePaths() []string {
	state := self.args.StateDirectory
	paths := []string{self.Seal.path(state), harnessSkillRecordPath(self.Seal, state), harnessInstallEditsPath(self.Seal, state)}
	if self.Seal.ProjectDirectory == "" {
		paths = append(paths, harnessGatewayReplacedPath(state, self.args.Harness))
	}
	if self.usesOwnership() {
		domain := harnessDomain(self.args.Harness)
		directory := filepath.Join(state, harnessSealDirectoryName)
		paths = append(paths, filepath.Join(directory, domain.recordName()), filepath.Join(directory, domain.proofName()))
	}
	return paths
}

// Records the install before its first write. What an install that stopped recorded and this one does not write is put
// back first.
func (self *HarnessInstallPlan) beginRecord() (*harnessInstallRecord, error) {
	args := self.args
	path := harnessInstallRecordPath(args.StateDirectory, args.Harness, args.ProjectDirectory)
	record, err := openHarnessInstallRecord(path, args.Harness, args.ProjectDirectory, args.Ingest)
	if err != nil {
		return nil, err
	}
	record.Files = slices.DeleteFunc(record.Files, func(earlier *harnessInstallRecordFile) bool {
		if err != nil || slices.ContainsFunc(self.Files, func(file *HarnessFilePlan) bool { return file.Path == earlier.Path }) {
			return false
		}
		_, err = earlier.undo(args.Ingest)
		return err == nil
	})
	if err != nil {
		return nil, err
	}
	for _, planned := range self.Files {
		if !planned.Changed() {
			// never written: as it is, or as an install that stopped made it, which the record has
			continue
		}
		file, err := record.stand(planned.Path, args.Ingest)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", planned.Path, err)
		}
		after, err := self.recordedAfter(planned, file.Before, file.Existed)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", planned.Path, err)
		}
		record.add(&record.Files, file, after)
	}
	record.SealedAgent = ""
	if gateway := self.template.gateway; gateway != nil {
		if record.SealedAgent = gateway.Agent; record.SealedAgent == "" {
			record.SealedAgent = args.Harness
		}
	}
	seal, err := encodeHarnessSeal(self.Seal)
	if err != nil {
		return nil, err
	}
	for i, path := range self.recordedStatePaths() {
		if slices.ContainsFunc(record.State, func(file *harnessInstallRecordFile) bool { return file.Path == path }) {
			// what stood before the install that stopped
			if i == 0 {
				record.State[0].After = harnessWrittenSkill(seal)
			}
			continue
		}
		directories := record.Directories
		file, err := record.stand(path, args.Ingest)
		if err != nil {
			return nil, err
		}
		// the state directory is the instance's, not the install's
		record.Directories = directories
		if i == 0 {
			file.After = harnessWrittenSkill(seal)
		}
		record.State = append(record.State, file)
	}
	return record, record.write()
}

// Runs write between the record's writing and its removal. A write that failed after it changed one of the harness's files
// leaves the record, and says how to put that back. A design fixture's own scope keeps its own journal alone.
func (self *HarnessInstallPlan) recorded(write func() error) error {
	if self.scope != nil {
		return write()
	}
	record, err := self.beginRecord()
	if err != nil {
		return err
	}
	self.record = record
	defer func() { self.record = nil }()
	if err := write(); err != nil {
		project := ""
		if self.args.ProjectDirectory != "" {
			project = " --project"
		}
		if left, settleErr := record.settle(self.args.Ingest); settleErr != nil || left {
			return fmt.Errorf("%w. ur uninstall %s%s puts back what was written", err, self.args.Harness, project)
		}
		return err
	}
	if err := record.finish(); err != nil {
		return fmt.Errorf("the install is done, and its record is still there: %w", err)
	}
	return nil
}

// Ends the record of an install that stands. The grant its seal's gateway uses is no stopped install's any more; one
// that an earlier install made for something else stays named.
func (self *harnessInstallRecord) finish() error {
	if self.resumed {
		for _, file := range slices.Concat(self.Files, self.State) {
			if err := file.removeStages(); err != nil {
				return err
			}
		}
	}
	self.Files, self.State, self.Directories = nil, nil, nil
	if self.Gateway != nil && self.Gateway.Agent == self.SealedAgent {
		self.Gateway = nil
	}
	return self.close(true)
}

// After a write that failed: whether any of it stands. Where none does, the record goes, but for a grant's. ur's own files
// say that an install begins before the first of the harness's is written, so where each of those is as it was, ur's own
// are put back: the next install and ur doctor then find what this one found. Not in a record that an earlier install
// left, which names what that one found.
func (self *harnessInstallRecord) settle(ingest *sidecar.SidecarIngestSettings) (bool, error) {
	changed, begun := false, false
	for _, file := range self.Files {
		state, err := file.now(ingest)
		if err != nil || state == harnessInstallFileWritten {
			return true, err
		}
		changed = changed || state != harnessInstallFileBefore
	}
	for _, file := range self.State {
		state, err := file.now(ingest)
		if err != nil {
			return true, err
		}
		begun = begun || state != harnessInstallFileBefore
	}
	if begun {
		if changed || self.resumed {
			return true, nil
		}
		// ur's own files name what is staged beside the harness's
		for _, file := range self.Files {
			if err := file.removeStages(); err != nil {
				return true, err
			}
		}
		for _, file := range self.State {
			if err := file.reset(ingest); err != nil {
				return true, err
			}
		}
	}
	return false, self.close(true)
}

// Records again what ur makes of a file that the harness wrote after the record was.
func (self *HarnessInstallPlan) recordReplanned(planned *HarnessFilePlan) error {
	if self.record == nil {
		return nil
	}
	file, err := self.record.stand(planned.Path, self.args.Ingest)
	if err != nil {
		return err
	}
	after, err := self.recordedAfter(planned, file.Before, file.Existed)
	if err != nil {
		return err
	}
	self.record.add(&self.record.Files, file, after)
	return self.record.write()
}

// The path to write: the link's target, or the file in its directory's own place.
func (self *harnessInstallRecordFile) place() string {
	if self.Target != "" {
		return self.Target
	}
	return filepath.Join(self.Directory, filepath.Base(self.Path))
}

// What the file is now. A link that leads elsewhere, or a directory that moved or that the person removed, changed it.
func (self *harnessInstallRecordFile) now(ingest *sidecar.SidecarIngestSettings) (harnessInstallRecordState, error) {
	if directory, _, err := harnessInstallDirectory(filepath.Dir(self.Path)); err != nil || directory != self.Directory {
		return harnessInstallFileChanged, nil
	}
	target, err := harnessInstallTarget(self.Path)
	if err != nil || target != self.Target {
		return harnessInstallFileChanged, nil
	}
	if _, err := os.Lstat(filepath.Dir(self.place())); self.Existed && errors.Is(err, os.ErrNotExist) {
		// ur removes files, never a folder that held one
		return harnessInstallFileChanged, nil
	}
	info, err := os.Lstat(self.place())
	if err == nil && !info.Mode().IsRegular() {
		return harnessInstallFileChanged, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return harnessInstallFileChanged, err
	}
	content, _, exists, err := harnessReadFile(self.place(), ingest)
	switch {
	case err != nil:
		return harnessInstallFileChanged, err
	case exists == self.Existed && bytes.Equal(content, self.Before):
		return harnessInstallFileBefore, nil
	case exists && harnessWrittenSkill(content) == self.After || !exists && self.After == "":
		return harnessInstallFileWritten, nil
	}
	return harnessInstallFileChanged, nil
}

// Puts one file back where it is as ur made it, answering what it was.
func (self *harnessInstallRecordFile) undo(ingest *sidecar.SidecarIngestSettings) (harnessInstallRecordState, error) {
	if err := self.removeStages(); err != nil {
		return harnessInstallFileChanged, err
	}
	state, err := self.now(ingest)
	if err != nil || state != harnessInstallFileWritten {
		return state, err
	}
	check := func() error {
		if state, err := self.now(ingest); err != nil || state != harnessInstallFileWritten {
			return harnessConfigError("%s changed while it was put back", self.Path)
		}
		return nil
	}
	if self.Existed {
		return state, harnessWriteFileIn(nil, self.place(), self.Before, self.Mode, true, check)
	}
	if err := check(); err != nil {
		return state, err
	}
	if err := os.Remove(self.place()); err != nil {
		return state, err
	}
	harnessInstallStep(self.Path)
	return state, nil
}

// Puts one of ur's own back, whatever the stopped install left there. Nobody else writes it.
func (self *harnessInstallRecordFile) reset(ingest *sidecar.SidecarIngestSettings) error {
	if err := self.removeStages(); err != nil {
		return err
	}
	if state, err := self.now(ingest); err != nil || state == harnessInstallFileBefore {
		return err
	}
	if self.Existed {
		return harnessWriteFile(self.Path, self.Before, 0o600, true)
	}
	if err := os.Remove(self.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	harnessInstallStep(self.Path)
	return nil
}

// Removes what a stopped writer staged beside the file: harnessWriteStagedFile's name, and publishOwnedMetadata's.
func (self *harnessInstallRecordFile) removeStages() error {
	place := self.place()
	directory, base := filepath.Dir(place), filepath.Base(place)
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if _, staged := harnessInstallStageOf(entry.Name()); !entry.Type().IsRegular() || staged != base && !harnessMetadataStageOf(entry.Name(), base) {
			continue
		}
		if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		harnessInstallStep(self.Path)
	}
	return nil
}

// removeStages for the record at path itself.
func removeHarnessRecordStages(path string) error {
	record := &harnessInstallRecordFile{Path: path, Directory: filepath.Dir(path)}
	return record.removeStages()
}

// The random suffix and the file of a name harnessWriteStagedFile gives its stage, "" for any other name.
func harnessInstallStageOf(name string) (string, string) {
	at := strings.LastIndex(name, harnessInstallStageInfix)
	if at < 1 || name[0] != '.' {
		return "", ""
	}
	suffix := name[at+len(harnessInstallStageInfix):]
	raw, err := hex.DecodeString(suffix)
	if err != nil || len(raw) != harnessInstallSuffixByteCount || hex.EncodeToString(raw) != suffix {
		return "", ""
	}
	return suffix, name[1:at]
}

// Whether name is the stage of base that publishOwnedMetadata writes: base, a dot and rand.Text's 26 letters.
func harnessMetadataStageOf(name string, base string) bool {
	suffix, ok := strings.CutPrefix(name, base+".")
	return ok && len(suffix) == 26 && strings.Trim(suffix, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") == ""
}

// Ends the record: gone, or where a grant is still to be revoked, naming the grant alone.
func (self *harnessInstallRecord) close(grantStands bool) error {
	for i := len(self.Directories) - 1; 0 <= i; i -= 1 {
		// one that holds anything stays
		if err := os.Remove(self.Directories[i]); err == nil {
			harnessInstallStep(self.Directories[i])
		}
	}
	if self.Gateway == nil || !grantStands {
		return self.remove()
	}
	self.Files, self.State, self.Directories, self.SealedAgent = nil, nil, nil, ""
	return self.write()
}

// Whether the install ended, but for the record's removal: its seal is on disk, and its ownership record says so.
func (self *harnessInstallRecord) ended(ingest *sidecar.SidecarIngestSettings) (bool, error) {
	if len(self.State) == 0 {
		return false, nil
	}
	if state, err := self.State[0].now(ingest); err != nil || state != harnessInstallFileWritten {
		return false, err
	}
	for _, file := range self.State[1:] {
		if name := filepath.Base(file.Path); name != codexOwnershipDomain.recordName() && name != copilotOwnershipDomain.recordName() {
			continue
		}
		content, _, exists, err := harnessReadFile(file.Path, ingest)
		if err != nil {
			return false, err
		}
		ownership := &harnessInstallOwnership{}
		if exists && (json.Unmarshal(content, ownership) != nil || ownership.Installing != nil) {
			return false, nil
		}
	}
	return true, nil
}

// Whether an install stopped before its end, which every writer of the harness's files leaves alone. The caller holds
// the lock, so the record's writer is gone.
func harnessInstallStopped(stateDirectory string, harness string, projectDirectory string, ingest *sidecar.SidecarIngestSettings) (bool, error) {
	record, err := readHarnessInstallRecord(harnessInstallRecordPath(stateDirectory, harness, projectDirectory), ingest)
	if err != nil || record == nil || len(record.Files) == 0 {
		return false, err
	}
	ended, err := record.ended(ingest)
	return !ended && err == nil, err
}

// The installs of the instance that stopped before their end, by harness. One whose record does not read is among them,
// and keeps none of the others from being read.
func UnfinishedHarnessInstalls(stateDirectory string, ingest *sidecar.SidecarIngestSettings) ([]*HarnessUnfinishedInstall, error) {
	directory := filepath.Join(stateDirectory, harnessSealDirectoryName, harnessInstallRecordDirectoryName)
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if _, staged := harnessInstallStageOf(name); staged != "" {
			// stopped while the record itself was written, so before any file
			name = staged
		}
		if strings.HasSuffix(name, ".json") && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	lock, err := lockHarnessInstalls(stateDirectory)
	running := errors.Is(err, sidecar.ErrStorageHeld)
	if err != nil && !running {
		return nil, err
	}
	if !running {
		defer lock.Close()
	}
	unfinished := []*HarnessUnfinishedInstall{}
	for _, name := range names {
		install := &HarnessUnfinishedInstall{Running: running, stateDirectory: stateDirectory, path: filepath.Join(directory, name), ingest: ingest}
		install.Harness, _, _ = strings.Cut(strings.TrimSuffix(name, ".json"), ".")
		record, err := readHarnessInstallRecord(install.path, ingest)
		ended := false
		if err == nil && record != nil {
			ended, err = record.ended(ingest)
		}
		if err == nil && ended {
			if running {
				continue
			}
			if err = record.finish(); err == nil && record.Gateway == nil {
				continue
			}
		}
		if err != nil {
			install.Unreadable = err
			unfinished = append(unfinished, install)
			continue
		}
		if record != nil {
			install.Harness, install.ProjectDirectory, install.Gateway = record.Harness, record.ProjectDirectory, record.Gateway
			for _, file := range record.Files {
				// one that does not read now is not as ur made it; Undo stops at it, and keeps the record
				state, err := file.now(ingest)
				switch {
				case err != nil || state == harnessInstallFileChanged:
					install.Changed = append(install.Changed, file.Path)
				case state == harnessInstallFileWritten && file.Existed:
					install.Restored = append(install.Restored, file.Path)
				case state == harnessInstallFileWritten:
					install.Removed = append(install.Removed, file.Path)
				}
			}
		}
		unfinished = append(unfinished, install)
	}
	return unfinished, nil
}

// Puts back every file that is as ur made it, then ur's own, and forgets the install. grantRevoked says
// that the grant is gone; until it is, the record goes on naming it. A stop in the middle leaves the rest for the next
// call. Of a project whose folder is gone nothing is put back, and the folder is not made again.
func (self *HarnessUnfinishedInstall) Undo(grantRevoked bool) error {
	lock, err := lockHarnessInstalls(self.stateDirectory)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := removeHarnessRecordStages(self.path); err != nil {
		return err
	}
	record, err := readHarnessInstallRecord(self.path, self.ingest)
	if err != nil {
		return err
	}
	if record == nil {
		os.Remove(filepath.Dir(self.path))
		return nil
	}
	if ended, err := record.ended(self.ingest); err != nil {
		return err
	} else if ended {
		if err := record.finish(); err != nil || record.Gateway == nil || !grantRevoked {
			return err
		}
		return record.remove()
	}
	if HarnessProjectGone(record.ProjectDirectory) {
		record.Files, record.Directories = nil, nil
	}
	for i := len(record.Files) - 1; 0 <= i; i -= 1 {
		if _, err := record.Files[i].undo(self.ingest); err != nil {
			return fmt.Errorf("%s: %w", record.Files[i].Path, err)
		}
	}
	// the seal first: without it no stop from here on reads as an install that ended
	for _, file := range record.State {
		if err := file.reset(self.ingest); err != nil {
			return err
		}
	}
	return record.close(!grantRevoked)
}

// Names the grant that an install with the gateway is about to ask the daemon for, on disk before it is made.
func RecordHarnessGatewayGrant(stateDirectory string, gateway *HarnessUnfinishedGateway, ingest *sidecar.SidecarIngestSettings) error {
	lock, err := lockHarnessInstalls(stateDirectory)
	if err != nil {
		return err
	}
	defer lock.Close()
	path := harnessInstallRecordPath(stateDirectory, gateway.Harness, "")
	record, err := openHarnessInstallRecord(path, gateway.Harness, "", ingest)
	if err != nil {
		return err
	}
	if earlier := record.Gateway; earlier != nil {
		if earlier.Network != gateway.Network || earlier.Agent != gateway.Agent {
			// one record names one grant, and a grant nobody names could go on spending
			return harnessConfigError("the gateway grant that a stopped install made for %s may still stand: ur uninstall %s revokes it", earlier.Agent, gateway.Harness)
		}
		// what stood before the first of them is all that uninstall leaves
		return nil
	}
	record.Gateway = gateway
	return record.write()
}

// Forgets the grant: it was revoked, or the install that uses it stands.
func ForgetHarnessGatewayGrant(stateDirectory string, harness string, ingest *sidecar.SidecarIngestSettings) error {
	path := harnessInstallRecordPath(stateDirectory, harness, "")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	lock, err := lockHarnessInstalls(stateDirectory)
	if err != nil {
		return err
	}
	defer lock.Close()
	record, err := readHarnessInstallRecord(path, ingest)
	if err != nil || record == nil || record.Gateway == nil {
		return err
	}
	record.Gateway = nil
	if len(record.Files) == 0 {
		return record.remove()
	}
	return record.write()
}

// Every point of an install or its undoing where a stop leaves something: a test's build stops at each
// (harness_install_record_testhooks_test.go).
func harnessInstallStep(path string) {
	testHookBarrier("harness.install.step", path)
}
