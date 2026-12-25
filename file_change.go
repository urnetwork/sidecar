//go:build !ios_extension && !sidecar_http

// Who last changed a file and on which device, by name, for the person's own cards and editor (DESIGN-THIRD-PASS.md
// entry 5; §39.8, §39.17). It is said only where it is known:
//
//	a repo   the device whose key signed the version, and whose device that is. For the person's own, the record says
//	         whether an agent of theirs wrote it. A Go app of theirs signs for itself, and reads as an agent does: by
//	         its name, on the device that runs it
//	a disk   the record alone: a write of an agent's or the person's own at the file's time or with its contents. What
//	         another program changed has no name
//	remote   as the host says, whose record it is
//
// An id is never shown: without a name nothing is said. Nothing of it is logged.

package sidecar

import (
	"bytes"
	"context"
	"path"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Who changed a file.
const (
	FileChangedByYou    = "you"
	FileChangedByAgent  = "agent"
	FileChangedByPerson = "person"
)

// The zero value is not known.
type fileChange struct {
	// A FileChangedBy constant, or empty.
	by string
	// The agent's or the other person's name, empty for the person.
	writer string
	// The device's name, empty for this one and where it is not known.
	device string
}

// One recorded write of a file, by an agent of the person's or by the person.
type fileWrite struct {
	person  bool
	runId   Id
	millis  int64
	version uint64
	// The content's SHA-256, empty where the record has none.
	sum []byte
}

// A file as a run's change names it: in a repo, or on a device for the zero repo.
type fileWritePath struct {
	repoId   Id
	deviceId Id
	path     string
}

// The record's writes at one revision. Immutable once built.
type fileWrites struct {
	logId    Id
	revision uint64
	read     time.Time
	files    map[fileIdentity][]*fileWrite
	paths    map[fileWritePath][]*fileWrite
	// Whose run it is, by name.
	agents map[Id]string
}

// Knows of no write yet.
func newFileWrites() *fileWrites {
	return &fileWrites{files: map[fileIdentity][]*fileWrite{}, paths: map[fileWritePath][]*fileWrite{}, agents: map[Id]string{}}
}

// The names and the writes that say who changed a file, as they stand now.
type fileChanges struct {
	deviceId Id
	memberId Id
	devices  map[Id]string
	members  map[Id]string
	state    *ConfigState
	// nil where the record can't be read, or wasn't yet
	writes *fileWrites
	// a file changed after this may have a write that writes lacks
	until  time.Time
	window time.Duration
	// the person's Go app that a tag stands for, nil where it isn't known; nil itself where nothing is
	goApp func(tagId Id) *goAppWriter
}

// A harness as a person knows it, empty for a name that is none.
func fileHarnessName(harness string) string {
	if name := attachedDisplayName(harness); name != "" {
		return name
	}
	if harness == HarnessRunHarnessName {
		return ""
	}
	return mailCleanLine(harness, 64)
}

// Takes what one entry says of files, or of whose run it is.
func (self *fileWrites) add(kind RecordKind, header *protocol.RecordHeader, body []byte) {
	runId, _ := IdFromBytes(header.GetRunId())
	deviceId, _ := IdFromBytes(header.GetWriterSidecarId())
	links := func(links []*protocol.FileLink) {
		for _, link := range links {
			if key, ok := fileLinkIdentity(link); ok && 3 <= link.GetKind() && link.GetKind() <= 5 {
				self.files[key] = append(self.files[key], &fileWrite{person: link.GetWho() == 1, runId: runId, millis: header.GetTimeMillis(), version: link.GetVersion(), sum: link.GetSha256()})
			}
		}
	}
	switch kind {
	case RecordKindToolCall:
		call := &protocol.ToolCallBody{}
		if proto.Unmarshal(body, call) == nil {
			links(call.GetLinks())
		}
	case RecordKindSessionEntry:
		node := &protocol.SessionEntryBody{}
		if proto.Unmarshal(body, node) == nil {
			links(node.GetLinks())
		}
	case RecordKindTranscript:
		lines := &protocol.TranscriptBody{}
		if proto.Unmarshal(body, lines) == nil {
			links(lines.GetLinks())
		}
	case RecordKindChange:
		change := &protocol.ChangeBody{}
		if proto.Unmarshal(body, change) != nil {
			return
		}
		repoId, _ := IdFromBytes(change.GetRepoId())
		for _, changed := range change.GetPaths() {
			// 1 an edit and 2 a shell are the run's, 4 is the person's. Whose a foreign one is, nobody knows
			if attribution := changed.GetAttribution(); attribution != 1 && attribution != 2 && attribution != 4 {
				continue
			}
			key := fileWritePath{repoId: repoId, path: changed.GetPath()}
			if repoId == (Id{}) {
				key.deviceId = deviceId
			}
			self.paths[key] = append(self.paths[key], &fileWrite{person: changed.GetAttribution() == 4, runId: runId, millis: header.GetTimeMillis(), sum: changed.GetAfterSha256()})
		}
	case RecordKindContext:
		run := &protocol.ContextBody{}
		if proto.Unmarshal(body, run) != nil || runId == (Id{}) {
			return
		}
		name := run.GetAgentLabel()
		if name == "" {
			name = fileHarnessName(run.GetHarness())
		}
		if name != "" {
			self.agents[runId] = name
		}
	}
}

// The writes of the person's record, and until when it has them all. With read it is read again once it has moved on
// and a file of changed may be in what is new; without, what was read before is taken.
func (self *Sidecar) fileWrites(ctx context.Context, changed time.Time, read bool) (*fileWrites, time.Time) {
	settings := DefaultFileFindSettings()
	view := self.fileRecordView(ctx)
	if view == nil {
		return nil, time.Time{}
	}
	editors, now := self.editors(), self.clock.Now()
	editors.stateLock.Lock()
	held := editors.writes
	editors.stateLock.Unlock()
	if held != nil && held.logId == view.logId {
		until := held.read.Add(-settings.ChangeWindow)
		switch {
		case held.revision == view.revision:
			return held, now.Add(settings.ChangeWindow)
		case !read || now.Sub(held.read) < settings.TypedNamesTimeout && changed.Before(until):
			return held, until
		}
	}
	if !read {
		return nil, time.Time{}
	}
	writes := newFileWrites()
	writes.logId, writes.revision, writes.read = view.logId, view.revision, now
	if !view.visit(ctx, func(entry *RecordReadEntry, body []byte) {
		if !slices.ContainsFunc(entry.Copies, func(copy *RecordEntryCopy) bool { return view.visible(entry.Kind(), copy) }) {
			return
		}
		writes.add(entry.Kind(), entry.Header.Header, body)
	}, RecordKindSessionEntry, RecordKindToolCall, RecordKindTranscript, RecordKindChange, RecordKindContext) {
		return nil, time.Time{}
	}
	editors.stateLock.Lock()
	editors.writes = writes
	editors.stateLock.Unlock()
	return writes, now.Add(settings.ChangeWindow)
}

// What says who changed files, for one answer to the person. newest is the last change it is asked about, and read
// whether the record may be read for it.
func (self *Sidecar) fileChanges(ctx context.Context, newest time.Time, read bool) *fileChanges {
	identity := self.currentIdentity()
	if identity == nil {
		return &fileChanges{}
	}
	changes := &fileChanges{deviceId: identity.SidecarId, devices: self.deviceNames(), members: self.computeConfigMemberEmails(), window: DefaultFileFindSettings().ChangeWindow}
	changes.writes, changes.until = self.fileWrites(ctx, newest, read)
	changes.state, _, _ = self.computeConfigHead()
	if changes.state != nil {
		if own := changes.state.Sidecar(changes.deviceId); own != nil && len(own.TagIds) == 0 {
			changes.memberId = own.MemberId
		}
	}
	changes.goApp = func(tagId Id) *goAppWriter { return self.fileGoApp(ctx, changes.memberId, tagId, read) }
	return changes
}

// The person's Go app behind a tag. What the vault said once is kept, since a tag never stands for another; read is
// whether the vault may be read for one that isn't.
func (self *Sidecar) fileGoApp(ctx context.Context, memberId Id, tagId Id, read bool) *goAppWriter {
	editors := self.editors()
	editors.stateLock.Lock()
	writer := editors.goApps[tagId]
	editors.stateLock.Unlock()
	if writer != nil || !read || memberId == (Id{}) {
		return writer
	}
	store := &goAppVault{sidecar: self, maxByteCount: DefaultGoAppSettings().StoreByteCount}
	writer, err := loadGoAppWriter(ctx, store, memberId, tagId)
	if err != nil || writer == nil {
		return nil
	}
	editors.stateLock.Lock()
	defer editors.stateLock.Unlock()
	if editors.goApps == nil {
		editors.goApps = map[Id]*goAppWriter{}
	}
	editors.goApps[tagId] = writer
	return writer
}

// The device's name as a card shows it, none for this device.
func (self *fileChanges) device(deviceId Id) string {
	if deviceId == self.deviceId {
		return ""
	}
	return self.devices[deviceId]
}

// The recorded write that made a file as it is: of its very contents or version, else the nearest in time.
func (self *fileChanges) write(key fileIdentity, named fileWritePath, version uint64, sum []byte, changedSeconds int64) *fileWrite {
	if self.writes == nil {
		return nil
	}
	var nearest *fileWrite
	var distance time.Duration
	for _, writes := range [][]*fileWrite{self.writes.files[key], self.writes.paths[named]} {
		for _, write := range writes {
			away := time.UnixMilli(write.millis).Sub(time.Unix(changedSeconds, 0)).Abs()
			switch {
			case version != 0 && write.version != 0:
				if write.version != version {
					continue
				}
				away = 0
			case 0 < len(sum) && bytes.Equal(write.sum, sum):
				away = 0
			case self.window < away:
				continue
			}
			if nearest == nil || away < distance || away == distance && nearest.millis < write.millis {
				nearest, distance = write, away
			}
		}
	}
	return nearest
}

// A write as a card names it. Where the agent has no name here, only the device is known.
func (self *fileChanges) by(write *fileWrite, device string) fileChange {
	if write.person {
		return fileChange{by: FileChangedByYou, device: device}
	}
	if name := self.writes.agents[write.runId]; name != "" {
		return fileChange{by: FileChangedByAgent, writer: name, device: device}
	}
	return fileChange{}
}

// Who made the version of a repo's file that signerId signed.
func (self *fileChanges) repo(repoId Id, refId Id, fileId Id, relative string, signerId Id, version uint64, changedSeconds int64) fileChange {
	if self.state == nil || signerId == (Id{}) {
		return fileChange{}
	}
	signer := self.state.Sidecar(signerId)
	if signer == nil {
		return fileChange{}
	}
	if self.state.GoAppAdmitted(signerId) {
		if self.goApp != nil && len(signer.TagIds) == 1 {
			if writer := self.goApp(signer.TagIds[0]); writer != nil && writer.Name != "" {
				return fileChange{by: FileChangedByAgent, writer: mailCleanLine(writer.Name, 256), device: self.device(writer.DeviceId)}
			}
		}
		return fileChange{}
	}
	device := self.device(signerId)
	enclave, isEnclave := ConfigRowEnclaveAdmission(signer.Row)
	memberId := signer.MemberId
	if isEnclave {
		memberId = enclave.MemberId
	}
	switch {
	case memberId == (Id{}):
		return fileChange{}
	case memberId != self.memberId:
		if name := self.members[memberId]; name != "" {
			return fileChange{by: FileChangedByPerson, writer: name, device: device}
		}
		return fileChange{}
	}
	key := fileIdentity{scope: fileScope{where: 1, repoId: repoId, refId: refId}, id: fileId}
	if write := self.write(key, fileWritePath{repoId: repoId, path: relative}, version, nil, changedSeconds); write != nil {
		return self.by(write, device)
	}
	if isEnclave || self.writes == nil || self.until.Before(time.Unix(changedSeconds, 0)) {
		// nobody sits at an enclave, so another program of it did; and an agent's write may not be read yet
		return fileChange{}
	}
	return fileChange{by: FileChangedByYou, device: device}
}

// Who made a file on deviceId's disk or in an agent's working copy there what it is.
func (self *fileChanges) disk(key fileIdentity, relative string, sum []byte, changedSeconds int64) fileChange {
	write := self.write(key, fileWritePath{deviceId: key.scope.deviceId, path: relative}, 0, sum, changedSeconds)
	if write == nil {
		return fileChange{}
	}
	return self.by(write, self.device(key.scope.deviceId))
}

// Says who made a version that the person is about to be shown. A remote host's version says it already.
func (self *Sidecar) nameFileChange(ctx context.Context, version *fileEditorVersion) {
	if version == nil || version.named || version.link == nil {
		return
	}
	version.named = true
	key, ok := fileLinkIdentity(version.link)
	if !ok {
		return
	}
	changes := self.fileChanges(ctx, time.Unix(version.changedSeconds, 0), true)
	if key.scope.where == 1 {
		version.change = changes.repo(key.scope.repoId, key.scope.refId, key.id, version.link.GetPath(), version.signerId, version.link.GetVersion(), version.changedSeconds)
	} else {
		version.change = changes.disk(key, version.link.GetPath(), version.link.GetSha256(), version.changedSeconds)
	}
}

// A host's own word for who changed its file, untrusted. Anything but the three is not known.
func fileChangeOfHost(by string, writer string, device string) fileChange {
	change := fileChange{by: by, writer: mailCleanLine(writer, 256), device: mailCleanLine(device, 256)}
	switch {
	case by == FileChangedByYou:
		change.writer = ""
	case (by == FileChangedByAgent || by == FileChangedByPerson) && change.writer != "":
	default:
		return fileChange{}
	}
	return change
}

// The names a person's typing goes over, as one read of the repos and folders gave them. Immutable once built.
type fileTypedNames struct {
	deviceId   Id
	read       time.Time
	candidates []*fileCandidate
}

// The files and folders that a typed name may mean, read once for a while.
func (self *Sidecar) fileTypedNames(ctx context.Context) (*fileTypedNames, error) {
	identity := self.Identity()
	if identity == nil {
		return nil, errHarnessDesignNotAllowed
	}
	editors, now := self.editors(), self.clock.Now()
	editors.stateLock.Lock()
	held := editors.typed
	editors.stateLock.Unlock()
	if held != nil && held.deviceId == identity.SidecarId && now.Sub(held.read) < DefaultFileFindSettings().TypedNamesTimeout {
		return held, nil
	}
	// the holder is asked once for all that is typed; whether the person may read a name is asked at every letter
	candidates, _, err := fileRepoCandidates(ctx, FileFindArgs{}, harnessFindRepos(context.WithoutCancel(ctx), &harnessSidecarNetwork{sidecar: self}, self.clock))
	if err != nil {
		return nil, err
	}
	folders, _, err := self.folderCandidates(ctx, FileFindArgs{})
	if err != nil {
		return nil, err
	}
	held = &fileTypedNames{deviceId: identity.SidecarId, read: now, candidates: append(candidates, folders...)}
	editors.stateLock.Lock()
	editors.typed = held
	editors.stateLock.Unlock()
	return held, nil
}

// The first cards for what is typed so far, by names alone. No file, session or mail is opened for them: the whole
// answer comes once the typing rests.
func (self *Sidecar) fileTypedCards(ctx context.Context, query string, settings *FileEditorSettings) (*FileCardResult, error) {
	held, err := self.fileTypedNames(ctx)
	if err != nil {
		return nil, err
	}
	matcher, err := (&harnessSidecarNetwork{sidecar: self}).SecretMatcher()
	if err != nil {
		return nil, err
	}
	found, err := findFileNames(ctx, FileFindArgs{Query: query, Limit: 2 * settings.CardCount}, DefaultFileFindSettings(), self.clock.Now(), held.candidates, nil, false)
	if err != nil {
		return nil, err
	}
	// who changed them, as far as the last whole answer read it
	changes := self.fileChanges(ctx, self.clock.Now(), false)
	result := &FileCardResult{Cards: []*FileCard{}, More: found.Remaining}
	for _, match := range found.Files {
		candidate := match.candidate
		if match.Kind != "file" || candidate == nil || matcher([]byte(match.Path)) {
			continue
		}
		if candidate.repo != nil && (!candidate.repo.Allow("") || !candidate.repo.Allow(candidate.relative)) {
			continue
		}
		if settings.CardCount <= len(result.Cards) {
			result.More++
			continue
		}
		file := candidate.file
		card := &FileCard{Name: path.Base(match.Path), Path: match.Path, Location: "This device", Why: match.Why, Size: file.Size, ChangedSeconds: file.ChangedSeconds}
		var change fileChange
		if candidate.repo != nil {
			card.Location = strings.TrimSuffix(match.Path, "/"+candidate.relative)
			change = changes.repo(candidate.scope.repoId, candidate.scope.refId, file.FileId, candidate.relative, file.WriterId, file.Version, file.ChangedSeconds)
			if candidate.repo.Remote.RefMode == "git" {
				card.ReadOnly = "Read only"
			}
		} else {
			change = changes.disk(fileIdentity{scope: candidate.scope, id: file.FileId}, candidate.relative, candidate.digest, file.ChangedSeconds)
		}
		if uint64(settings.ReadByteCount) < file.Size {
			card.ReadOnly = "Can't be edited here yet"
		}
		card.setChange(change)
		result.Cards = append(result.Cards, card)
	}
	return result, ctx.Err()
}
