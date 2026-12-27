//go:build !ios_extension && !sidecar_http

// A save the person made on another of their devices, as an agent here
// hears of it (DESIGN-COMPUTE 39.17). The saving device tells its own
// agents (file_open_notice.go). An agent on any other, such as an
// enclave, has the save from the person's vault, where the record of it
// names the repo, the path and the redacted hashes. The repo's own
// history says which version it is.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"math"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// One of the person's saves of a repo's file, made on another device.
type fileDeviceSave struct {
	repoId Id
	path   string
	writer Id
	at     time.Time
	// Of the redacted bytes. before is empty for a file the save made.
	before []byte
	after  []byte
}

// How far an agent has followed the person's saves in their vault.
// Guarded by the agent's stateLock.
type fileDeviceSaves struct {
	followed bool
	from     int
	// Read from the vault while the file's store was away.
	waiting []*fileDeviceSave
}

// The agent's latest access of each repo file, never a plain mention.
func (self *workspaceNames) repoFileActivity() []*protocol.FileLink {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	latest := map[fileIdentity]bool{}
	links := []*protocol.FileLink{}
	for _, turn := range slices.Backward(self.turns) {
		for _, link := range slices.Backward(turn.links) {
			if link.Where != 1 || link.Who != 2 || link.Kind < 2 || link.Kind > 4 || link.Version == 0 {
				continue
			}
			if key, ok := fileLinkIdentity(link); ok && !latest[key] {
				latest[key] = true
				links = append(links, link)
			}
		}
	}
	return links
}

// The saves among a vault's changes that a device other than own made.
func fileDeviceSavesOf(entries []*RecordReadEntry, own Id) []*fileDeviceSave {
	saves := []*fileDeviceSave{}
	for _, entry := range entries {
		if entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric {
			continue
		}
		header := entry.Header.Header
		writer, err := IdFromBytes(header.GetWriterSidecarId())
		if err != nil || writer == own || RecordSource(header.GetSource()) != RecordSourceApprover {
			continue
		}
		change := &protocol.ChangeBody{}
		if proto.Unmarshal(entry.Body, change) != nil {
			continue
		}
		repoId, err := IdFromBytes(change.GetRepoId())
		if err != nil {
			// a file on that device's disk
			continue
		}
		for _, path := range change.GetPaths() {
			if path.GetAttribution() == 4 {
				saves = append(saves, &fileDeviceSave{repoId: repoId, path: path.GetPath(), writer: writer, at: time.UnixMilli(header.GetTimeMillis()),
					before: path.GetBeforeSha256(), after: path.GetAfterSha256()})
			}
		}
	}
	return saves
}

// A version's bytes as this device may repeat them.
type fileDeviceVersion struct {
	redacted []byte
	sha256   []byte
	byAgent  bool
}

// What the agent is told of saves of the one file it has read, nil where
// they changed nothing past that. versions are the file's, newest first.
// The diff is given only where the record proves each step from the
// version the agent read to the saved one a save of the person's, so
// another writer's text never arrives in the person's name.
func fileDeviceNotice(read *protocol.FileLink, saves []*fileDeviceSave, versions []*EvsHistoryVersion, version func(uint64) (*fileDeviceVersion, error), limit int) (*fileAgentNotice, error) {
	saves = slices.SortedStableFunc(slices.Values(saves), func(a, b *fileDeviceSave) int { return a.at.Compare(b.at) })
	for _, row := range versions {
		if row.Version <= read.Version {
			return nil, nil
		}
		last := -1
		for i, save := range saves {
			if save.writer == row.SignerSidecarId {
				last = i
			}
		}
		if row.Removed || last < 0 {
			continue
		}
		saved, err := version(row.Version)
		if err != nil {
			return nil, err
		}
		if saved.byAgent {
			continue
		}
		link := proto.CloneOf(read)
		link.Kind, link.Who, link.AgentId, link.Version, link.Sha256 = 3, 1, nil, row.Version, saved.sha256
		link.Written, link.Start, link.Length = link.Path, 0, 0
		notice := &fileAgentNotice{token: fileVersionToken(link), link: link}
		basis := &fileEditorVersion{}
		held, err := version(read.Version)
		if err == nil {
			sum, proven := sha256.Sum256(held.redacted), sha256.Sum256(saved.redacted)
			reached := sum[:]
			for i, save := range saves {
				if !bytes.Equal(save.before, reached) {
					continue
				}
				if reached = save.after; save.writer == row.SignerSidecarId && bytes.Equal(reached, proven[:]) {
					last = i
				}
			}
			if bytes.Equal(reached, proven[:]) {
				notice.basis, notice.before = proto.CloneOf(read), held.redacted
				basis.link = read
			}
		}
		summary, diff := fileNoticeDiff(read, basis, notice.before, saved.redacted, limit)
		notice.text = fileNoticeText(link, saves[last].at, summary, diff)
		return notice, nil
	}
	return nil, nil
}

// The vault that says what the person saved, on their own device and in
// their agents' enclave alike. An enclave reads it and saves nothing there
// as the person: fileRecorder refuses it.
func (self *SidecarRecord) fileSavesVault() (Id, bool) {
	return recordThreadVault(self.writer.auth(), self.writer.sidecarId)
}

// Files a notice for each repo file this agent has read that the person
// saved elsewhere since. An agent that has read none asks nothing of the
// vault. A vault out of reach answers with what this device holds of it.
func (self *harnessAgent) takeDeviceSaves(ctx context.Context, settings *FileEditorSettings) {
	network, ok := self.harness.network.(*harnessSidecarNetwork)
	names := self.workspaceNames()
	if !ok || network.sidecar == nil || names == nil {
		return
	}
	owner := network.sidecar
	identity := owner.Identity()
	record, err := owner.Record()
	if err != nil || identity == nil {
		return
	}
	vault, ok := record.fileSavesVault()
	if !ok {
		return
	}
	spool, err := owner.Spool()
	if err != nil || spool.Redactor() == nil {
		return
	}
	reader, redactor := record.Reader(), spool.Redactor()
	from, waiting := func() (int, []*fileDeviceSave) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.fileDeviceSaves.followed {
			// what stood before its first request it reads as it is
			_, self.fileDeviceSaves.from = reader.EntriesOfKinds(vault, math.MaxInt, RecordKindChange)
			self.fileDeviceSaves.followed = true
		}
		return self.fileDeviceSaves.from, self.fileDeviceSaves.waiting
	}()
	reads := names.repoFileActivity()
	if len(reads) == 0 {
		return
	}
	syncCtx, cancel := context.WithTimeout(ctx, settings.NoticeSyncTimeout)
	if err := reader.Sync(syncCtx, vault); err != nil {
		self.harness.log.Infof("[harness]the person's saves are read from what this device holds of their vault: %v", err)
	}
	cancel()
	entries, next := reader.EntriesOfKinds(vault, from, RecordKindChange)
	saves := append(slices.Clone(waiting), fileDeviceSavesOf(entries, identity.SidecarId)...)
	left := fileDeviceSavesTold(reads, saves, settings.NoticeWaitingSaveCount, func(read *protocol.FileLink, of []*fileDeviceSave) error {
		notice, err := owner.fileDeviceNotice(ctx, self.id.String(), EvsRepoIdUrl(identity, Id(read.RepoId))+"/"+read.Path, read, of, redactor, settings)
		if err != nil {
			self.harness.log.Infof("[harness]a save on another device is not told: %v", err)
		}
		if notice != nil {
			self.fileDeviceSaved(notice)
		}
		return err
	})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.fileDeviceSaves.from, self.fileDeviceSaves.waiting = next, left
}

// Tells each read of the saves of its file, and answers the saves that wait
// for a store that is away, each once: an agent may have read one path at
// two refs, or as two files. Past limit an older save of a path gives way
// to a newer one of the same device. A notice then gives no diff, since the
// saves no longer reach from the version read to the saved one.
func fileDeviceSavesTold(reads []*protocol.FileLink, saves []*fileDeviceSave, limit int, tell func(read *protocol.FileLink, of []*fileDeviceSave) error) []*fileDeviceSave {
	away := map[*fileDeviceSave]bool{}
	for _, read := range reads {
		repoId := Id(read.RepoId)
		of := slices.DeleteFunc(slices.Clone(saves), func(save *fileDeviceSave) bool { return save.repoId != repoId || save.path != read.Path })
		if len(of) != 0 && fileEvsEditError(tell(read, of)) == ErrFileHostAway {
			for _, save := range of {
				away[save] = true
			}
		}
	}
	left := slices.DeleteFunc(slices.Clone(saves), func(save *fileDeviceSave) bool { return !away[save] })
	if len(left) <= limit {
		return left
	}
	// the vault's streams come in any order
	slices.SortStableFunc(left, func(a, b *fileDeviceSave) int { return a.at.Compare(b.at) })
	type source struct {
		repoId Id
		path   string
		writer Id
	}
	newest := map[source]*fileDeviceSave{}
	for _, save := range left {
		newest[source{repoId: save.repoId, path: save.path, writer: save.writer}] = save
	}
	past := len(left) - limit
	return slices.DeleteFunc(left, func(save *fileDeviceSave) bool {
		if past <= 0 || newest[source{repoId: save.repoId, path: save.path, writer: save.writer}] == save {
			return false
		}
		past -= 1
		return true
	})
}

// Installs a notice unless the agent was or will be told of a version as
// new. A save made on this device has its own notice.
func (self *harnessAgent) fileDeviceSaved(notice *fileAgentNotice) {
	key, ok := fileLinkIdentity(notice.link)
	if !ok {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if held := self.fileNotices[key]; held != nil && notice.link.Version <= held.link.Version {
		return
	}
	if self.fileNotices == nil {
		self.fileNotices = map[fileIdentity]*fileAgentNotice{}
	}
	self.fileNotices[key] = notice
}

// Reads what saves made of the file named name, as the agent may.
func (self *Sidecar) fileDeviceNotice(ctx context.Context, agentId, name string, read *protocol.FileLink, saves []*fileDeviceSave, redactor *Redactor, settings *FileEditorSettings) (*fileAgentNotice, error) {
	found, err := self.fileTarget(agentId, name, settings)
	if err != nil {
		return nil, err
	}
	target, ok := found.(*fileEvsTarget)
	if !ok {
		return nil, errHarnessDesignNotAllowed
	}
	repo, relative, err := target.authorize(ctx, name, false)
	if err != nil {
		return nil, err
	}
	history, err := repo.History(ctx, &EvsReadArgs{RefName: target.refName(), Path: relative, Fresh: true, VersionCount: settings.NoticeVersionCount})
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(history.RefId.Bytes(), read.RefId) {
		// the agent read a branch, which no change names
		return nil, nil
	}
	notice, err := fileDeviceNotice(read, saves, history.Versions, func(version uint64) (*fileDeviceVersion, error) {
		out := &fileBoundedContent{limit: settings.ReadByteCount}
		info, err := repo.ReadVersion(ctx, &EvsReadArgs{RefName: target.refName(), Path: relative, Version: version, MaxByteCount: int64(settings.ReadByteCount), NoWait: true, Provenance: true}, out)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(out.buffer.Bytes())
		redacted, _ := redactor.Redact(self.fileEditorSettings().projected(relative, out.buffer.Bytes()))
		return &fileDeviceVersion{redacted: redacted, sha256: sum[:], byAgent: info.Provenance != nil && (info.Provenance.AgentId != nil || info.Provenance.Refused)}, nil
	}, settings.NoticeByteCount)
	if notice != nil {
		notice.owner, notice.path = self, name
	}
	return notice, err
}
