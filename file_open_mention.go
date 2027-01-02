//go:build !ios_extension && !sidecar_http

// A tap on a mention (§39.9). A link holds a file's id, so its card shows the file where it is now, under the reader's
// own access check. A file removed since keeps its links: its card says when it was deleted and shows its last version
// where EVS keeps one, and nothing here opens an editor on it.
package sidecar

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What a viewer shows for a file it may not read. The path stays out of it, unless the text beside it has it.
const fileMentionClosed = "a file you can't open"

// One link of a run's node, as a viewer draws it on the node's own text. It names no path the text does not show.
type FileMention struct {
	// The run that holds the node, which for a continued or forked run can be the one it goes on from.
	Run  string `json:"run"`
	Node string `json:"node"`
	// The link's place among the node's.
	Link int `json:"link"`
	// mention, read, wrote, created, moved, deleted, opened or exported.
	Kind string `json:"kind"`
	// person, agent or harness.
	Who string `json:"who"`
	// The span in the node's visible text. A tool call's link has none.
	Start   uint64 `json:"start,omitempty"`
	Length  uint32 `json:"length,omitempty"`
	Written string `json:"written,omitempty"`
}

// A link's kind in words, by its number in the record's format.
var fileLinkKinds = []string{"", "mention", "read", "wrote", "created", "moved", "deleted", "opened", "exported"}

// Whose link it is, by its number in the record's format.
var fileLinkAuthors = []string{"", "person", "agent", "harness"}

// The person's own vault as a viewer of its runs reads it.
type fileMentionReader struct {
	vault      Id
	reader     *SessionReader
	projection *memberHistoryView
}

// Refuses a device whose vault does not stand.
func (self *Sidecar) fileMentionReader() (*fileMentionReader, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	reader := record.SessionReader()
	vault, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	projection := self.historyView(record, vault, protocol.RepoKind_REPO_KIND_VAULT)
	if !projection.valid() {
		return nil, errHarnessDesignNotAllowed
	}
	return &fileMentionReader{vault: vault, reader: reader, projection: projection}, nil
}

// One run with every body this device can fetch, without what nobody checked: a link of that opens nothing.
func (self *fileMentionReader) open(ctx context.Context, run string) (*SessionRunView, error) {
	runId, err := ParseId(run)
	if err != nil || runId == (Id{}) {
		return nil, errHarnessDesignNotAllowed
	}
	return self.reader.OpenChecked(ctx, self.vault, runId)
}

// A node beside the run that holds it.
type fileMentionNode struct {
	runId Id
	node  *SessionReadNode
}

// The nodes a run shows: first those of the runs it goes on from, each up to the node it was left at, then its own.
// open reads another run of the same vault.
func fileMentionNodes(view *SessionRunView, open func(runId Id) (*SessionRunView, error)) ([]*fileMentionNode, error) {
	nodes := []*fileMentionNode{}
	seen := map[Id]bool{view.RunId: true}
	parentRun, parentNode := Id{}, Id{}
	for _, node := range view.Nodes {
		nodes = append(nodes, &fileMentionNode{runId: view.RunId, node: node})
		if node.Body != nil && len(node.Body.ParentRunId) != 0 {
			parentRun, parentNode = recordIdOf(node.Body.ParentRunId), recordIdOf(node.Body.ParentNodeId)
		}
	}
	for parentRun != (Id{}) && !seen[parentRun] {
		seen[parentRun] = true
		parent, err := open(parentRun)
		if err != nil {
			return nil, err
		}
		path := []*fileMentionNode{}
		at := parentNode
		parentRun = Id{}
		for range parent.Nodes {
			node, ok := parent.Node(at)
			if !ok {
				break
			}
			path = append(path, &fileMentionNode{runId: parent.RunId, node: node})
			if len(node.Body.ParentRunId) != 0 {
				parentRun, parentNode = recordIdOf(node.Body.ParentRunId), recordIdOf(node.Body.ParentNodeId)
				break
			}
			at = recordIdOf(node.Body.ParentNodeId)
		}
		slices.Reverse(path)
		nodes = append(path, nodes...)
	}
	return nodes, nil
}

// The links a reader of the node may see. What a redaction removed since is gone from them.
func fileMentionLinks(node *SessionReadNode, projection *memberHistoryView) ([]*protocol.FileLink, error) {
	if node == nil || node.Body == nil || node.Invalid != nil || node.State != RecordEntryLive {
		return nil, nil
	}
	held, err := proto.Marshal(node.Body)
	if err != nil {
		return nil, err
	}
	if held, err = projection.body(RecordKindSessionEntry, held); err != nil {
		return nil, err
	}
	var body protocol.SessionEntryBody
	if err := proto.Unmarshal(held, &body); err != nil {
		return nil, err
	}
	return body.Links, nil
}

// Every link of the nodes a run shows, in their order.
func (self *Sidecar) FileMentions(ctx context.Context, run string) ([]*FileMention, error) {
	reader, err := self.fileMentionReader()
	if err != nil {
		return nil, err
	}
	view, err := reader.open(ctx, run)
	if err != nil {
		return nil, err
	}
	nodes, err := fileMentionNodes(view, func(runId Id) (*SessionRunView, error) {
		return reader.reader.OpenChecked(ctx, reader.vault, runId)
	})
	if err != nil {
		return nil, err
	}
	mentions := []*FileMention{}
	for _, held := range nodes {
		nodeId, ok := held.node.NodeId()
		if !ok {
			continue
		}
		links, err := fileMentionLinks(held.node, reader.projection)
		if err != nil {
			return nil, err
		}
		for at, link := range links {
			if int(link.GetKind()) >= len(fileLinkKinds) || int(link.GetWho()) >= len(fileLinkAuthors) {
				continue
			}
			mention := &FileMention{Run: held.runId.String(), Node: nodeId.String(), Link: at, Kind: fileLinkKinds[link.GetKind()],
				Who: fileLinkAuthors[link.GetWho()], Start: link.GetStart(), Length: link.GetLength()}
			if link.GetLength() != 0 {
				mention.Written = link.GetWritten()
			}
			mentions = append(mentions, mention)
		}
	}
	return mentions, ctx.Err()
}

// The card behind a tap. The link says which file. Where it is and whether it can be read are asked now.
func (self *Sidecar) fileMentionCard(ctx context.Context, args FileOpenArgs) (*FileCard, error) {
	reader, err := self.fileMentionReader()
	if err != nil {
		return nil, err
	}
	view, err := reader.open(ctx, args.Run)
	if err != nil {
		return nil, err
	}
	nodeId, err := ParseId(args.Node)
	if err != nil {
		return nil, errHarnessDesignNotAllowed
	}
	node, _ := view.Node(nodeId)
	links, err := fileMentionLinks(node, reader.projection)
	if err != nil {
		return nil, err
	}
	if args.Link < 0 || len(links) <= args.Link {
		return nil, errHarnessDesignNotAllowed
	}
	link := links[args.Link]
	key, ok := fileLinkIdentity(link)
	if !ok {
		return nil, errHarnessDesignNotAllowed
	}
	settings := self.fileEditorSettings()
	var card *FileCard
	switch key.scope.where {
	case 1:
		card, err = self.fileRepoMention(ctx, key, link, settings)
	case 3:
		card, err = self.fileFolderMention(ctx, key, link, settings)
	default:
		card, err = self.fileWorkspaceMention(ctx, key, link, settings)
	}
	if err != nil && !errors.Is(err, errHarnessDesignNotAllowed) {
		return nil, err
	}
	if card == nil {
		card = &FileCard{ReadOnly: fileMentionClosed}
		if link.GetLength() != 0 {
			card.Name = path.Base(link.GetWritten())
		}
	}
	return card, ctx.Err()
}

// The line that says the file was called something else where the link was made.
func fileMovedWhy(link *protocol.FileLink, name string) string {
	if link.GetPath() == name || link.GetPath() == "" {
		return ""
	}
	return "renamed from " + link.GetPath()
}

// A file in the workspace of one of this device's live sessions.
func (self *Sidecar) fileWorkspaceMention(ctx context.Context, key fileIdentity, link *protocol.FileLink, settings *FileEditorSettings) (*FileCard, error) {
	harness, err := self.Harness()
	if err != nil || harness == nil {
		return nil, errHarnessDesignNotAllowed
	}
	harness.stateLock.Lock()
	agents := make([]*harnessAgent, 0, len(harness.agents))
	for _, agent := range harness.agents {
		agents = append(agents, agent)
	}
	harness.stateLock.Unlock()
	for _, agent := range agents {
		names := agent.workspaceNames()
		if names == nil {
			continue
		}
		snapshot := names.snapshot()
		if snapshot.where() != key.scope.where || snapshot.deviceId != key.scope.deviceId {
			continue
		}
		for name, row := range snapshot.paths {
			if row.file.FileId == key.id && row.file.Kind == "file" {
				return self.fileCard(ctx, agent.id.String(), name, fileMovedWhy(link, name), settings)
			}
		}
		if removed := removedFileSeconds(snapshot.turns, key); removed != 0 {
			return self.fileRemovedCard(link, link.GetPath(), agent.cardName(), removed), nil
		}
	}
	return nil, errHarnessDesignNotAllowed
}

// When a session says it deleted the file, 0 where none does.
func removedFileSeconds(turns []*fileTurn, key fileIdentity) int64 {
	for _, turn := range slices.Backward(turns) {
		for _, link := range slices.Backward(turn.links) {
			if held, ok := fileLinkIdentity(link); ok && held == key && link.Kind == 6 {
				return turn.seconds
			}
		}
	}
	return 0
}

// A file in one of the folders this device watches.
func (self *Sidecar) fileFolderMention(ctx context.Context, key fileIdentity, link *protocol.FileLink, settings *FileEditorSettings) (*FileCard, error) {
	identity := self.Identity()
	if identity == nil || identity.SidecarId != key.scope.deviceId {
		return nil, errHarnessDesignNotAllowed
	}
	for _, folder := range self.folderSet().held(identity.SidecarId) {
		if ready, _ := folder.coverage(); !ready {
			continue
		}
		for name, row := range folder.names.snapshot().paths {
			if row.file.FileId == key.id && row.file.Kind == "file" {
				return self.fileCard(ctx, "", folder.root+"/"+name, fileMovedWhy(link, name), settings)
			}
		}
	}
	return nil, errHarnessDesignNotAllowed
}

// The card of a file that is no more. It has no preview unless its repo keeps the version.
func (self *Sidecar) fileRemovedCard(link *protocol.FileLink, name, location string, seconds int64) *FileCard {
	day := fileDay(seconds, self.fileNow())
	return &FileCard{Name: path.Base(link.GetPath()), Path: name, Location: location, DeletedSeconds: seconds,
		Why: "Deleted " + day, ReadOnly: "Deleted " + day}
}

// A file in a repo, by the ref's own names. A removed one is read from its path's history.
func (self *Sidecar) fileRepoMention(ctx context.Context, key fileIdentity, link *protocol.FileLink, settings *FileEditorSettings) (*FileCard, error) {
	network := &harnessSidecarNetwork{sidecar: self}
	remote, ok := network.EvsRepoRemotes(map[Id]protocol.RepoKind{key.scope.repoId: protocol.RepoKind_REPO_KIND_GENERAL})[key.scope.repoId]
	if !ok || remote.Url == "" || network.RepoKind(key.scope.repoId) != protocol.RepoKind_REPO_KIND_GENERAL {
		return nil, errHarnessDesignNotAllowed
	}
	prefix := remote.Url
	if written := link.GetWritten(); isEvsPlaceText(written) {
		if place, err := harnessPlacesOf(ctx, network, self.clock.Now()).Place("", written); err == nil && place.RepoId == key.scope.repoId && place.Ref != "" {
			prefix += "@" + place.Ref
		}
	}
	opened, err := self.fileTarget("", prefix+"/"+link.GetPath(), settings)
	if err != nil {
		return nil, errHarnessDesignNotAllowed
	}
	target, ok := opened.(*fileEvsTarget)
	if !ok || target.repoId != key.scope.repoId {
		return nil, errHarnessDesignNotAllowed
	}
	repo, _, err := target.authorize(ctx, prefix+"/"+link.GetPath(), false)
	if err != nil {
		return nil, err
	}
	names, err := repo.FileNames(ctx, target.refName(), target.git)
	if err != nil {
		return nil, fileEvsEditError(err)
	}
	if names.RefId != key.scope.refId {
		return nil, errHarnessDesignNotAllowed
	}
	for _, file := range names.Files {
		if file.FileId == key.id && file.Kind == "file" {
			return self.fileCard(ctx, "", prefix+"/"+file.Path, fileMovedWhy(link, file.Path), settings)
		}
	}
	if names.Coverage != "" {
		return nil, ErrFileHostAway
	}
	if names.mayHaveMoved(key.id, link.GetPath()) {
		return nil, ErrFileNamesIndexing
	}
	return self.fileRemovedMention(ctx, repo, target, link, settings)
}

// Of a path's versions, newest first, the removal that ended the life the link is of and the last version before it.
// A link with no version takes the latest removal. Nil where the path never lost that file.
func fileRemovedVersions(versions []*EvsHistoryVersion, linked uint64) (*EvsHistoryVersion, *EvsHistoryVersion) {
	var removed, last *EvsHistoryVersion
	for _, version := range versions {
		switch {
		case version.Ignored:
		case version.Removed:
			removed, last = version, nil
		case last == nil:
			last = version
		}
		if last != nil && (version.Version == linked || linked == 0 && removed != nil) {
			break
		}
	}
	return removed, last
}

// The card of a file its repo has no more, with the version its removal ended.
func (self *Sidecar) fileRemovedMention(ctx context.Context, repo *EvsRepo, target *fileEvsTarget, link *protocol.FileLink, settings *FileEditorSettings) (*FileCard, error) {
	name := target.remote + "/" + link.GetPath()
	history, err := repo.History(ctx, &EvsReadArgs{RefName: target.refName(), Path: link.GetPath(), Fresh: true})
	if err != nil {
		return nil, fileEvsEditError(err)
	}
	removed, last := fileRemovedVersions(history.Versions, link.GetVersion())
	if removed == nil {
		// The file moved before it was removed, or its path is another file's now. Neither is this file's end.
		return nil, errHarnessDesignNotAllowed
	}
	card := self.fileRemovedCard(link, name, target.remote, removed.Time.Unix())
	if last == nil {
		return card, nil
	}
	card.Version, card.ChangedSeconds = last.Version, last.Time.Unix()
	if key, ok := fileLinkIdentity(link); ok {
		card.setChange(self.fileChanges(ctx, last.Time, true).repo(key.scope.repoId, key.scope.refId, key.id, link.GetPath(), last.SignerSidecarId, last.Version, last.Time.Unix()))
	}
	out := &fileBoundedContent{limit: settings.ReadByteCount}
	info, err := repo.ReadVersion(ctx, &EvsReadArgs{RefName: target.refName(), Path: link.GetPath(), Version: last.Version, MaxByteCount: int64(settings.ReadByteCount), NoWait: true}, out)
	if err != nil {
		// A repo need not keep a removed file's content. The card still says when it went.
		return card, nil
	}
	card.Size = info.Size
	card.Preview = settings.preview(name, out.buffer.Bytes())
	if _, _, err := target.authorize(ctx, name, false); err != nil {
		return nil, err
	}
	return card, nil
}

// Whether the caller names one thing to show: a path, words or a tapped mention.
func (self *FileOpenArgs) SelectsCard() bool {
	count := 0
	for _, value := range []string{self.Path, strings.TrimSpace(self.Query), self.Node} {
		if value != "" {
			count++
		}
	}
	return count == 1 && (self.Node == "") == (self.Run == "")
}
