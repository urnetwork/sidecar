//go:build !ios_extension && !sidecar_http

// The session a person opened a file from (§39.13, §39.17). It names the run that holds the open and the save, and the
// reach of a relative path and of words: the session's workspace, then the repos and folders its person reads. It adds
// no authority, since each file found is opened by its own target, which checks the person again.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether a name carries its own place, a repo's or this device's, and so means the same in every session.
func fileNameRooted(name string) bool {
	return strings.HasPrefix(name, "ur://") || strings.HasPrefix(name, "/") || 2 < len(name) && name[1] == ':' && name[2] == '/'
}

// The live agent in whose session the person acts, nil where they act in none or it ended since.
func (self *Sidecar) fileSessionAgent(agentId string) *harnessAgent {
	id, err := ParseId(agentId)
	if err != nil || id == (Id{}) {
		return nil
	}
	harness, err := self.Harness()
	if err != nil || harness == nil {
		return nil
	}
	harness.stateLock.Lock()
	agent := harness.agents[id]
	harness.stateLock.Unlock()
	if agent == nil || agent.run == nil || agent.isClosed() {
		return nil
	}
	return agent
}

// The session this editor was opened from.
func (self *fileOpenStore) sessionAgent() *harnessAgent {
	return self.sidecar.fileSessionAgent(self.route.AgentId)
}

// Records the person's save in the session they made it from, beside the agent's path: it is their act, and what the
// agent reads of it is fileSaveNotice's to say.
func (self *harnessAgent) journalFileEdit(ctx context.Context, link *protocol.FileLink, base *fileEditorVersion, before, after []byte) error {
	summary, diff := fileNoticeDiff(base.link, base, before, after, DefaultFileEditorSettings().NoticeByteCount)
	now := self.harness.clock.Now()
	self.stateLock.Lock()
	leaf := self.leafNodeId
	self.stateLock.Unlock()
	entry := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), leaf, now, "file_edit", fileSavedText(link, base.link.GetVersion(), now, summary)+"\n"+diff, false)
	marks, err := self.run.Marks()
	if err != nil {
		return err
	}
	return self.harness.journal.Journal(ctx, &HarnessJournalNode{RunId: self.run.Id(), AgentId: self.id, Entry: entry, Tainted: self.run.Tainted(),
		Marks: marks, fileEdit: &fileAgentNotice{link: link}})
}

// What a session finds for a relative path or for words. A path means the file there in a repo or folder the person
// reads, where the workspace has none, and otherwise a folder's files. alone keeps to the workspace, which is all that a
// session on another device may reach (§39.18).
func (self *Sidecar) fileSessionFind(ctx context.Context, args FileOpenArgs, query FileFindArgs, alone bool, settings *FileEditorSettings) (*FileFindResult, error) {
	target, err := self.fileWorkspace(args.AgentId, settings)
	if err != nil {
		return nil, err
	}
	find := DefaultFileFindSettings()
	names := &target.agent.workspace.names
	turns := names.heldTurns()
	network := &harnessSidecarNetwork{sidecar: self}
	matcher, err := network.SecretMatcher()
	if err != nil {
		return nil, err
	}
	var shared []*fileNameSet
	var coverage []string
	var away *FileReposAway
	if !alone {
		if shared, coverage, away, err = fileRepoSets(ctx, FileFindArgs{More: args.More}, harnessFindRepos(ctx, network, self.clock)); err != nil {
			return nil, err
		}
		folders, partial, err := self.folderSets(ctx, FileFindArgs{})
		if err != nil {
			return nil, err
		}
		shared, coverage = append(shared, folders...), append(coverage, partial...)
	}
	var sets []*fileNameSet
	if args.Path == "" {
		own := names.findSet(find)
		own.own = true
		sets = append([]*fileNameSet{own}, shared...)
	} else {
		name, err := harnessWorkspacePath(args.Path)
		if err != nil {
			return nil, err
		}
		query.Path = ""
		if own, held := names.findSetUnder(name, find); !held {
			// no folder of the workspace's
			sets = fileNamedSets(shared, name)
		} else {
			if name != "." {
				own.prefix = name + "/"
			}
			sets = append(sets, own)
		}
	}
	for _, set := range sets {
		set.deny = func(name string) bool { return matcher([]byte(name)) }
	}
	var result *FileFindResult
	rank := func(said []*fileTurn) error {
		var err error
		result, err = findFileNames(ctx, query, find, self.fileNow(), sets, &fileFindAccess{turns: slices.Concat(turns, said), person: !alone})
		return err
	}
	if alone || args.Query == "" {
		if err := rank(nil); err != nil {
			return nil, err
		}
	} else if missing, err := self.rankWithHistory(ctx, rank); err != nil {
		return nil, err
	} else if missing != "" {
		coverage = append(coverage, missing)
	}
	for _, match := range result.Files {
		if matcher([]byte(match.Why)) {
			match.Why = ""
		}
		if !fileNameRooted(match.Path) {
			if err := target.check(ctx, match.Path); err != nil {
				return nil, err
			}
		}
	}
	result.Coverage, result.Away = coverage, away
	if args.Query != "" && !args.NamesOnly && target.agent.run != nil {
		// the list a person narrows as they type is no find of its own
		target.agent.run.countFind(ctx, result)
	}
	return result, nil
}

// What a relative name means in the repos and folders the person reads: the file there in each of them, else the files
// inside each one's folder of that name.
func fileNamedSets(shared []*fileNameSet, name string) []*fileNameSet {
	exact, inside := []*fileNameSet{}, []*fileNameSet{}
	for _, set := range shared {
		var held *fileCandidate
		within := false
		set.current(func(row *fileCandidate) {
			if row.file.Kind != "file" {
				return
			}
			if row.file.Path == name {
				held = row
			}
			within = within || strings.HasPrefix(row.file.Path, name+"/")
		})
		if held != nil {
			exact = append(exact, newFileNameSet(set.scope, set.prefix, held))
		} else if within {
			under := *set
			under.under, under.prefix = name, set.prefix+name+"/"
			inside = append(inside, &under)
		}
	}
	if len(exact) != 0 {
		return exact
	}
	return inside
}

// Where a listed name lives, without opening the file: its repo, its folder on this device, or the session's workspace.
func (self *Sidecar) fileListLocation(agentId, name string) string {
	if parts := strings.SplitN(name, "/", 5); len(parts) > 3 && parts[0] == "ur:" {
		return strings.Join(parts[:4], "/")
	}
	if agent := self.fileSessionAgent(agentId); agent != nil && !fileNameRooted(name) {
		return agent.cardName()
	}
	return path.Dir(name)
}

// The person at this device, as a card names them.
const fileWriterPerson = "you"

// Who made a version, as its card names them: the agent its sealed provenance names, the person at this device, or
// another device by the name the config gives it. A version whose provenance is unknown names its device alone.
func (self *Sidecar) fileWriter(ctx context.Context, signer Id, provenance *EvsPushProvenance) string {
	device := ""
	if names := agentsHostNames(self); names != nil {
		device = names(signer)
	}
	if device == "" {
		device = signer.String()
	}
	if provenance != nil && provenance.AgentId != nil {
		if name := self.fileAgentName(ctx, signer, *provenance.AgentId); name != "" {
			return name
		}
		return "an agent on " + device
	}
	if identity := self.Identity(); identity != nil && identity.SidecarId == signer {
		return fileWriterPerson
	}
	return device
}

// The registered name of an agent of signer's, from this device's live agents, the record its run left in the person's
// vault, and then the person's agents directory; "" for an agent none of them knows. A name found is kept, since an agent
// keeps its own.
func (self *Sidecar) fileAgentName(ctx context.Context, signer, agentId Id) string {
	if agent := self.fileSessionAgent(agentId.String()); agent != nil && agent.cardName() != "" {
		return agent.cardName()
	}
	active := self.editors()
	active.stateLock.Lock()
	name := active.agentNames[agentId]
	active.stateLock.Unlock()
	if name != "" {
		return name
	}
	if record, _, vault, err := self.fileRecorder(); err == nil {
		entries, _ := record.Reader().EntriesOfKinds(vault, 0, RecordKindContext)
		if name := fileRecordedAgentName(entries, signer, agentId); name != "" {
			active.stateLock.Lock()
			defer active.stateLock.Unlock()
			if active.agentNames == nil {
				active.agentNames = map[Id]string{}
			}
			active.agentNames[agentId] = name
			return name
		}
	}
	client, err := self.AgentsClient()
	if err != nil {
		return ""
	}
	cards, err := client.Cards(ctx, true)
	if err != nil {
		return ""
	}
	active.stateLock.Lock()
	defer active.stateLock.Unlock()
	if active.agentNames == nil {
		active.agentNames = map[Id]string{}
	}
	for _, card := range cards {
		if card.Card != nil && card.Card.AgentId != (Id{}) {
			active.agentNames[card.Card.AgentId] = string(card.Card.Name)
		}
	}
	return active.agentNames[agentId]
}

// The name a run's own record gives its agent. A Harness's agent signs its writes by the id its runs carry, and its
// directory card has another. Only the device that signed the version names the agent.
func fileRecordedAgentName(entries []*RecordReadEntry, signer, agentId Id) string {
	for _, entry := range slices.Backward(entries) {
		if entry == nil || entry.Header == nil || entry.State != RecordEntryLive || entry.BodyInvalid || entry.BodyGeneric {
			continue
		}
		header := entry.Header.Header
		if !bytes.Equal(header.GetAgentId(), agentId.Bytes()) || !bytes.Equal(header.GetWriterSidecarId(), signer.Bytes()) {
			continue
		}
		run := &protocol.ContextBody{}
		if proto.Unmarshal(entry.Body, run) == nil && run.GetAgentLabel() != "" {
			return run.GetAgentLabel()
		}
	}
	return ""
}

// The fixed words for the person's save: which file, when, its versions and how much changed.
func fileSavedText(link *protocol.FileLink, from uint64, now time.Time, summary string) string {
	version := ""
	if link.Version != 0 {
		version = fmt.Sprintf(" (version %d)", link.Version)
		if from != 0 {
			version = fmt.Sprintf(" (version %d, from %d)", link.Version, from)
		}
	}
	return "The person saved " + link.Path + " at " + now.Format("15:04") + version + ": " + summary + "."
}
