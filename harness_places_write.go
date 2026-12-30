//go:build !ios_extension && !sidecar_http

// write and edit on a path of /evs (DESIGN-COMPUTE §31.5's The tool does what it can; CO-249, CO-253). Such a call becomes
// one of evs_write before anything is judged by it: the file's newest version is looked up, for an edit by evs_read's own
// way with its guard, grant, marks and taint, and what comes of the call is saved on that version. So evs_write's guard,
// grant, tier, approval, taint and answer are the call's, and a version that came meanwhile refuses it as it would there.
//
//	no such path   for an agent that isn't given evs_read and evs_write
//	a clone        for a Git repository's file: the answer names the command
//	text alone     what evs_write takes: a file of another kind is refused, and stays as it is
//
// The record keeps the call as the model made it.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	errHarnessPlaceClone  = errors.New("a Git repository's file is changed in a clone, then committed and pushed")
	errHarnessPlaceText   = errors.New("a file of /evs is saved as text, and this one is none: it stays as it is")
	errHarnessPlaceFolder = errors.New("the path is a folder: name a file in it")
)

// One call of a workspace's tool as the evs_write that it is.
type harnessPlaceWrite struct {
	tool HarnessTool
	spec *HarnessToolSpec
	args []byte
	// what the edit's card shows, nil for a write
	diff map[string]any
	// what of the edit was read another way than it was written
	readSo []string
}

// The place that a call of write or of edit names, with the edit; "" for one of any other tool, for a place of the
// workspace, and for arguments that the tool itself refuses.
func harnessPlaceWriteOf(tool HarnessTool, args []byte) (path string, content string, edit *harnessEditArgs) {
	var err error
	switch tool := tool.(type) {
	case *harnessWriteTool:
		write := &harnessWriteArgs{}
		err = harnessToolArgs(args, write)
		path, content = write.Path, write.Content
	case *harnessEditTool:
		if edit, err = harnessParseEditArgs(args); err == nil {
			path, edit.documents = edit.Path, tool.documents
		}
	case *harnessPatchTool:
		if edit, err = harnessParsePatch(args); err == nil {
			path, edit.documents = edit.Path, tool.documents
		}
	}
	if err != nil || !isEvsPlaceText(path) {
		return "", "", nil
	}
	return path, content, edit
}

// The evs_write call that a write or an edit on a path of /evs is, nil for any other call.
func (self *harnessAgent) placeWrite(ctx context.Context, run *HarnessRun, toolCall *HarnessPiToolCall, tool HarnessTool, args []byte) (*harnessPlaceWrite, error) {
	path, content, edit := harnessPlaceWriteOf(tool, args)
	network := self.harness.network
	if path == "" || network == nil {
		return nil, nil
	}
	write, writeSpec, canWrite := self.commandTool(ctx, harnessUrCommand{tool: HarnessToolEvsWrite})
	read, readSpec, canRead := self.commandTool(ctx, harnessUrCommand{tool: HarnessToolEvsRead})
	reader, isDesign := read.(*harnessDesignTool)
	if !canWrite || !canRead || !isDesign {
		return nil, errHarnessNetworkPath
	}
	places := harnessPlacesOf(ctx, network, self.harness.clock.Now())
	place, err := harnessPlaceFile(places, network, path)
	if edit == nil && errors.Is(err, ErrRepoNameUnknown) {
		err = refusalSaying(ErrRepoNameUnknown, err.Error()+". Only your person makes a new one: ask them for it")
	}
	if err != nil {
		return nil, harnessDesignCheckedError(network, err)
	}
	file := places.Path(place.RepoId, place.Path)
	next := &harnessEvsWriteIn{Path: file, Content: content}
	var data []byte
	// evs_read as it stands but for what it does with the file: its base alone for a write, which takes none of the file
	lookup := *reader
	lookup.execute = func(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, _ []byte) (*HarnessToolResult, error) {
		if edit == nil {
			version, pushId, err := harnessEvsParkedBase(ctx, tool, network, &harnessEvsWritePlan{repoId: place.RepoId, path: place.Path})
			if err != nil {
				return nil, err
			}
			next.BaseVersion = version
			if pushId != nil {
				next.BasePushId = pushId.String()
			}
			return &HarnessToolResult{Trust: HarnessToolTrusted}, nil
		}
		isFile := false
		in := &harnessEvsReadIn{Path: file, lines: func(_ string, content []byte) (string, error) {
			data, isFile = bytes.Clone(content), true
			return "", nil
		}}
		result, err := in.read(ctx, tool, call, network)
		if err != nil {
			return nil, err
		}
		stands := &harnessEvsReadOut{}
		if !isFile || json.Unmarshal(result.Details, stands) != nil {
			return nil, errHarnessPlaceFolder
		}
		next.BaseVersion, next.BasePushId, next.BaseQueueId = stands.Version, stands.PushId, stands.QueueId
		// nothing of the file is in the answer: the model reads that it was written
		return &HarnessToolResult{Trust: result.Trust}, nil
	}
	named, err := json.Marshal(&harnessEvsReadIn{Path: file})
	if err != nil {
		return nil, err
	}
	call := self.newLoopCall(run, &HarnessPiToolCall{Id: toolCall.Id, Name: readSpec.Name, Arguments: named})
	call.guidance = nil
	defer self.harness.parked.release(call)
	looked, err := harnessRunToolCall(ctx, call, readSpec, &lookup, named, nil)
	if _, refusal := harnessPlaceFile(places, network, path); refusal != nil {
		// what kind of repository it is may be known only once the lookup opened it
		return nil, harnessDesignCheckedError(network, refusal)
	}
	if err != nil {
		return nil, err
	}
	placed := &harnessPlaceWrite{tool: write, spec: writeSpec}
	if edit != nil {
		edited, before, after, err := edit.apply(ctx, file, data)
		if err != nil && looked.result.Trust == HarnessToolUntrusted {
			err = harnessEditErrorOutside(err)
		}
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(edited) {
			return nil, errHarnessPlaceText
		}
		diff, firstChangedLine := harnessEditDiff(before, after)
		next.Content, placed.diff = string(edited), map[string]any{"diff": diff, "firstChangedLine": firstChangedLine}
		placed.readSo = edit.readSo
	}
	if placed.args, err = json.Marshal(next); err != nil {
		return nil, err
	}
	return placed, nil
}

// The file of the main version that path names, refused for a Git repository's.
func harnessPlaceFile(places *EvsPlaces, network harnessDesignNetwork, path string) (*EvsPlace, error) {
	place, err := places.Place("", path)
	switch {
	case err != nil:
		return nil, err
	case place.RepoId == (Id{}):
		return nil, places.Explained(ErrEvsPlaceRepo, "", path)
	case place.Ref != "" && place.Ref != harnessEvsMainRef:
		return nil, ErrEvsPlaceRef
	case place.Path == "":
		return nil, errHarnessPlaceFolder
	case EvsPlaceIsFolder("", path):
		return nil, ErrEvsPlaceFolder
	}
	kind, readable := places.kinds()[place.RepoId]
	if readable && EvsRepoKindHasRemote(kind) && network.EvsRepoRemotes(map[Id]protocol.RepoKind{place.RepoId: kind})[place.RepoId].RefMode == scriptRefModeGit {
		repo := places.Repo(place.RepoId)
		return nil, refusalSaying(errHarnessPlaceClone, places.Path(place.RepoId, place.Path)+" is in a Git repository, whose files are changed in a clone: git clone "+
			repo+", then edit "+place.Path+" in its folder, git commit and git push")
	}
	return place, nil
}

// What of the call was read another way, for the model.
func (self *harnessPlaceWrite) read() []string {
	if self == nil {
		return nil
	}
	return self.readSo
}

// The answer of the evs_write with what the edit's card shows beside it.
func (self *harnessPlaceWrite) shown(details []byte) []byte {
	if self == nil || self.diff == nil {
		return details
	}
	object := harnessPiObject{}
	if details == nil || object.UnmarshalJSON(details) != nil {
		return details
	}
	for name, value := range self.diff {
		object.set(name, value)
	}
	shown, err := object.MarshalJSON()
	if err != nil {
		return details
	}
	return shown
}
