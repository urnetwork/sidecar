//go:build !ios_extension && !sidecar_http

// write and edit on a path of /evs (DESIGN-COMPUTE §31.5's The tool does what it can; CO-249, CO-253). Such a call becomes
// one of evs_write before anything is judged by it: the file's newest version is looked up, for an edit by evs_read's own
// way with its guard, grant, marks and taint, and what comes of the call is saved on that version. So evs_write's guard,
// grant, tier, approval, taint and answer are the call's, and a version that came meanwhile refuses it as it would there.
//
//	no such path   for an agent that isn't given evs_read and evs_write
//	unpushed       a Git repository's file is changed in the run's working copy (harness_copies.go), which the call makes where
//	               there is none. What a person's approval guards there goes to evs_write as it stands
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
)

var (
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
	// what the answer says beside the lines that changed (harness_edit_heading.go)
	said *harnessEditSaid
	// the places that the edit left (harness_whole_numbers.go)
	left []*HarnessLeftNumber
}

// What the answer to the edit says beside its lines, nil for a call that is no edit.
func (self *harnessPlaceWrite) edited() *harnessEditSaid {
	if self == nil {
		return nil
	}
	return self.said
}

// What the edit left, nil for a call that is no such edit.
func (self *harnessPlaceWrite) leftNumbers() []*HarnessLeftNumber {
	if self == nil {
		return nil
	}
	return self.left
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
	place, err := harnessPlaceFile(places, path)
	if edit == nil && errors.Is(err, ErrRepoNameUnknown) {
		name := evsRepoGiven("", path)
		err = repoAbsentRefusal(ErrRepoNameUnknown, "written", name, places.readable(), RepoAbsentNote(name, self.repoMaker(ctx), false))
	}
	if err != nil {
		return nil, harnessDesignCheckedError(network, err)
	}
	file := places.Path(place.RepoId, place.Path)
	next := &harnessEvsWriteIn{Path: file, Content: content}
	// whether the change goes into a working copy, where no version of the network's is its base
	copies := func(ctx context.Context, call *HarnessCall) (bool, error) {
		if harnessCopyAway(call) || harnessRepoMode(ctx, network, place.RepoId) != scriptRefModeGit {
			return false, nil
		}
		if design, ok := write.(*harnessDesignTool); ok {
			if args, err := json.Marshal(next); err != nil || harnessEvsWriteTier(design, call, args) == HarnessToolTierOutward {
				return false, err
			}
		}
		return true, harnessMakeCopy(ctx, call, place.RepoId)
	}
	var data []byte
	// evs_read as it stands but for what it does with the file: its base alone for a write, which takes none of the file
	lookup := *reader
	lookup.execute = func(ctx context.Context, tool *harnessDesignTool, call *HarnessCall, network harnessDesignNetwork, _ []byte) (*HarnessToolResult, error) {
		isCopied, err := copies(ctx, call)
		if err != nil {
			return nil, err
		}
		if edit == nil && isCopied {
			return &HarnessToolResult{Trust: HarnessToolTrusted}, nil
		}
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
		}, pushed: !isCopied}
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
	if err != nil {
		return nil, err
	}
	placed := &harnessPlaceWrite{tool: write, spec: writeSpec}
	if edit != nil {
		edit.agent = self
		edited, before, after, err := edit.apply(ctx, file, data)
		if err == nil {
			err = edit.oddChange(self, file, before, after, looked.result.Trust == HarnessToolUntrusted)
		}
		if err == nil {
			err = edit.otherValue(self, file, before, after, looked.result.Trust == HarnessToolUntrusted)
		}
		if err != nil && looked.result.Trust == HarnessToolUntrusted {
			err = harnessEditErrorOutside(err)
		}
		if err != nil && looked.result.Trust != HarnessToolUntrusted {
			err = self.anothersRefusal(ctx, call, place, file, next.BaseVersion, edit, err, string(data), before, after)
		}
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(edited) {
			return nil, errHarnessPlaceText
		}
		diff, firstChangedLine := harnessEditDiff(before, after)
		next.Content, placed.diff = string(edited), map[string]any{"diff": diff, "firstChangedLine": firstChangedLine}
		placed.readSo, placed.said, placed.left = edit.readSo, edit.said, edit.left
		if looked.result.Trust == HarnessToolUntrusted {
			// nothing of a file that others wrote stands outside its marks
			placed.said = edit.said.outside()
			for _, left := range placed.left {
				left.Line, left.Instead, left.Edit = "", "", nil
			}
		}
	}
	if placed.args, err = json.Marshal(next); err != nil {
		return nil, err
	}
	return placed, nil
}

// The file of the main version that path names.
func harnessPlaceFile(places *EvsPlaces, path string) (*EvsPlace, error) {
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
