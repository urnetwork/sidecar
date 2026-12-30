//go:build !ios_extension && !sidecar_http

// Where the Harness's own calls are read (harness_tool_reading.go). A turn's calls are read as they are admitted, by the
// declaration that the turn offered, and the reading stays beside each. A call that comes from the record is the model's
// words alone, so it is read again, or what was taken when it ran would not be known when the run is opened again.

package sidecar

import (
	"context"
	"errors"
	"path"
	"slices"
	"strings"
	"sync"
)

// The member of a tool result that says what of its call was read another way. The model reads it after the result, as the
// Harness's own words, and the result's text stays the tool's.
const harnessCallReadMember = "callRead"

// The line for the model, empty for a call that was taken as it was written.
func (self *HarnessPiMessage) callRead() string {
	if self.Role() != HarnessPiRoleToolResult {
		return ""
	}
	note := self.object.str(harnessCallReadMember)
	if note == "" {
		return ""
	}
	return "[sidecar] " + note
}

// Reads a call by schema, the tool's declaration as it was offered.
func harnessReadCall(schema *harnessToolSchema, tool HarnessTool, spec *HarnessToolSpec, call *HarnessPiToolCall, limit int) *ToolReading {
	if schema == nil {
		return &ToolReading{name: call.Name, raw: call.Arguments, args: call.Arguments, refusal: harnessToolSchemaMissing}
	}
	_, known := harnessToolSpecs[call.Name]
	// a tool that declares no member of its own, the loop's background aside, says nothing of what it takes
	own := known && spec.BuiltIn && (schema.additional != nil ||
		slices.ContainsFunc(schema.propertyNames, func(name string) bool { return name != "background" }))
	if own {
		schema = schema.taking(call.Name)
	}
	reader := &ToolArguments{name: call.Name, schema: schema, own: own, limit: limit, reads: func() bool { return harnessOnlyReads(tool) }}
	return reader.Read(call.Arguments)
}

// The tools of the workspace that go to the network's files for a path of /evs, and whether /evs itself is one for them.
var harnessPlaceTools = map[string]bool{"read": false, "write": false, "edit": false, "ls": true, "find": true, "grep": true}

// What a script calls its agent's workspace, and what a tool of the workspace says to a path there where it isn't: on ur.io's
// page scripts have a folder of their own (harness_shell_workspace.go).
const (
	harnessShellFolder = "/tmp"
	// How a write says that it means a folder evs of the workspace, where there is none yet.
	harnessOwnEvsFolder       = ". For a new folder evs in your workspace, begin the path with ./evs/"
	harnessShellFolderRefusal = `"path" is in ur_bash's own folder ` + harnessShellFolder + `, which no other tool sees. Use ur_bash there, a path of your workspace here, or /evs/<repository>/<path> for a file that your person finds.`
	harnessShellFolderNote    = harnessShellFolder + " as your workspace"
)

// Reads the path of a tool of the workspace that is one of /evs but for its first /, evs/<repository>/<file>, as the
// network's: a write there would else tell the model that the file is written, and its person would have none. Only where
// the workspace holds nothing so named. One that names no repository of theirs is refused, unless the workspace has a
// folder evs or the path says ./evs, which is how a new one is meant. What the agent may do there is for the tool that it
// goes to.
func (self *harnessAgent) readPlace(ctx context.Context, reading *ToolReading) {
	takesRoot, ok := harnessPlaceTools[reading.name]
	if !ok || reading.refusal != "" || self.harness.network == nil || self.harness.clock == nil {
		return
	}
	value, _ := readHarnessToolSchemaJSON(reading.args)
	object, _ := value.(map[string]any)
	given, _ := object["path"].(string)
	if _, _, scripts := self.toolSet.tool(HarnessToolUrBash); scripts && harnessInShellFolder(given) {
		held, ok := harnessShellPath(self.checkingWorkspace(), given)
		if !ok {
			reading.refusal = harnessShellFolderRefusal
			return
		}
		object["path"] = held
		reading.say(object, harnessShellFolderNote)
		return
	}
	rooted := evsPlaceRooted(given)
	if !isEvsPlaceText(rooted) {
		// the workspace takes \ for /
		rooted = evsPlaceRooted(strings.ReplaceAll(given, "\\", "/"))
	}
	if rooted == given || !isEvsPlaceText(rooted) {
		return
	}
	place, err := harnessPlacesOf(ctx, self.harness.network, self.harness.clock.Now()).Place("", rooted)
	names := strings.SplitN(strings.TrimPrefix(path.Clean(rooted), "/"), "/", 3)
	held := strings.Join(names[:min(2, len(names))], "/")
	isNone := errors.Is(err, ErrRepoNameUnknown) && !strings.HasPrefix(strings.TrimSpace(given), "./")
	switch {
	case isNone:
		held = names[0]
	case errors.Is(err, ErrRepoNameShared), errors.Is(err, ErrEvsPlaceMail), err == nil && (place.RepoId != (Id{}) || takesRoot):
	default:
		return
	}
	if workspace := self.checkingWorkspace(); workspace != nil {
		if _, _, err := workspace.Stat(held); err == nil {
			return
		}
	}
	if err != nil {
		reading.refusal = harnessDesignCheckedError(self.harness.network, err).Error()
		if isNone && reading.name == "write" {
			reading.refusal += harnessOwnEvsFolder
		}
		return
	}
	object["path"] = rooted
	reading.say(object, `"path" as one of /evs, your person's network`)
}

// Takes object for the call's arguments, with a note on how it was read.
func (self *ToolReading) say(object map[string]any, note string) {
	if args, err := harnessToolReadingJson(object); err == nil {
		self.args = args
		self.notes = append(self.notes, note)
	}
}

// Reads a call of the record again, by the declaration that the agent's tool has now.
func (self *harnessAgent) readAgain(ctx context.Context, call *HarnessPiToolCall) {
	tool, spec, ok := self.toolSet.tool(call.Name)
	if !ok {
		return
	}
	shape, ok := readHarnessToolSchemaJSON(self.toolSet.schema(tool))
	if !ok {
		return
	}
	call.reading = harnessReadCall(compileHarnessToolSchema(shape), tool, spec, call, self.harness.settings.ToolRefusalByteCount)
	self.readPlace(ctx, call.reading)
}

// The tools whose declaration is the same in every Harness, for those that read a recorded call and hold no tools.
var harnessFixedArguments = sync.OnceValue(func() map[string]*ToolArguments {
	readers := map[string]*ToolArguments{}
	for name, schema := range map[string]string{
		"read": harnessReadSchema, "write": harnessWriteSchema, "edit": harnessEditSchema, "ls": harnessLsSchema,
		"grep": harnessGrepSchema, "find": harnessFindSchema, harnessToolBash: string(harnessBashSchema),
		CalendarToolAdd: string(calendarAddSchema), CalendarToolUpdate: string(calendarUpdateSchema),
		CalendarToolDelete: string(calendarDeleteSchema),
	} {
		reader := NewToolArguments(name, []byte(schema), harnessFixedReads[name])
		reader.schema.properties["background"] = &harnessToolSchema{types: []string{"boolean"}}
		readers[name] = reader
	}
	return readers
})

// Which of them only read.
var harnessFixedReads = map[string]bool{"read": true, "ls": true, "grep": true, "find": true}

// The arguments of a call as it was read, those of the record's calls too where the tool's declaration is a fixed one. What
// can't be read is as the model wrote it.
func (self *HarnessPiToolCall) recordedArguments() []byte {
	if self.reading.of(self.Name, self.Arguments) {
		return self.reading.args
	}
	if reader := harnessFixedArguments()[self.Name]; reader != nil {
		return reader.Read(self.Arguments).Arguments()
	}
	return self.Arguments
}

// A work report's arguments as it was read, those of the record's reports too, whose declaration goes by settings alone.
func (self *HarnessPiToolCall) workArguments(settings *AgentWorkSettings) []byte {
	if self.reading.of(self.Name, self.Arguments) {
		return self.reading.args
	}
	if settings.ToolArgumentByteCount < len(self.Arguments) {
		return self.Arguments
	}
	tool, err := newHarnessWorkTool(&Harness{settings: &HarnessSettings{Work: settings}}, self.Name)
	if err != nil {
		return self.Arguments
	}
	return NewToolArguments(self.Name, tool.Schema(), false).Read(self.Arguments).Arguments()
}
