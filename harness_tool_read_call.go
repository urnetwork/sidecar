//go:build !ios_extension && !sidecar_http

// Where the Harness's own calls are read (harness_tool_reading.go). A turn's calls are read as they are admitted, by the
// declaration that the turn offered, and the reading stays beside each. A call that comes from the record is the model's
// words alone, so it is read again, or what was taken when it ran would not be known when the run is opened again.

package sidecar

import (
	"slices"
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
	reader := &ToolArguments{name: call.Name, schema: schema, own: own, limit: limit, reads: func() bool {
		_, runTier := tool.(HarnessRunTier)
		return !runTier && tool.Tier() == HarnessToolTierRead
	}}
	return reader.Read(call.Arguments)
}

// Reads a call of the record again, by the declaration that the agent's tool has now.
func (self *harnessAgent) readAgain(call *HarnessPiToolCall) {
	tool, spec, ok := self.toolSet.tool(call.Name)
	if !ok {
		return
	}
	shape, ok := readHarnessToolSchemaJSON(self.toolSet.schema(tool))
	if !ok {
		return
	}
	call.reading = harnessReadCall(compileHarnessToolSchema(shape), tool, spec, call, self.harness.settings.ToolRefusalByteCount)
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
