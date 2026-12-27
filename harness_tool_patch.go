//go:build !ios_extension && !sidecar_http

// A model can receive a patch-shaped version of its existing edit grant
// (§31.8). Paths, mutation queues, parsing and diffs stay with edit. A patch
// cannot grant write, create a file, move one or remove one.
package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// Selects the signed edit format before capturing the agent's declarations.
// Keep an explicitly limited edit grant where whole-file write is unavailable.
func (self *harnessToolSet) editFormat(format string) {
	index := slices.Index(self.names, "edit")
	if index < 0 {
		return
	}
	edit, ok := self.tools[index].(*harnessEditTool)
	if !ok {
		return
	}
	switch format {
	case "apply_patch":
		tool := &harnessPatchTool{harnessEditTool: *edit}
		spec := *self.specs[index]
		spec.Name = tool.Name()
		spec.New = func(harness *Harness) (HarnessTool, error) {
			return &harnessPatchTool{harnessEditTool: harnessEditTool{documents: harness.documents}}, nil
		}
		self.names[index], self.tools[index], self.specs[index] = spec.Name, tool, &spec
	case "write":
		if slices.Contains(self.names, "write") {
			self.names = slices.Delete(self.names, index, index+1)
			self.specs = slices.Delete(self.specs, index, index+1)
			self.tools = slices.Delete(self.tools, index, index+1)
		}
	}
}

// A single-file, exact-context update. The embedded tool supplies its tier and mode.
type harnessPatchTool struct {
	harnessEditTool
}

// The model-facing name.
func (self *harnessPatchTool) Name() string { return "apply_patch" }

// The accepted operation and the return shape.
func (self *harnessPatchTool) Description() string {
	return "Update one workspace file. Returns a count and a diff. Use *** Begin Patch, *** Update File: path, @@, lines prefixed by space (context), - or +, then *** End Patch. Include enough context to match exactly once. Use write to create."
}

// A patch is one input. The header supplies the workspace path.
func (self *harnessPatchTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"input":{"type":"string"}},"required":["input"],"additionalProperties":false}`)
}

// Refuse malformed or context-free hunks before entering a mutation queue.
func harnessParsePatch(args []byte) (*harnessEditArgs, error) {
	var in struct {
		Input string `json:"input"`
	}
	if err := harnessToolArgs(args, &in); err != nil {
		return nil, err
	}
	invalid := errors.New("expected one Update File patch with anchored hunks")
	lines := strings.Split(strings.TrimSuffix(strings.ReplaceAll(in.Input, "\r\n", "\n"), "\n"), "\n")
	if len(lines) < 4 || lines[0] != "*** Begin Patch" || lines[len(lines)-1] != "*** End Patch" {
		return nil, invalid
	}
	path, ok := strings.CutPrefix(lines[1], "*** Update File: ")
	if !ok || path == "" {
		return nil, invalid
	}
	edit := &harnessEditArgs{Path: path, patch: true}
	lines = lines[2 : len(lines)-1]
	for len(lines) > 0 {
		if lines[0] != "@@" && !strings.HasPrefix(lines[0], "@@ ") {
			return nil, invalid
		}
		lines = lines[1:]
		var before, after strings.Builder
		for len(lines) > 0 && !strings.HasPrefix(lines[0], "@@") {
			line := lines[0]
			lines = lines[1:]
			if line == "" || !strings.ContainsAny(line[:1], " +-") {
				return nil, invalid
			}
			if line[0] != '+' {
				before.WriteString(line[1:])
				before.WriteByte('\n')
			}
			if line[0] != '-' {
				after.WriteString(line[1:])
				after.WriteByte('\n')
			}
		}
		if before.Len() == 0 || before.String() == after.String() {
			return nil, invalid
		}
		edit.Edits = append(edit.Edits, &harnessEditReplacement{OldText: before.String(), NewText: after.String()})
	}
	if len(edit.Edits) == 0 {
		return nil, invalid
	}
	return edit, nil
}

// Apply through edit to keep the write and its validation atomic.
func (self *harnessPatchTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	edit, err := harnessParsePatch(args)
	if err != nil {
		return nil, err
	}
	edit.documents = self.documents
	return edit.execute(ctx, callId)
}
