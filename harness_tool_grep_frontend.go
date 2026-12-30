//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// Ignore files leave files out of a GNU search as they do for rg, so the description says so (DESIGN-COMPUTE §32.4's
// risks: "the tool's description says so; rg --no-ignore searches them").
const harnessGnuGrepDescription = "Search the workspace and the network's files, at /evs/<repo>/<path>. Give pattern with the other Pi search fields, or give " +
	"args alone: GNU grep's arguments as an array, without the program name. GNU grep requires a path. " +
	"Unlike GNU grep, it skips files that .gitignore, .ignore and .rgignore rules exclude; rg --no-ignore searches them."

// The refusal of a Pi call with no pattern member, which Pi's declaration requires.
const harnessGnuGrepNoPattern = `grep: give "pattern" with the Pi search fields, or "args" alone`

// Pi's properties as Pi's grep declares them, and args beside them. The declaration keeps to the keywords the call
// admission reads (harness_tool_schema.go), which have no either-or, so it requires neither member: the tool itself
// refuses a Pi call with no pattern, as Pi's declaration does, and an args call with any other member (Execute).
const harnessGnuGrepSchema = `{"type":"object","properties":{` +
	`"pattern":{"type":"string","description":"Search pattern (regex or literal string)"},"path":{"type":"string","description":"Directory or file to search (default: your workspace)"},"glob":{"type":"string","description":"Filter files by glob pattern, e.g. '*.ts' or '**/*.spec.ts'"},"ignoreCase":{"type":"boolean","description":"Case-insensitive search (default: false)"},"literal":{"type":"boolean","description":"Treat pattern as literal string instead of regex (default: false)"},"context":{"type":"number","description":"Number of lines to show before and after each match (default: 0)"},"limit":{"type":"number","description":"Maximum number of matches to return (default: 100)"}` +
	`,"args":{"type":"array","items":{"type":"string"},"description":"GNU grep arguments without the program name, given alone"}}}`

// Lets a local Harness accept GNU argv alongside Pi arguments.
// Supply the spec in HarnessArgs.Tools under "grep".
func HarnessGnuGrepToolSpec() *HarnessToolSpec {
	return &HarnessToolSpec{
		Name:     "grep",
		Profiles: []HarnessProfile{HarnessProfileLocal},
		BuiltIn:  true,
		New: func(harness *Harness) (HarnessTool, error) {
			if harness == nil || harness.settings == nil {
				return nil, errors.New("grep needs the Harness's settings")
			}
			return &harnessGnuGrepTool{
				harness:         harness,
				harnessGrepTool: harnessGrepTool{settings: harness.settings, harness: harness},
				search:          defaultHarnessRgSettings(),
				gnu:             defaultRgGnuSettings(),
			}, nil
		},
	}
}

// Pi's grep with GNU grep's command line beside it, on rg's walker and engine.
type harnessGnuGrepTool struct {
	harness *Harness
	harnessGrepTool
	search harnessRgSettings
	gnu    rgGnuSettings
}

// Pi's search and GNU grep's command line, as offered to the model.
func (self *harnessGnuGrepTool) Description() string { return harnessGnuGrepDescription }

// Either Pi's arguments or one args array of GNU grep words.
func (self *harnessGnuGrepTool) Schema() []byte { return []byte(harnessGnuGrepSchema) }

// Runs GNU argv when the input carries args, and Pi's grep otherwise, once the Pi call names its pattern.
func (self *harnessGnuGrepTool) Execute(ctx context.Context, callId string, input []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	// Native dispatch uses the Pi codec's normalized arguments. The codec keeps the last value for duplicate keys.
	if harnessGrepHasArgvMember(input) {
		tool := &harnessRgTool{harness: self.harness, settings: self.settings, search: self.search, near: true}
		result, err := tool.settled(ctx, func() (*HarnessToolResult, error) { return tool.grep(ctx, input, self.gnu) })
		if err != nil {
			return nil, err
		}
		return tool.projectResult(ctx, result)
	}
	if harnessGrepLacksPattern(input) {
		return nil, errors.New(harnessGnuGrepNoPattern)
	}
	return self.harnessGrepTool.Execute(ctx, callId, input, update)
}
