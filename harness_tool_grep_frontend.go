//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

// Ignore files leave files out of a GNU search as they do for rg, so the description says so (DESIGN-COMPUTE §32.4's
// risks: "the tool's description says so; rg --no-ignore searches them").
const harnessGnuGrepDescription = "Search files in your workspace. Use the Pi search fields or pass GNU grep arguments " +
	"as an args array without the program name. GNU grep requires an explicit workspace path. " +
	"Unlike GNU grep, it skips files that .gitignore, .ignore and .rgignore rules exclude; rg --no-ignore searches them."

// The Pi form reserves the same four-character key spellings recognized by the dispatcher.
// The length check keeps the match exact in regex engines that let $ match before a final newline.
const harnessGnuGrepSchema = `{"type":"object","oneOf":[` +
	`{"allOf":[` + harnessGrepSchema + `,{"propertyNames":{"not":{"pattern":"^[aA][rR][gG][sSſ]$","maxLength":4}}}]},` +
	`{"type":"object","properties":{"args":{"type":"array","items":{"type":"string"}}},"required":["args"],"additionalProperties":false}]}`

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
				harnessGrepTool: harnessGrepTool{settings: harness.settings},
				search:          defaultHarnessRgSettings(),
				gnu:             defaultRgGnuSettings(),
			}, nil
		},
	}
}

// Pi's grep with GNU grep's command line beside it, on rg's walker and engine.
type harnessGnuGrepTool struct {
	harnessGrepTool
	search harnessRgSettings
	gnu    rgGnuSettings
}

// Pi's search and GNU grep's command line, as offered to the model.
func (self *harnessGnuGrepTool) Description() string { return harnessGnuGrepDescription }

// Either Pi's arguments or one args array of GNU grep words.
func (self *harnessGnuGrepTool) Schema() []byte { return []byte(harnessGnuGrepSchema) }

// Runs GNU argv when the input carries args, and Pi's grep otherwise.
func (self *harnessGnuGrepTool) Execute(ctx context.Context, callId string, input []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	// Native dispatch uses the Pi codec's normalized arguments. The codec keeps the last value for duplicate keys.
	if harnessGrepHasArgvMember(input) {
		return harnessExecuteGnuGrep(ctx, input, self.settings, self.search, self.gnu)
	}
	return self.harnessGrepTool.Execute(ctx, callId, input, update)
}
