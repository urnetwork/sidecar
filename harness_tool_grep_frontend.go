//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
)

const harnessGnuGrepDescription = "Search files in your workspace. Use the Pi search fields or pass GNU grep arguments " +
	"as an args array without the program name. GNU grep requires an explicit workspace path."

// The Pi form reserves the same four-character key spellings recognized by the dispatcher.
// The length check keeps the match exact in regex engines that let $ match before a final newline.
const harnessGnuGrepSchema = `{"type":"object","oneOf":[` +
	`{"allOf":[` + harnessGrepSchema + `,{"propertyNames":{"not":{"pattern":"^[aA][rR][gG][sSſ]$","maxLength":4}}}]},` +
	`{"type":"object","properties":{"args":{"type":"array","items":{"type":"string"}}},"required":["args"],"additionalProperties":false}]}`

// HarnessGnuGrepToolSpec lets a local Harness accept GNU argv alongside Pi arguments.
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
			}, nil
		},
	}
}

type harnessGnuGrepTool struct {
	harnessGrepTool
	search harnessRgSettings
}

func (self *harnessGnuGrepTool) Description() string { return harnessGnuGrepDescription }

func (self *harnessGnuGrepTool) Schema() []byte { return []byte(harnessGnuGrepSchema) }

func (self *harnessGnuGrepTool) Execute(ctx context.Context, callId string, input []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	// Native dispatch uses the Pi codec's normalized arguments. The codec keeps the last value for duplicate keys.
	if harnessGrepHasArgvMember(input) {
		return harnessExecuteGnuGrep(ctx, input, self.settings, self.search)
	}
	return self.harnessGrepTool.Execute(ctx, callId, input, update)
}
