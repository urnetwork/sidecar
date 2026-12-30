//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// A line of rg's that holds a match, and none beside it: path:line:text.
var harnessGrepMatchLine = &lazyRegexp{expression: `^/evs/[^:]*:[0-9]+:`}

// grep on a path of /evs: rg over the network's files, which has their guard, grants, marks and taint, with what grep takes.
// It leaves nothing out for an ignore file or a leading dot, as grep in the workspace doesn't.
func harnessGrepPlace(ctx context.Context, tool *harnessGrepTool, grep *harnessGrepArgs) (*HarnessToolResult, error) {
	if tool.harness == nil || tool.harness.network == nil {
		return nil, errHarnessNetworkPath
	}
	words := []string{"--line-number", "--hidden", "--no-ignore"}
	if grep.IgnoreCase {
		words = append(words, "--ignore-case")
	}
	if grep.Literal {
		words = append(words, "--fixed-strings")
	}
	if grep.Context != nil && 0 < *grep.Context {
		words = append(words, "--context="+strconv.Itoa(int(*grep.Context)))
	}
	if grep.Glob != "" {
		words = append(words, "--glob="+grep.Glob)
	}
	input, err := json.Marshal(&RgArgs{Args: append(words, "--regexp="+grep.Pattern, "--", grep.Path)})
	if err != nil {
		return nil, err
	}
	result, err := (&harnessRgTool{harness: tool.harness, settings: tool.settings, search: defaultHarnessRgSettings(), near: true, piGrep: grep}).Execute(ctx, "", input, nil)
	if err != nil {
		return nil, err
	}
	limit := tool.settings.GrepMatchCount
	if grep.Limit != nil {
		limit = max(1, int(*grep.Limit))
	}
	count := 0
	for at := 0; at < len(result.Text); {
		line := result.Text[at:]
		if end := strings.IndexByte(line, '\n'); 0 <= end {
			line = line[:end+1]
		}
		if harnessGrepMatchLine.MatchString(line) {
			if count += 1; limit < count {
				result.Text = result.Text[:at] + fmt.Sprintf("\n[%d matches limit reached. Use limit=%d for more, or refine pattern]", limit, limit*2)
				break
			}
		}
		at += len(line)
	}
	return result, nil
}
