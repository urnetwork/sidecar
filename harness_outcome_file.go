//go:build !ios_extension && !sidecar_http

// Shared local checks on a worktree or an immutable merge result (§31.7).

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/url"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

// Returns false for a file whose format this build cannot check. Both the
// pre-mutation gate and end-of-run check use exactly the same parsers.
func harnessParseFile(name string, data []byte) (bool, error) {
	var err error
	switch strings.ToLower(path.Ext(name)) {
	case ".md", ".markdown":
		err = harnessMarkdownLinks(data)
	case ".go":
		_, err = parser.ParseFile(token.NewFileSet(), name, data, parser.SkipObjectResolution)
	case ".json":
		var value json.RawMessage
		err = json.Unmarshal(data, &value)
	case ".yaml", ".yml":
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var node yaml.Node
			err = decoder.Decode(&node)
			if err == io.EOF {
				err = nil
				break
			}
			if err != nil {
				break
			}
		}
	default:
		return false, nil
	}
	if err != nil {
		return true, fmt.Errorf("%s: %w", name, err)
	}
	return true, nil
}

// Check Markdown inline link destinations without following them. Ignore
// fenced code examples and balanced parentheses in a destination.
func harnessMarkdownLinks(data []byte) error {
	fence := ""
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if fence != "" {
			if strings.HasPrefix(line, fence) {
				fence = ""
			}
			continue
		}
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			fence = line[:3]
			continue
		}
		for {
			_, after, found := strings.Cut(line, "](")
			if !found {
				break
			}
			depth := 1
			escaped := false
			for i, ch := range after {
				if escaped {
					escaped = false
					continue
				}
				switch ch {
				case '\\':
					escaped = true
				case '(':
					depth++
				case ')':
					depth--
				}
				if depth == 0 {
					dest := strings.TrimSpace(after[:i])
					if target, _, ok := strings.Cut(dest, " "); ok && !strings.HasPrefix(dest, "<") {
						dest = target
					}
					if _, err := url.Parse(strings.Trim(dest, "<>")); err != nil {
						return err
					}
					line = after[i+1:]
					break
				}
			}
			if depth != 0 {
				return fmt.Errorf("unclosed Markdown link")
			}
		}
	}
	return nil
}
