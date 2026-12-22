//go:build !ios_extension && !sidecar_http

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
		// Reject a mapping with one key twice, which a parse into nodes keeps without an error. Two branches can each add
		// a key and merge cleanly into such a file. The check stays in here: the sdk's license rule names this function
		// as the file's one YAML reader.
		var checkKeys func(node *yaml.Node) error
		checkKeys = func(node *yaml.Node) error {
			if node.Kind == yaml.MappingNode {
				type scalarKey struct{ tag, value string }
				keyLines := map[scalarKey]int{}
				for i := 0; i+1 < len(node.Content); i += 2 {
					name := node.Content[i]
					if name.Kind != yaml.ScalarNode {
						continue
					}
					key := scalarKey{tag: name.ShortTag(), value: name.Value}
					if line, found := keyLines[key]; found {
						return fmt.Errorf("line %d: mapping key %q already defined at line %d", name.Line, name.Value, line)
					}
					keyLines[key] = name.Line
				}
			}
			// An alias names a node that is checked where the document defines it.
			for _, child := range node.Content {
				if err := checkKeys(child); err != nil {
					return err
				}
			}
			return nil
		}
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		for {
			var node yaml.Node
			err = decoder.Decode(&node)
			if err == io.EOF {
				err = nil
				break
			}
			if err == nil {
				err = checkKeys(&node)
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
