//go:build !ios_extension && !sidecar_http

// The Harness's own words to a model name only what its agent has (DESIGN-COMPUTE §42.11). The texts are written once, for
// every set of tools, and a sentence about a tool is said to an agent that has the tool. A tool is named by its registered
// name, as thread_file, or, where that is one word, as "the tool `git`". A paragraph or a list item that opens with a tool
// which the agent lacks, and names none that it has, is about nothing the agent can do, so it goes whole.
//
// An agent that can load more tools (tools_load) is told of all of them. A tool budget is reckoned with the whole text,
// which is never shorter than what is said.

package sidecar

import (
	"slices"
	"strings"
)

// A tool's name in a text of ours: any word with an underscore, or one word behind "the tool".
var harnessOwnTextTool = &lazyRegexp{expression: "\\b[a-z]+(?:_[a-z]+)+\\b|\\b[Tt]he tool `([a-z]+)`"}

// text, a text of the Harness's own, as an agent with these tools reads it.
func (self *harnessToolSet) ownText(text string) string {
	if self == nil || slices.Contains(self.names, harnessToolToolsLoad) {
		return text
	}
	blocks := []harnessOwnTextBlock{}
	all := harnessOwnTextBlocks(text)
	for i, block := range all {
		if said := self.ownBlock(block.text); said != "" {
			blocks = append(blocks, harnessOwnTextBlock{text: said, after: block.after})
			continue
		}
		// what is left out leaves its line breaks to what comes before it, where they set more apart
		if last := len(blocks) - 1; 0 <= last && (i == len(all)-1 || len(blocks[last].after) < len(block.after)) {
			blocks[last].after = block.after
		}
	}
	said := strings.Builder{}
	for _, block := range blocks {
		said.WriteString(block.text)
		said.WriteString(block.after)
	}
	return said.String()
}

// A paragraph, heading, list item or table row, and the line breaks after it.
type harnessOwnTextBlock struct {
	text  string
	after string
}

func harnessOwnTextBlocks(text string) []harnessOwnTextBlock {
	blocks := []harnessOwnTextBlock{}
	alone := func(line string) bool { return strings.HasPrefix(line, "#") || strings.HasPrefix(line, "|") }
	for _, line := range strings.SplitAfter(text, "\n") {
		words := strings.TrimRight(line, "\n")
		last := len(blocks) - 1
		switch {
		case last < 0 || words != "" && (1 < len(blocks[last].after) || alone(line) || alone(blocks[last].text) || strings.HasPrefix(line, "- ")):
			blocks = append(blocks, harnessOwnTextBlock{text: words, after: line[len(words):]})
		case words == "":
			blocks[last].after += line
		default:
			blocks[last].text += blocks[last].after + words
			blocks[last].after = line[len(words):]
		}
	}
	return blocks
}

// The sentences of block that name no tool which the agent lacks, "" for none.
func (self *harnessToolSet) ownBlock(block string) string {
	mark := ""
	if rest, item := strings.CutPrefix(block, "- "); item {
		mark, block = "- ", rest
	}
	said := strings.Builder{}
	opens, has := true, false
	for i, sentence := range harnessSentences(block) {
		lacks := false
		for _, name := range harnessOwnTextTools(sentence) {
			if _, _, ok := self.tool(name); ok {
				has = true
			} else {
				lacks = true
			}
		}
		if lacks {
			opens = opens && i != 0
			continue
		}
		said.WriteString(sentence)
	}
	if text := strings.TrimRight(said.String(), " \n"); text != "" && (opens || has) {
		return mark + text
	}
	return ""
}

// The tools that a text of ours names. A word that no tool is registered by, such as a field's name, is none.
func harnessOwnTextTools(text string) []string {
	names := []string{}
	for _, found := range harnessOwnTextTool.FindAllStringSubmatch(text, -1) {
		name := found[0]
		if found[1] != "" {
			name = found[1]
		}
		if harnessToolSpecs[name] != nil {
			names = append(names, name)
		}
	}
	return names
}

// The sentences of a paragraph, each with the space after it. What stands between backquotes ends none.
func harnessSentences(text string) []string {
	sentences := []string{}
	start, quoted := 0, false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '`':
			quoted = !quoted
		case '.', '!', '?':
			end := i + 1
			for end < len(text) && strings.IndexByte("*)\"'", text[end]) != -1 {
				end++
			}
			next := end
			for next < len(text) && (text[next] == ' ' || text[next] == '\n') {
				next++
			}
			if quoted || next == end && end < len(text) {
				continue
			}
			sentences = append(sentences, text[start:next])
			start, i = next, next-1
		}
	}
	if start < len(text) {
		sentences = append(sentences, text[start:])
	}
	return sentences
}
