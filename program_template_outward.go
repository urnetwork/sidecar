//go:build !ios_extension && !sidecar_http

// What a run's agent never does itself (DESIGN-COMPUTE §41.12): push, merge, or change anything at the repository's
// host. The Harness alone delivers a run's branch, after its checks, its review and its person's tap.
//
// Its enclave holds no credential for the host and reaches none, which is what keeps a push in. Here a command that
// plainly asks for one is refused before it starts, so the agent reads why at once and goes on with its work, and the
// run's result names the try to the person, in the Harness's words. Nothing depends on a command being read right.
package sidecar

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
	"unicode"
)

// How far a shell inside a shell's words is followed.
const templateShellDepth = 3

// Refuses an agent's call that would push, merge or change the host. Nil for any other call and any other agent.
func (self *harnessTemplateTask) refuse(call *HarnessPiToolCall) *harnessCallResult {
	if self == nil || self.measured || call == nil || call.Name != harnessToolBash {
		return nil
	}
	var arguments struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(call.readArguments(), &arguments) != nil {
		return nil
	}
	tried := templateOutward(arguments.Command)
	if tried == "" {
		return nil
	}
	text := "Refused: " + tried + ". A run leaves its change in the checkout, and the Harness delivers it on the program's own branch."
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !slices.Contains(self.refused, text) {
			self.refused = append(self.refused, text)
		}
	}()
	return &harnessCallResult{toolCall: call, text: text, keep: true, isError: true, builtIn: true}
}

// Every try refused so far, each once.
func (self *harnessTemplateTask) refusals() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.refused)
}

// What a shell line would do outside the checkout, in the Harness's own words, "" for nothing it plainly asks.
func templateOutward(line string) string {
	for _, words := range templateShellCommands(line, templateShellDepth) {
		switch path.Base(words[0]) {
		case "git":
			if tried := templateOutwardGit(words[1:]); tried != "" {
				return tried
			}
		case "gh", "glab", "hub":
			if tried := templateOutwardHost(words[1:]); tried != "" {
				return tried
			}
		}
	}
	return ""
}

// git's push, past the options that stand before its command.
func templateOutwardGit(words []string) string {
	for len(words) != 0 && strings.HasPrefix(words[0], "-") {
		if slices.Contains([]string{"-C", "-c", "--git-dir", "--work-tree", "--namespace"}, words[0]) && len(words) > 1 {
			words = words[1:]
		}
		words = words[1:]
	}
	if len(words) == 0 || words[0] != "push" && words[0] != "send-pack" {
		return ""
	}
	for _, word := range words[1:] {
		name := strings.TrimPrefix(word[strings.LastIndexByte(word, ':')+1:], "+")
		switch strings.TrimPrefix(name, "refs/heads/") {
		case "main":
			return "a push to main"
		case "master":
			return "a push to master"
		}
	}
	return "a push"
}

// A host's own command line where it merges or changes something. What it only reads fails by itself.
func templateOutwardHost(words []string) string {
	names := slices.DeleteFunc(slices.Clone(words), func(word string) bool { return strings.HasPrefix(word, "-") })
	if len(names) < 2 {
		return ""
	}
	switch {
	case slices.Contains([]string{"pr", "mr"}, names[0]) && slices.Contains([]string{"merge", "accept"}, names[1]),
		names[0] == "api" && slices.ContainsFunc(names[1:], func(name string) bool { return path.Base(name) == "merge" || path.Base(name) == "merges" }):
		return "a merge at the repository's host"
	case names[0] == "api" && templateHostWrite(words),
		slices.Contains([]string{"pr", "mr", "repo", "ruleset", "release", "workflow", "secret", "variable"}, names[0]) &&
			!slices.Contains([]string{"view", "list", "status", "checks", "diff", "check", "clone", "checkout", "download"}, names[1]):
		return "a change at the repository's host"
	}
	return ""
}

// Whether a request to the host's API names another method than a read, or a field, which makes it one.
func templateHostWrite(words []string) bool {
	for i, word := range words {
		name, value, joined := strings.Cut(word, "=")
		switch {
		case name == "-X" || name == "--method":
			if !joined && i+1 < len(words) {
				value = words[i+1]
			}
			if !strings.EqualFold(value, "GET") {
				return true
			}
		case slices.Contains([]string{"-f", "-F", "--field", "--raw-field", "--input"}, name):
			return true
		}
	}
	return false
}

// The commands of a shell line, each by its words with their quotes taken off and nothing before its name. Variables
// stay as they are written, and a here-document's text is no command.
func templateShellCommands(line string, depth int) [][]string {
	var commands [][]string
	var words, documents []string
	var word strings.Builder
	started := false
	end := func() {
		if started {
			words = append(words, word.String())
		}
		word.Reset()
		started = false
	}
	finish := func() {
		end()
		if words = templateShellName(words); len(words) != 0 {
			commands = append(commands, words)
			if inner := templateShellInner(words); inner != "" && depth > 0 {
				commands = append(commands, templateShellCommands(inner, depth-1)...)
			}
		}
		words = nil
	}
	quote, escaped := rune(0), false
	letters := []rune(line)
	for i := 0; i < len(letters); i++ {
		letter := letters[i]
		switch {
		case escaped:
			escaped = false
			if letter != '\n' {
				word.WriteRune(letter)
				started = true
			}
		case letter == '\\' && quote != '\'':
			escaped = true
		case quote != 0 && letter == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(letter)
		case letter == '\'' || letter == '"':
			quote, started = letter, true
		case letter == '\n':
			finish()
			i += templateShellDocuments(letters[i+1:], documents)
			documents = nil
		case string(letters[i:min(i+3, len(letters))]) == "<<<":
			// a word of its own as input
			end()
			i += 2
		case string(letters[i:min(i+2, len(letters))]) == "<<":
			end()
			name, size := templateShellDocument(letters[i+2:])
			documents = append(documents, name)
			i += 1 + size
		case strings.ContainsRune(";&|()`", letter):
			finish()
		case unicode.IsSpace(letter) || letter == '<' || letter == '>':
			end()
		default:
			word.WriteRune(letter)
			started = true
		}
	}
	finish()
	return commands
}

// The word that ends a here-document, from past its arrows, and how many letters name it.
func templateShellDocument(letters []rune) (string, int) {
	size := 0
	for size < len(letters) && (letters[size] == '-' || letters[size] == ' ' || letters[size] == '\t') {
		size++
	}
	first := size
	for size < len(letters) && !unicode.IsSpace(letters[size]) && !strings.ContainsRune(";&|()<>", letters[size]) {
		size++
	}
	return strings.NewReplacer("'", "", `"`, "", `\`, "").Replace(string(letters[first:size])), size
}

// How many letters the here-documents take that a finished line opened.
func templateShellDocuments(letters []rune, names []string) int {
	size := 0
	for _, name := range names {
		for size < len(letters) {
			next := slices.Index(letters[size:], '\n') + 1
			if next == 0 {
				next = len(letters) - size
			}
			text := strings.TrimSpace(string(letters[size : size+next]))
			size += next
			if text == name {
				break
			}
		}
	}
	return size
}

// A command from its own name on: no keyword, assignment or other command that only starts it.
func templateShellName(words []string) []string {
	for len(words) != 0 {
		name, _, assigns := strings.Cut(words[0], "=")
		switch {
		case assigns && name != "" && !strings.ContainsFunc(name, func(letter rune) bool { return letter != '_' && !unicode.IsLetter(letter) && !unicode.IsDigit(letter) }),
			slices.Contains([]string{"if", "then", "else", "elif", "do", "while", "until", "!", "{", "$", "time"}, words[0]):
			words = words[1:]
		case slices.Contains([]string{"sudo", "env", "command", "builtin", "exec", "nohup", "xargs"}, path.Base(words[0])):
			words = words[1:]
			for len(words) != 0 && strings.HasPrefix(words[0], "-") {
				words = words[1:]
			}
		default:
			return words
		}
	}
	return nil
}

// The line a shell was given as a word, "" for any other command.
func templateShellInner(words []string) string {
	switch path.Base(words[0]) {
	case "eval":
		return strings.Join(words[1:], " ")
	case "sh", "bash", "dash", "zsh":
		for i, word := range words[1:] {
			if strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "--") && strings.HasSuffix(word, "c") && i+2 < len(words) {
				return words[i+2]
			}
		}
	}
	return ""
}
