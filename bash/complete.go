package bash

import (
	"context"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What may stand at the end of a command that is being typed.
type Completion struct {
	// Where the word begins that a choice takes the place of, in bytes of the text.
	Begin   int
	Choices []*CompletionChoice
}

type CompletionChoice struct {
	// The word as a command has it, quoted where it has to be, up to the end of what is known: a folder ends with "/".
	Text string
	// Its last part alone, for a list.
	Shown string
	// The word is over with it, so that a space or the closing quote may follow.
	Ends string
}

// What the word at the end of a text is.
type wordAtEnd struct {
	begin int
	// Its value so far, and the quote it is within, 0 for none.
	value []byte
	quote byte
	// A part of it is known only once the command runs, as $x.
	isUnknown bool
	// It names a command, or a file that a redirection opens.
	isCommand, isFile bool
	// The words of its command before it.
	before []string
}

// A word that a $( ) or ` ` stands in, and what ends that.
type wordAround struct {
	word   *wordAtEnd
	closer byte
}

// Finds the word that a text ends in, as far as a person types one: it knows quotes, operators and $( ), and nothing of
// here-documents or arithmetic. ok is false in a comment.
func readWordAtEnd(text string) (word *wordAtEnd, ok bool) {
	word = &wordAtEnd{isCommand: true}
	around, started := []wordAround{}, false
	isClosedBy := func(c byte) bool { return 0 < len(around) && around[len(around)-1].closer == c }
	end := func(at int) {
		if started && word.isFile {
			word.isFile = false
		} else if started {
			value := string(word.value)
			name, _, isAssignment := strings.Cut(value, "=")
			if goesOn := isAssignment && isVariableName(strings.TrimSuffix(name, "+")) || slices.Contains(wordsBeforeCommands, value); !word.isCommand || !goesOn {
				word.isCommand, word.before = false, append(word.before, value)
			}
		}
		started = false
		word.begin, word.value, word.quote, word.isUnknown = at, nil, 0, false
	}
	next := func(at int) {
		end(at)
		word.isCommand, word.before, word.isFile = true, nil, false
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '\\' && word.quote != '\'':
			started = true
			if i+1 == len(text) {
				word.isUnknown = true
				continue
			}
			if i++; word.quote == '"' && !strings.ContainsRune("\"\\$`", rune(text[i])) {
				word.value = append(word.value, '\\')
			}
			word.value = append(word.value, text[i])
		case word.quote != 0 && c == word.quote:
			word.quote = 0
		case word.quote == '\'':
			word.value = append(word.value, c)
		case c == '`' && isClosedBy('`'), c == ')' && word.quote == 0 && isClosedBy(')'):
			word, around, started = around[len(around)-1].word, around[:len(around)-1], true
		case c == '`', strings.HasPrefix(text[i:], "$("):
			word.isUnknown = true
			closer := byte('`')
			if c == '$' {
				closer = ')'
				i++
			}
			around, started = append(around, wordAround{word: word, closer: closer}), false
			word = &wordAtEnd{isCommand: true, begin: i + 1}
		case c == '$':
			started, word.isUnknown = true, true
		case word.quote == '"':
			word.value = append(word.value, c)
		case c == '"' || c == '\'':
			started, word.quote = true, c
		case c == ' ' || c == '\t':
			end(i + 1)
		case strings.IndexByte("\n;|&()", c) >= 0:
			next(i + 1)
		case c == '<' || c == '>':
			end(i + 1)
			word.isFile = true
		case c == '#' && !started:
			after := strings.IndexByte(text[i:], '\n')
			if after < 0 {
				return nil, false
			}
			i += after
			next(i + 1)
		default:
			started = true
			word.value = append(word.value, c)
		}
	}
	return word, true
}

// Words that a command still follows.
var wordsBeforeCommands = []string{"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time"}

// Words of the language, and builtins that the interpreter alone knows.
var typedWords = []string{"case", "declare", "do", "done", "elif", "else", "esac", "export", "fi", "for", "function", "if", "in", "let", "local", "readonly", "select", "then", "time", "typeset", "until", "while"}

// What the word that a text ends in may become: a command where one is named, and else a file or folder of the script's.
// words answers what else may stand after a command's words, nil for a command whose words are files. Nothing is changed,
// and ctx bounds how long a folder is waited for.
func (self *Session) Complete(ctx context.Context, text string, words func(before []string) []string) *Completion {
	word, ok := readWordAtEnd(text)
	if !ok || word.isUnknown || !utf8.Valid(word.value) {
		return &Completion{}
	}
	value := string(word.value)
	found := &Completion{Begin: word.begin}
	if word.isCommand && !word.isFile && !strings.Contains(value, "/") {
		if name, given, isAssignment := strings.Cut(value, "="); isAssignment && isVariableName(name) {
			return self.completeFile(ctx, word, given, len(name)+1)
		}
		if value == "" {
			// every command there is, which help lists better
			return found
		}
		return found.with(word, value, self.commandNames())
	}
	if !word.isCommand && !word.isFile && words != nil {
		if known := words(word.before); known != nil {
			return found.with(word, value, known)
		}
	}
	if option, given, isOption := strings.Cut(value, "="); isOption && strings.HasPrefix(option, "-") && !word.isFile {
		return self.completeFile(ctx, word, given, len(option)+1)
	}
	return self.completeFile(ctx, word, value, 0)
}

// Takes the names that begin as a word does.
func (self *Completion) with(word *wordAtEnd, value string, names []string) *Completion {
	names = slices.Clone(names)
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		if strings.HasPrefix(name, value) {
			self.add(word, name, name, true)
		}
	}
	return self
}

func (self *Completion) add(word *wordAtEnd, value string, shown string, ends bool) {
	if strings.ContainsFunc(value, func(c rune) bool { return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || c == utf8.RuneError }) || word.quote == '\'' && strings.Contains(value, "'") {
		// a name that can't be typed as it is, or would show as another
		return
	}
	choice := &CompletionChoice{Shown: shown}
	switch word.quote {
	case 0:
		choice.Text = backslashed(value, " \t!\"#$&'()*;<>?[\\]^`{|}~")
	case '"':
		choice.Text = `"` + backslashed(value, "\"\\$`")
	default:
		choice.Text = "'" + value
	}
	if ends {
		choice.Ends = " "
		if word.quote != 0 {
			choice.Ends = string(word.quote) + " "
		}
	}
	self.Choices = append(self.Choices, choice)
}

func backslashed(text string, letters string) string {
	out := strings.Builder{}
	for _, c := range text {
		if strings.ContainsRune(letters, c) {
			out.WriteByte('\\')
		}
		out.WriteRune(c)
	}
	return out.String()
}

// The files and folders that a name may become. The word has skipped bytes before it, as --file= has.
func (self *Session) completeFile(ctx context.Context, word *wordAtEnd, value string, skipped int) *Completion {
	found := &Completion{Begin: word.begin}
	before := string(word.value[:skipped])
	folder, begin := path.Split(value)
	files := self.script.files
	entries, err := files.ReadDir(ctx, wholeName(self.Dir(), folder))
	if err != nil {
		return found
	}
	onlyFolders := 0 < len(word.before) && !word.isFile && slices.Contains([]string{"cd", "pushd", "rmdir"}, word.before[0])
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, begin) || strings.HasPrefix(name, ".") && !strings.HasPrefix(begin, ".") {
			continue
		}
		isFolder := entry.IsDir()
		if entry.Type()&fs.ModeSymlink != 0 {
			info, err := files.Stat(ctx, wholeName(self.Dir(), folder+name))
			isFolder = err == nil && info.IsDir()
		}
		if onlyFolders && !isFolder {
			continue
		}
		if isFolder {
			name += "/"
		}
		found.add(word, before+folder+name, name, !isFolder)
	}
	slices.SortFunc(found.Choices, func(a *CompletionChoice, b *CompletionChoice) int { return strings.Compare(a.Shown, b.Shown) })
	return found
}

// Every word that runs something here.
func (self *Session) commandNames() []string {
	names := []string{}
	for name := range self.script.commands {
		if !strings.Contains(name, " ") {
			names = append(names, name)
		}
	}
	for name := range self.script.builtins {
		names = append(names, name)
	}
	for name := range self.script.runner.Funcs {
		names = append(names, name)
	}
	for name := range shellBuiltins {
		names = append(names, name)
	}
	return append(names, typedWords...)
}
