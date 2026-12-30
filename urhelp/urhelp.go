// Package urhelp has what ur says of itself: one text for each command and for each command below it, which ur -h, ur
// help and a wrong use print, for a person and for an agent alike.
//
//	texts/<command>.txt               ur mail: mail.txt
//	texts/<command>_<word>.txt        ur mail address add: mail_address_add.txt; a dash in a word stays: web-search.txt
//	texts/_options.txt                options that mean the same everywhere, such as --network
//	texts/_ur.txt                     ur -h: its first lines, the groups with their commands, and the options of all
//
// A text has no usage lines and no list of the commands below it. The program has those, and the page is made of both:
//
//	ur mail read: one message, with the files it carries
//
//	One to four short sentences, at most 80 columns wide, as they are to print.
//
//	Options:
//	  <message>          the id that ur mail ls shows first on each line
//	  --json             ...
//
//	Examples:
//	  ur mail read 01a2c0c8-cf40-cc73-c035-5bf388cf31d4
//	      what it does
//
//	See also:
//	  ur mail save
//
// An entry begins two spaces in. Its text is on the same line after two spaces or more, or on the next ones, further in.
// The page puts the entries in columns and wraps them.
//
//   - Options has each option of the command's own usage lines, each fixed word there past the command's, and each of its
//     arguments, unless the sentences name that. An option or argument that means the same in several commands may stand
//     once in the text of the command above them, and --network and --json stand in _options.txt.
//   - Commands, before Options, is for the fixed words that act as commands and come after an argument, as the show of ur
//     evs rules <repo_id> show. The other commands list themselves, each with the first line of its own text.
//   - See also has commands alone. The page adds what each is for.
//
// The package knows no command: whoever prints gives the usage lines (NewCommand). urhelptest says what a text lacks.
package urhelp

import (
	"embed"
	"io/fs"
	"path"
	"strings"
	"sync"
)

//go:embed texts/*.txt
var embedded embed.FS

const (
	// How wide a page is.
	PageWidth = 80

	textSuffix   = ".txt"
	sharedPrefix = "_"
	optionsName  = "_options"
	programName  = "_ur"
)

// The words that ask for help.
var helpWords = []string{"-h", "--help", "-?", "--?"}

// The texts that this build has. A text that doesn't read is a mistake of ours, which the tests find: it is left out.
var Embedded = sync.OnceValue(func() *Book {
	texts, _ := fs.Sub(embedded, "texts")
	book, _ := ReadBook(texts)
	return book
})

// Whether word asks for help wherever it stands.
func isHelpWord(word string) bool {
	for _, help := range helpWords {
		if word == help {
			return true
		}
	}
	return false
}

// Whether args ask for help before a lone --.
func Asked(args []string) bool {
	for _, word := range args {
		if word == "--" {
			return false
		}
		if isHelpWord(word) {
			return true
		}
	}
	return false
}

// The file of a command's text.
func FileName(command []string) string {
	return strings.Join(command, "_") + textSuffix
}

// Every text, by its command's words with a space between them.
type Book struct {
	Texts map[string]*Text
	// Options that mean the same everywhere.
	Options []*Entry
	// The first lines of ur -h, without its usage and commands.
	Program *Text
	// The commands of ur -h.
	Groups []*Group
}

// One heading of ur -h.
type Group struct {
	Title string
	// The first word of each command.
	Names []string
}

// Reads a folder of texts. Beside an error the book has what did read.
func ReadBook(folder fs.FS) (*Book, error) {
	book := &Book{Texts: map[string]*Text{}, Program: &Text{}}
	names, err := fs.Glob(folder, "*"+textSuffix)
	problems := &readErrors{}
	problems.add(err)
	for _, name := range names {
		content, err := fs.ReadFile(folder, name)
		if err != nil {
			problems.add(err)
			continue
		}
		key := strings.TrimSuffix(path.Base(name), textSuffix)
		switch {
		case key == optionsName:
			text, err := readText(name, nil, string(content))
			problems.add(err)
			book.Options = text.Options
		case key == programName:
			book.Program, book.Groups, err = readProgram(name, string(content))
			problems.add(err)
		case strings.HasPrefix(key, sharedPrefix):
			problems.add(&TextError{File: name, Problem: "no text of ur begins with _ but _ur.txt and _options.txt"})
		default:
			command := strings.Split(key, "_")
			text, err := readText(name, command, string(content))
			problems.add(err)
			book.Texts[strings.Join(command, " ")] = text
		}
	}
	return book, problems.joined()
}

// command's text, nil where it has none yet.
func (self *Book) Text(command []string) *Text {
	return self.Texts[strings.Join(command, " ")]
}
