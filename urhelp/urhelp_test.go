package urhelp

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

const testUsage = "  ur post\n" +
	"  ur post ls [<place>] [--unread] [--limit=<n>] [--network=<net>]\n" +
	"  ur post read <message> [--json] [--network=<net>]\n" +
	"  ur post rule <id> show [--history]\n" +
	"  ur post rule <id> others (on | off)\n" +
	"  ur post mark <message>... (--read | --unread)\n" +
	"  ur post box add <name> [--place[=<where>]]\n" +
	"  ur post box [list]\n" +
	"  ur post take -m <text> [-U<n>] [<rev>..<rev>] ur://<net>/id:<id> < <file>\n" +
	"\nTwo words that are prose.\n"

func testCommand() *Command {
	return NewCommand("post", testUsage, "letters")
}

// Each usage line is with the command its first words select, its options, words and arguments apart.
func TestUsageLinesAreTakenApart(t *testing.T) {
	root := testCommand()
	names := []string{}
	for _, command := range root.All() {
		names = append(names, command.Name())
	}
	if want := []string{"ur post", "ur post ls", "ur post read", "ur post rule", "ur post mark", "ur post box", "ur post box add", "ur post take"}; !slices.Equal(names, want) {
		t.Fatalf("commands %q", names)
	}
	for _, row := range []struct {
		command   string
		form      int
		options   string
		words     string
		arguments string
		fewest    int
		most      int
	}{
		{command: "post ls", options: "--unread --limit=<n> --network=<net>", arguments: "<place>", most: 1},
		{command: "post rule", options: "--history", words: "show", arguments: "<id>", fewest: 2, most: 2},
		{command: "post rule", form: 1, words: "others on off", arguments: "<id>", fewest: 3, most: 3},
		{command: "post mark", options: "--read --unread", arguments: "<message>", fewest: 1, most: -1},
		{command: "post box", most: 1},
		{command: "post box add", options: "--place[=<where>]", arguments: "<name>", fewest: 1, most: 1},
		{command: "post take", options: "-m <text> -U <n>", arguments: "<rev> <net> <id>", fewest: 1, most: 2},
	} {
		command, _ := root.Match(strings.Fields(row.command))
		form := command.Forms[row.form]
		options := []string{}
		for _, option := range form.Options {
			options = append(options, option.Term())
		}
		fewest, most := form.parts.wordCounts()
		if strings.Join(options, " ") != row.options || strings.Join(form.Words, " ") != row.words || strings.Join(form.Arguments, " ") != row.arguments ||
			fewest != row.fewest || most != row.most {
			t.Errorf("%s: %q %q %q, %d to %d words", row.command, options, form.Words, form.Arguments, fewest, most)
		}
	}
}

// The command that words are for is found with options and their values between them.
func TestMatchFindsTheCommand(t *testing.T) {
	root := testCommand()
	for _, row := range []struct {
		args string
		name string
		rest string
	}{
		{args: "post", name: "ur post"},
		{args: "post --network plum-home ls inbox", name: "ur post ls", rest: "inbox"},
		{args: "post --unread ls --limit=3", name: "ur post ls"},
		{args: "post box add --place shed", name: "ur post box add", rest: "shed"},
		{args: "post nothing", name: "ur post", rest: "nothing"},
		{args: "post box -- add", name: "ur post box"},
	} {
		command, rest := root.Match(strings.Fields(row.args))
		if command.Name() != row.name || strings.Join(rest, " ") != row.rest {
			t.Errorf("%q is for %s with %q", row.args, command.Name(), rest)
		}
	}
}

// A wrong use says the one thing that is wrong.
func TestProblemNamesWhatIsWrong(t *testing.T) {
	root := testCommand()
	for _, row := range []struct {
		args string
		want string
	}{
		{args: "post raed x", want: `ur post has no command "raed": did you mean ur post read?`},
		{args: "post sing", want: `ur post has no command "sing": it has ls, read, rule, mark, box and take`},
		{args: "post read", want: "ur post read needs <message>"},
		{args: "post read a b", want: `ur post read takes no more after "a": quote words that belong together`},
		{args: "post read a --jsn", want: "ur post read has no option --jsn: did you mean --json?"},
		{args: "post read a --history", want: "ur post read has no option --history: ur post rule has it"},
		{args: "post read a --json=yes", want: "--json takes no value"},
		{args: "post ls --limit", want: "--limit takes a value: --limit=<n>"},
		{args: "post mark a", want: "ur post mark needs --read or --unread"},
		{args: "post rule 7 others", want: "ur post rule needs on or off"},
		{args: "post mark a --read --unread", want: "ur post mark doesn't take these together"},
		{args: "post take", want: "ur post take needs -m=<text>"},
	} {
		args := strings.Fields(row.args)
		command, _ := root.Match(args)
		if said := Problem(root, command, args); said != row.want {
			t.Errorf("%q: %s", row.args, said)
		}
	}
}

// A slip of the hand has its name, and another word has none.
func TestNearest(t *testing.T) {
	names := []string{"install", "install-daemon", "ls", "mail", "search", "web-search", "ip"}
	for word, want := range map[string]string{"mial": "mail", "serach": "search", "web-serch": "web-search", "instal": "install", "install-harness": "", "up": "", "xyzzy": ""} {
		if got := Nearest(word, names); got != want {
			t.Errorf("%s is near to %q", word, got)
		}
	}
}

// Help is asked for by each of its words, and past a lone -- by none.
func TestAsked(t *testing.T) {
	for _, row := range []struct {
		args string
		want bool
	}{{"post -h", true}, {"post ls --help", true}, {"-?", true}, {"post --unread --?", true}, {"post -- -h", false}, {"post help", false}, {"", false}} {
		if got := Asked(strings.Fields(row.args)); got != row.want {
			t.Errorf("%q asks: %t", row.args, got)
		}
	}
}

const testText = `ur post read: one letter

Prints it.
It marks nothing.

Options:
  <message>  the id that ur post ls shows, which is long enough to go on in a second line of the page
  -m <text>, --message=<text>
      two names

Examples:
  ur post read 7
      the seventh

See also:
  ur post ls
`

// A text and the usage make the page, with the options that only the shared texts explain.
func TestPage(t *testing.T) {
	book, err := ReadBook(fstest.MapFS{
		"post_read.txt": {Data: []byte(testText)},
		"post_ls.txt":   {Data: []byte("ur post ls: the letters\n\nLists them.\n")},
		"_options.txt":  {Data: []byte("Options:\n  --network=<net>  which network\n  --json  for a program\n")},
	})
	if err != nil {
		t.Fatal(err)
	}
	root := testCommand()
	command, _ := root.Match([]string{"post", "read"})
	want := `ur post read: one letter

Usage:
  ur post read <message> [--json] [--network=<net>]

Prints it.
It marks nothing.

Options:
  <message>        the id that ur post ls shows, which is long enough to go on
                   in a second line of the page
  --json           for a program
  --network=<net>  which network

Examples:
  ur post read 7  the seventh

See also:
  ur post ls  the letters
`
	if page := book.Page(root, command); page != want {
		t.Errorf("the page:\n%s", page)
	}
	page := book.Page(root, root)
	if !strings.HasPrefix(page, "ur post: letters\n\nUsage:\n  ur post\n\nCommands:\n  ls    the letters\n  read  one letter\n  rule\n") ||
		!strings.HasSuffix(page, "\nur post <command> -h tells about one of them.\n") {
		t.Errorf("the page of the commands:\n%s", page)
	}
}

// What a file has wrong is named with its line.
func TestReadTextNamesEachProblem(t *testing.T) {
	for _, row := range []struct {
		text string
		want string
	}{
		{text: "ur post: letters\n\nSaid.\n", want: `post_read.txt:1: the first line has to be "ur post read:" and what it is for`},
		{text: "ur post read: one\n\nUsage:\n  ur post read\n", want: "post_read.txt:3: no Usage: ur puts its own in"},
		{text: "ur post read: one\n\nExamples:\n  ur post read 7\n      it\n\nOptions:\n  --json  x\n", want: `post_read.txt:7: "Options:" comes twice or too late: the order is Commands: Options: Examples: See also:`},
		{text: "ur post read: one\n\nOptions:\n--json  x\n", want: "post_read.txt:4: a line of a list begins two spaces in, and what goes on with it further in"},
		{text: "ur post read: one\n\nOptions:\n  --json  x\n\nNotes:\n  y\n", want: `post_read.txt:6: no heading "Notes:": a text has Commands: Options: Examples: See also:`},
	} {
		if _, err := readText("post_read.txt", []string{"post", "read"}, row.text); err == nil || err.Error() != row.want {
			t.Errorf("%q: %v", row.text, err)
		}
	}
}

// No line of a usage is wider than a page, and none is cut inside a bracket that fits.
func TestLongUsageGoesOn(t *testing.T) {
	command := NewCommand("post", "  ur post send [--to=<address>]... [--cc=<address>]... [--subject=<text>] [--file=<path>] <a> <b>", "")
	want := "  ur post send [--to=<address>]... [--cc=<address>]... [--subject=<text>]\n      [--file=<path>] <a> <b>\n"
	if usage := command.Commands[0].Usage(); usage != want {
		t.Errorf("the usage:\n%s", usage)
	}
}

// Every text that this build has reads.
func TestEmbeddedTextsRead(t *testing.T) {
	texts, err := embedded.ReadDir("texts")
	if err != nil {
		t.Fatal(err)
	}
	book := Embedded()
	if len(book.Texts)+2 != len(texts) || len(book.Options) == 0 || len(book.Groups) == 0 {
		t.Errorf("%d texts, %d shared options and %d groups of %d files", len(book.Texts), len(book.Options), len(book.Groups), len(texts))
	}
}
