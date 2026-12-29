package urhelptest

import (
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/urnetwork/sidecar/urhelp"
)

const testUsage = "  ur post ls [--unread] [--limit=<n>]\n  ur post read <message> [(keep | drop)]\n  ur post lock"

// The findings of one text beside others that have nothing wrong.
func testFindings(t *testing.T, name string, text string) string {
	t.Helper()
	files := fstest.MapFS{
		"_ur.txt":       {Data: []byte("ur: a program\n\nLetters:\n  post\n")},
		"_options.txt":  {Data: []byte("Options:\n  --json  for a program\n")},
		"post.txt":      {Data: []byte("ur post: letters\n\nSaid.\n\nExamples:\n  ur post ls\n      them\n  ur post lock\n      it\n")},
		"post_lock.txt": {Data: []byte("ur post lock: shut the box\n\nSaid.\n\nExamples:\n  ur post lock\n      shuts it\n")},
		"post_ls.txt":   {Data: []byte("ur post ls: the letters\n\nSaid.\n\nOptions:\n  --unread  some\n  --limit=<n>  how many\n\nExamples:\n  ur post ls\n      all\n  ur post ls --unread | wc -l\n      a count\n")},
		"post_read.txt": {Data: []byte("ur post read: one letter\n\nPrints <message>.\n\nOptions:\n  keep | drop  what then\n\nExamples:\n  ur post read 7\n      one\n  ur post read 7 keep\n      it stays\n")},
	}
	files[name] = &fstest.MapFile{Data: []byte(text)}
	if text == "" {
		delete(files, name)
	}
	book, err := urhelp.ReadBook(files)
	commands := Commands([]*Usage{{Name: "post", Usage: testUsage, Summary: "letters"}})
	said := []string{}
	for _, finding := range Check(&Args{Book: book, ReadErr: err, Commands: commands, Parse: func(words []string) error {
		if words[len(words)-1] == "wrong" {
			return errors.New("not that")
		}
		return nil
	}}) {
		said = append(said, finding.String())
	}
	return strings.Join(said, "\n")
}

// Texts that have all of it have no finding, and each thing that one lacks or has wrong is one.
func TestCheckFindsWhatATextLacks(t *testing.T) {
	const start = "ur post ls: the letters\n\nSaid.\n\n"
	const options = "Options:\n  --unread  some\n  --limit=<n>  how many\n\n"
	const examples = "Examples:\n  ur post ls\n      all\n  ur post ls --unread\n      some\n"
	for _, row := range []struct {
		name string
		text string
		want string
	}{
		{name: "post_ls.txt", text: start + options + examples},
		{name: "post_ls.txt", want: "post_ls.txt: no text: ur post ls"},
		{name: "post_send.txt", text: "ur post send: write\n\nSaid.\n", want: "post_send.txt: unknown: there is no command ur post send"},
		{name: "post_ls.txt", text: start + "Options:\n  --unread  some\n\n" + examples, want: "post_ls.txt: missing: an option without its entry under Options: --limit"},
		{name: "post_ls.txt", text: start + strings.Replace(options, "--limit=<n>", "--limit", 1) + examples, want: "post_ls.txt:7: missing: --limit without the form of its value: --limit=<n>"},
		{name: "post_ls.txt", text: start + options + strings.Replace(examples, "--unread", "wrong", 1), want: "post_ls.txt:12: not parsed: not that"},
		{name: "post_ls.txt", text: start + options + strings.Replace(examples, "ls --unread", "read <message>", 1), want: "post_ls.txt:12: form: an example works as it stands, with a made-up value for each <name>\npost_ls.txt:12: form: the example has no ur post ls"},
		{name: "post_ls.txt", text: start + options + "Examples:\n  ur post ls\n      all\n", want: "post_ls.txt: missing: 1 examples: at least 2"},
		{name: "post_ls.txt", text: start + options + examples + "\nSee also:\n  ur post sing\n", want: "post_ls.txt: unknown: See also names ur post sing, which isn't there"},
		{name: "post_ls.txt", text: strings.Replace(start, "Said.", strings.Repeat("wide ", 17), 1) + options + examples, want: "post_ls.txt: too wide: 84 columns, at most 80: \"" + strings.TrimSpace(strings.Repeat("wide ", 17)) + "\""},
		{name: "post_ls.txt", text: strings.Replace(start, "Said.", "The daemon does it.", 1) + options + examples, want: "post_ls.txt: form: says daemon, where ur will do"},
		{name: "post_read.txt", text: "ur post read: one letter\n\nPrints it.\n\nExamples:\n  ur post read 7\n      one\n  ur post read 8\n      it\n",
			want: "post_read.txt: missing: a word of the usage without its entry under Commands or Options: keep\npost_read.txt: missing: a word of the usage without its entry under Commands or Options: drop\n" +
				"post_read.txt: missing: an argument without its entry under Options, or its name in the sentences: <message>"},
		{name: "_ur.txt", text: "ur: a program\n\nLetters:\n  pots\n", want: "_ur.txt: unknown: \"Letters\" names ur pots, which isn't there\n_ur.txt: missing: no group has ur post"},
	} {
		if said := testFindings(t, row.name, row.text); said != row.want {
			t.Errorf("%s:\n%s\nfound\n%s", row.name, row.text, said)
		}
	}
}

// A shell's line is its commands, without what a redirection names.
func TestSplitLine(t *testing.T) {
	for _, row := range []struct {
		line string
		want string
	}{
		{line: `ur mail send --subject="Two words" 'and three more'`, want: "ur,mail,send,--subject=Two words,and three more"},
		{line: "ur ls --json | jq . > out.json 2>&1", want: "ur,ls,--json|jq,.|1"},
		{line: `ur evs write /evs/house/a.txt < notes.txt && echo it\'s`, want: "ur,evs,write,/evs/house/a.txt||echo,it's"},
	} {
		commands, err := splitLine(row.line)
		said := []string{}
		for _, words := range commands {
			said = append(said, strings.Join(words, ","))
		}
		if err != nil || strings.Join(said, "|") != row.want {
			t.Errorf("%q is %q, %v", row.line, said, err)
		}
	}
	if _, err := splitLine(`ur mail search "invoice`); err == nil {
		t.Error("a quote that doesn't end")
	}
}

// An option that git takes in one word with others is known, and one that nobody has isn't.
func TestCheckOptionsReadsGitsShortOnes(t *testing.T) {
	root := urhelp.NewCommand("git", "  ur git commit -m <message> [-a]\n  ur git log [-n <count> | -<count>]\n  ur git diff [-U<n>]", "")
	for line, ok := range map[string]bool{"git commit -am words": true, "git log -5": true, "git diff -U3": true, "git commit -x": false, "git log -am x": false} {
		words := strings.Fields(line)
		command, _ := root.Match(words)
		if err := CheckOptions(root, command, words); (err == nil) != ok {
			t.Errorf("%s: %v", line, err)
		}
	}
}
