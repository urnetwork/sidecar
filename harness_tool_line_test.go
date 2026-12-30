//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

const testToolLineNote = `"args" as the words of its line`

// SKL-19. A whole command line where a tool takes its words one by one is taken apart as a shell does it, wherever the
// program's options and its command stand, and a list whose words are single stays as it is.
func TestCommandLineInOneWord(t *testing.T) {
	const schema = `{"type":"object","properties":{"args":{"type":"array","items":{"type":"string"}}},"required":["args"],"additionalProperties":false}`
	for tool, readings := range map[string][]testToolReading{
		HarnessToolGit: {
			{args: `{"args":["-C /evs/boat add ."]}`, want: `{"args":["-C","/evs/boat","add","."]}`, note: testToolLineNote},
			{args: `{"args":["-C /evs/boat commit -m \"Mend the 'old' sail\""]}`, want: `{"args":["-C","/evs/boat","commit","-m","Mend the 'old' sail"]}`, note: testToolLineNote},
			{args: `{"args":["commit -m \"A sail\n\nand a \\\"rope\\\", $3\""]}`, want: `{"args":["commit","-m","A sail\n\nand a \"rope\", $3"]}`, note: testToolLineNote},
			{args: `{"args":"commit -m 'A sail\n\nand a rope'"}`, want: `{"args":["commit","-m","A sail\n\nand a rope"]}`, note: testToolLineNote},
			{args: `{"args":["git status -s"]}`, want: `{"args":["status","-s"]}`, note: testToolLineNote},
			{args: `{"args":["ur git status -s"]}`, want: `{"args":["status","-s"]}`, note: testToolLineNote},
			{args: `{"args":["git","log --oneline"]}`, want: `{"args":["log","--oneline"]}`, note: testToolLineNote},
			{args: `{"args":["-C /evs/boat","commit -m","two words"]}`, want: `{"args":["-C","/evs/boat","commit","-m","two words"]}`, note: testToolLineNote},
			{args: `{"args":["-C","/evs/boat","add docs/*.md 'a b.md'"]}`, want: `{"args":["-C","/evs/boat","add","docs/*.md","a b.md"]}`, note: testToolLineNote},
			{args: `{"args":["--no-pager log -n 2"]}`, want: `{"args":["--no-pager","log","-n","2"]}`, note: testToolLineNote},
			{args: `{"args":["-Cboat status"]}`, want: `{"args":["-Cboat","status"]}`, note: testToolLineNote},
			{args: `{"args":["show HEAD~1 main@{0}"]}`, want: `{"args":["show","HEAD~1","main@{0}"]}`, note: testToolLineNote},

			// single words, whatever they hold
			{args: `{"args":["commit","-m","add a b"]}`},
			{args: `{"args":["commit","-m","-C /evs/boat add ."]}`},
			{args: `{"args":["add","git notes.md","commit -m x"]}`},
			{args: `{"args":["-C","/evs/add boat","status"]}`},
			{args: `{"args":["-C/evs/old boat","status"]}`},
			{args: `{"args":["--git-dir=/evs/old boat","status"]}`},
			{args: `{"args":["mend the sail"]}`},
			{args: `{"args":["commit -m ⟦ask:text:Why⟧"]}`},

			// what can't be read by itself is refused, with the call as it would be taken
			{args: `{"args":["-C /evs/boat commit -m \"Mend it"]}`,
				refused: `"args" has a whole command line in one text, whose quotation mark " is never closed. Give each word by itself: {"args":["-C","/evs/boat","commit","-m","Mend it"]}`},
			{args: `{"args":["commit -m Mend what doesn't hold"]}`, refused: `whose quotation mark ' is never closed. Give each word by itself: {"args":["commit","-m","Mend what doesn't hold"]}`},
			{args: `{"args":["git commit --message=\"Mend it","boat.md"]}`, refused: `{"args":["commit","--message=Mend it","boat.md"]}`},
			{args: `{"args":"add . && git commit -m \"Mend it\""}`, refused: `with && in it, and there is no shell for that here: one call is one command. Give each word by itself: {"args":["add","."]}`},
			{args: `{"args":["add .\ncommit -m x"]}`, refused: `that goes on in a second line, and one call is one command. Give each word by itself: {"args":["add","."]}`},
			{args: `{"args":["commit -m \"$(cat note.txt)\""]}`, refused: `with $( in it, and there is no shell here to put a value in: write the value itself.`},
		},
		HarnessToolJj: {
			{args: `{"args":["-R /evs/boat describe -m \"Two words\""]}`, want: `{"args":["-R","/evs/boat","describe","-m","Two words"]}`, note: testToolLineNote},
			{args: `{"args":["bookmark list"]}`, want: `{"args":["bookmark","list"]}`, note: testToolLineNote},
			{args: `{"args":["log","-r","all() & mine()"]}`},
		},
		"ur": {
			{args: `{"args":["ur evs read /evs/boat/a.md"]}`, want: `{"args":["evs","read","/evs/boat/a.md"]}`, note: testToolLineNote},
			{args: `{"args":["evs read","/evs/boat/a.md"]}`, want: `{"args":["evs","read","/evs/boat/a.md"]}`, note: testToolLineNote},
			{args: `{"args":["search","evs read"]}`},
		},
		// a search's first word may be a pattern with a space in it, and is a line only where the program could do nothing else
		"rg": {
			{args: `{"args":["-n 'two words' /evs/boat"]}`, want: `{"args":["-n","two words","/evs/boat"]}`, note: testToolLineNote},
			{args: `{"args":["-n -i","sail","/evs/boat"]}`, want: `{"args":["-n","-i","sail","/evs/boat"]}`, note: testToolLineNote},
			{args: `{"args":["-e sail /evs/boat"]}`},
			{args: `{"args":["sail /evs/boat"]}`},
			{args: `{"args":["-n","two words","/evs/boat"]}`},
			{args: `{"args":["-n sail|rope /evs/boat"]}`},
			{args: `{"args":["-n \\bsail /evs/boat"]}`},
		},
		"evs_rg": {
			{args: `{"args":["-g *.md sail"]}`, want: `{"args":["-g","*.md","sail"]}`, note: testToolLineNote},
		},
		"grep": {
			{args: `{"args":["-rn sail /evs/boat"]}`, want: `{"args":["-rn","sail","/evs/boat"]}`, note: testToolLineNote},
			{args: `{"args":["-F","-n sail","/evs/boat"]}`},
		},
	} {
		testToolReadings(t, NewToolArguments(tool, []byte(schema), false), readings)
	}
}

// A shell's rules for quotation marks and backslashes, held against what bash makes of the same line.
func TestLineIsReadAsAShellReadsIt(t *testing.T) {
	for line, want := range map[string]string{
		`a  b	c`: "a|b|c", `"a b"c 'd "e"'`: `a bc|d "e"`, `a\ b "c\"d" 'e\f'`: `a b|c"d|e\f`, `"a\nb" "\$x \\ \z"`: `a\nb|$x \ \z`, `'' ""`: "|",
		"a\\\nb \"c\\\nd\"": "ab|cd", `it\'s "it's"`: "it's|it's", "\"a\nb\"": "a\nb", `a#b *.md [x] {y,z}`: "a#b|*.md|[x]|{y,z}", `a\`: `a\`,
	} {
		if read := harnessLineOf(line); read.stop != "" || strings.Join(read.words, "|") != want {
			t.Errorf("%s is read as %q, and stopped at %q", line, read.words, read.stop)
		}
	}
	for line, want := range map[string]string{`a "b`: `"`, `a 'b`: "'", "a | b": "|", "a || b": "||", "a >> b": ">>", "a; b": ";", "a $B": "$", "a `b`": "`", `a "$(b)"`: "$(", "a\nb": "\n"} {
		if read := harnessLineOf(line); read.stop != want || len(read.words) != 1 || line[read.at:read.at+len(want)] != want {
			t.Errorf("%q is read as %q, and stopped at %q", line, read.words, read.stop)
		}
	}
}

// SHL-14. An agent that writes each git command in one word gets from the change to the push as one that writes them apart.
func TestGitTakesItsLineInOneWord(t *testing.T) {
	world := newTestCopiesWorld(t, false)
	agent := world.worker("first")
	agent.call("write", map[string]any{"path": "/evs/boat/src/new.txt", "content": "glass\n"})
	for _, one := range [][2]string{
		{"-C /evs/boat add .", testToolLineNote}, {`-C /evs/boat commit -m "Bring new glass"`, "1 file changed"}, {"-C /evs/boat push", "main -> main"},
		{"-C /evs/boat log -n 1 --format=%s", "Bring new glass\n"},
	} {
		if answer := agent.git(one[0]); !strings.Contains(answer, one[1]) {
			t.Errorf("git %s: %q", one[0], answer)
		}
	}
	if world.version() != 3 {
		t.Errorf("evs is at version %d after the push", world.version())
	}
	// a folder that names no repository is said as it was looked up
	if answer := agent.git("-C", "/evs/boat add .", "status"); !strings.Contains(answer, `no repository has the name or id "boat add .": the nearest is "boat"`) {
		t.Errorf("git in a folder that isn't there: %q", answer)
	}
}
