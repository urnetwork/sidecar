package bash

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// rg over a pipe and over a script's files, as ripgrep 15 prints it into a pipe.
func TestRgOverPipesAndFiles(t *testing.T) {
	const files = `mkdir -p /w/src/.hidden /w/docs; cd /w
printf 'func Trim() {}\nfunc trimWick() {}\n' > src/lamp.go; printf 'Trim the wick\n12 lamps\n' > docs/lamp.md
printf 'Trim\n' > src/.hidden/x; printf 'Trim\n' > .env; printf 'Trim\0x\n' > src/lamp.bin
`
	for _, one := range []struct {
		script string
		stdout string
		stderr string
		status int
	}{
		{script: `printf 'a1\nb\nc3\n' | rg '\d'`, stdout: "a1\nc3\n"},
		{script: `cat docs/lamp.md | rg -n lamps`, stdout: "2:12 lamps\n"},
		{script: `echo wick | { rg -c wick; }`, stdout: "1\n"},
		{script: `rg Trim | sort`, stdout: "docs/lamp.md:Trim the wick\nsrc/lamp.go:func Trim() {}\n"},
		{script: `rg -n Trim src`, stdout: "src/lamp.go:1:func Trim() {}\n"},
		{script: `rg Trim src/lamp.go`, stdout: "func Trim() {}\n"},
		{script: `rg -S trim src docs -l | sort`, stdout: "docs/lamp.md\nsrc/lamp.go\n"},
		{script: `rg -S Trim -l src docs | sort; rg -i TRIM -tgo -l`, stdout: "docs/lamp.md\nsrc/lamp.go\nsrc/lamp.go\n"},
		{script: `rg Trim -g '*.md'; rg Trim -g '!*.md'`, stdout: "docs/lamp.md:Trim the wick\nsrc/lamp.go:func Trim() {}\n"},
		{script: `rg --hidden -l Trim | sort`, stdout: ".env\ndocs/lamp.md\nsrc/.hidden/x\nsrc/lamp.go\n"},
		{script: `rg -F 'Trim()' -o`, stdout: "src/lamp.go:Trim()\n"},
		{script: `rg -e wick -e lamps docs -c`, stdout: "docs/lamp.md:2\n"},
		{script: `rg zebra`, status: 1},
		{script: `rg '(' docs`, status: 2, stderr: "rg: "},
		{script: `rg --json Trim src | jq -r 'select(.type == "match").data.lines.text'`, stdout: "func Trim() {}\n\n"},
		{script: `rg -r x Trim src`, stdout: "src/lamp.go:func x() {}\n"},
		{script: `rg --files | sort; rg --files -g '!docs' -g '!*.bin'`, stdout: "docs/lamp.md\nsrc/lamp.bin\nsrc/lamp.go\nsrc/lamp.go\n"},
		{script: `rg --debug Trim`, status: 2, stderr: "rg: --debug isn't supported here"},
		{script: `rg`, status: 2, stderr: "rg: ripgrep requires at least one pattern to execute a search"},
	} {
		stdout, stderr := &bytes.Buffer{}, &bytes.Buffer{}
		now := func() time.Time { return time.UnixMilli(1800000000000) }
		status, err := Run(t.Context(), &Args{Files: NewMemoryFiles(DefaultSettings(), now), Dir: "/", Stdin: strings.NewReader("Trim of the script's own input\n"), Stdout: stdout, Stderr: stderr, Now: now}, files+one.script)
		if err != nil || status != one.status || stdout.String() != one.stdout || !strings.HasPrefix(stderr.String(), one.stderr) || one.stderr == "" && stderr.Len() != 0 {
			t.Errorf("%s\nstatus %d, %v\nprinted %q\nwant    %q\nsaid %q", one.script, status, err, stdout, one.stdout, stderr)
		}
	}
}

// Whose rg answers goes by where all of a call's files are.
func TestRgIsOfAFolder(t *testing.T) {
	for _, one := range []struct {
		dir   string
		input bool
		args  string
		is    bool
	}{
		{dir: "/evs/notes", args: "wick", is: true}, {dir: "/evs/notes", input: true, args: "wick", is: false}, {dir: "/tmp", args: "wick", is: false},
		{dir: "/tmp", args: "wick /evs/notes /evs", is: true}, {dir: "/tmp", args: "wick /evs/notes /tmp/a", is: false}, {dir: "/evs", args: "-n -g *.go wick .", is: true},
		{dir: "/tmp", args: "wick ur://plum-home/x", is: true}, {dir: "/evs", args: "wick -", is: false}, {dir: "/evs", args: "-e wick notes", is: true}, {dir: "/tmp", args: "wick /evsother", is: false},
	} {
		call := &Call{Name: "rg", Dir: one.dir, Args: strings.Fields(one.args), Settings: DefaultSettings(), hasInput: one.input}
		if is := RgIsOf(call, "/evs"); is != one.is {
			t.Errorf("in %s, piped %t: rg %s: %t", one.dir, one.input, one.args, is)
		}
	}
}
