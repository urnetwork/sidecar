package bash

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// SHL-23. In an agent's session s of sed takes a number for a whole one and tells of each place that it leaves. A person's
// session, a script file, a sed file and a pattern that says what may stand there have the real sed.
func TestWholeNumbersInAnAgentsReplacements(t *testing.T) {
	const text = `oar 4\noar 41\n14 oar 4, 4.5 and 3.4\n`
	for _, one := range []struct{ script, person, agent, left string }{
		{`sed -i 's/oar 4/net 9/g' a; cat a`, "net 9\nnet 91\n14 net 9, 4.5 and 3.4\n", "net 9\noar 41\n14 net 9, 4.5 and 3.4\n",
			`2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/g'`},
		{`sed -i 's/4/7/g' a; cat a`, "oar 7\noar 71\n17 oar 7, 7.5 and 3.7\n", "oar 7\noar 41\n14 oar 7, 4.5 and 3.4\n",
			"2 \"oar 41\" as \"oar 71\": sed -i 's/[4]/7/g'\n3 \"14 oar 4, 4.5 and 3.4\" as \"17 oar 4, 4.5 and 3.4\": sed -i 's/[4]/7/g'\n" +
				"3 \"14 oar 4, 4.5 and 3.4\" as \"14 oar 4, 7.5 and 3.4\": sed -i 's/[4]/7/g'\n3 \"14 oar 4, 4.5 and 3.4\" as \"14 oar 4, 4.5 and 3.7\": sed -i 's/[4]/7/g'"},
		// without g the real one takes the first of a line, and this the first whole one
		{`sed -i 's/4/7/' a; cat a`, "oar 7\noar 71\n17 oar 4, 4.5 and 3.4\n", "oar 7\noar 41\n14 oar 7, 4.5 and 3.4\n",
			"2 \"oar 41\" as \"oar 71\": sed -i 's/[4]/7/'\n3 \"14 oar 4, 4.5 and 3.4\" as \"17 oar 4, 4.5 and 3.4\": sed -i 's/[4]/7/'"},
		{`sed -i -E 's|4( ?)|7\1|; s|oar 4|x|' a; sed -n 1,2p a`, "oar 7\noar 71\n", "oar 7\noar 71\n",
			`3 "14 oar 4, 4.5 and 3.4" as "17 oar 4, 4.5 and 3.4": sed -i -E 's|[4]( ?)|7\1|'`},
		{`sed -i 's/oar \x34/net 9/' a; sed -n 2p a`, "net 91\n", "oar 41\n", `2 "oar 41" as "net 91": `},
		{`sed -i '2s/4/7/' a; sed -n 2p a`, "oar 71\n", "oar 41\n", `2 "oar 41" as "oar 71": `},
		{`sed -i '/oar 41/s//x/;/^oar 4/s//net 9/' a; sed -n 1,2p a`, "net 9\nx\n", "net 9\nx\n", ""},
		{`sed -i 's#^oar 4$#x#;s#^oar#y#' a; sed -n 1,2p a`, "x\ny 41\n", "x\ny 41\n", ""},
		{`sed -i 's/14/7/' a; tail -1 a`, "7 oar 4, 4.5 and 3.4\n", "7 oar 4, 4.5 and 3.4\n", ""},
		{`sed 's/oar 4/net 9/' a | head -2`, "net 9\nnet 91\n", "net 9\noar 41\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/'`},
		{`echo a | xargs sed -i 's/oar 4/net 9/'; sed -n 2p a`, "net 91\n", "oar 41\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/'`},
		{`find a -exec sed -i 's/oar 4/net 9/' {} +; sed -n 2p a`, "net 91\n", "oar 41\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/'`},
		{`find a -type f -print0 | while IFS= read -r -d $'\0' f; do sed -i 's/oar 4/net 9/g' "$f"; done; sed -n 2p a`, "net 91\n", "oar 41\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/g'`},
		{`ls a | while read f; do sed -i 's/oar 4/net 9/' "$f"; done; sed -n 2p a`, "net 91\n", "oar 41\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/'`},
		{`for f in $(grep -l oar a); do sed -i 's/oar 4/net 9/' $f && true; done; sed -n 2p a`, "net 91\n", "oar 41\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/'`},
		{`bash -c "sed -i 's/oar 4/net 9/' a"; sed -n 2p a`, "net 91\n", "oar 41\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/'`},
		{`sed -i 's/oar 4/net 9/' a; sed -i 's/oar [4]/net 9/' a; sed -n 2p a`, "net 91\n", "net 91\n", `2 "oar 41" as "net 91": sed -i 's/oar [4]/net 9/'`},

		// what may stand there is in the pattern
		{`sed -i -E 's/oar 4\b/net 9/' a; sed -n 1,2p a`, "net 9\noar 41\n", "net 9\noar 41\n", ""},
		{`sed -i -E 's/oar (4)/x/' a; sed -n 2p a`, "x1\n", "x1\n", ""},
		{`sed -i -E 's/oar 4+/x/' a; sed -n 2p a`, "x1\n", "x1\n", ""},
		{`sed -i 's/oar 4\|net 5/x/' a; sed -n 2p a`, "x1\n", "x1\n", ""},
		// a pipe's text is no file's
		{`echo 2026 | sed 's/^20//'`, "26\n", "26\n", ""},
		// what was written for the real one
		{`echo 's/oar 4/net 9/' > p; sed -i -f p a; sed -n 2p a`, "net 91\n", "net 91\n", ""},
		{`echo "sed -i 's/oar 4/net 9/' a" > p; bash p; sed -n 2p a`, "net 91\n", "net 91\n", ""},
		{`echo "sed -i 's/oar 4/net 9/' a" > p; bash < p; sed -n 2p a`, "net 91\n", "net 91\n", ""},
		{`echo "mend() { sed -i 's/oar 4/net 9/' a; }" > p; . ./p; mend; sed -n 2p a`, "net 91\n", "net 91\n", ""},
	} {
		for _, isAgents := range []bool{false, true} {
			stdout, stderr, left, want := &bytes.Buffer{}, &bytes.Buffer{}, []string{}, one.person
			args := &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Dir: "/", Stdout: stdout, Stderr: stderr}
			if isAgents {
				want = one.agent
				args.Left = func(one *LeftNumber) {
					left = append(left, fmt.Sprintf("%d %q as %q: %s", one.Number, one.Line, one.Instead, one.Command))
					if one.Name != "/tmp/a" {
						t.Errorf("a place in %s", one.Name)
					}
				}
			}
			_, err := Run(context.Background(), args, "mkdir -p /tmp; cd /tmp; printf '"+text+"' > a; "+one.script)
			if err != nil || stdout.String() != want || stderr.Len() != 0 || isAgents && strings.Join(left, "\n") != one.left {
				t.Errorf("%s, by an agent %v: printed %q, %q, %v, and left\n%s", one.script, isAgents, stdout, stderr, err, strings.Join(left, "\n"))
			}
		}
	}
}

// SHL-23. What an agent types, or gives as an input's text, are its own words too.
func TestWholeNumbersInWhatIsTyped(t *testing.T) {
	leftCount, stdout := 0, &bytes.Buffer{}
	args := &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Dir: "/", Stdout: stdout, Stderr: stdout, IsFile: true, Left: func(*LeftNumber) { leftCount += 1 }}
	const script = "mkdir -p /tmp; cd /tmp; printf 'oar 4\\noar 41\\n' > a; sed -i 's/oar 4/net 9/' a; cat a\n"
	if _, err := Run(t.Context(), args, script); err != nil || stdout.String() != "net 9\noar 41\n" || leftCount != 1 {
		t.Errorf("an input's text: %q, %v, left %d", stdout, err, leftCount)
	}
	session, err := NewSession(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	for _, text := range []string{script, `echo "sed -i 's/oar 4/net 9/' a" > p` + "\n", "bash p; sed -n 2p a\n", "printf 'oar 41\\n' > a; . ./p; cat a\n"} {
		if _, _, err := session.Run(t.Context(), text); err != nil {
			t.Fatal(err)
		}
	}
	if stdout.String() != "net 9\noar 41\nnet 91\nnet 91\n" || leftCount != 2 {
		t.Errorf("typed: %q, left %d", stdout, leftCount)
	}
	if _, err := session.Close(t.Context()); err != nil {
		t.Error(err)
	}
}

// SHL-23. A search of an agent's shows every line that fits, and tells how many have its number only inside a longer one, with
// the call that leaves those out.
func TestSearchTellsOfNumbersInLongerOnes(t *testing.T) {
	const text = `oar 4\noar 41\nOAR 4.5\n4 oars, 14 nets\n`
	for script, want := range map[string]string{
		`grep -n 'oar 4' a`:             "1 of 2: grep -w -n 'oar 4' a",
		`rg -n 'oar 4' a`:               "1 of 2: rg -w -n 'oar 4' a",
		`grep -ri 'oar 4' .`:            "2 of 3: grep -w -ri 'oar 4' .",
		`rg -iF 'oar 4'  .`:             "2 of 3: rg -w -iF 'oar 4' .",
		`rg -S 'oar 4' a`:               "2 of 3: rg -w -S 'oar 4' a",
		`grep -c 4 a`:                   "2 of 4: grep -w -c 4 a",
		`rg -c 4 a`:                     "2 of 4: rg -w -c 4 a",
		`bash -c "grep -E 'oar 4' a"`:   "1 of 2: grep -w -E 'oar 4' a",
		`grep 'oar 4' a | head -1`:      "1 of 2: grep -w 'oar 4' a",
		`grep 1 a`:                      "", // in longer ones alone, as the lines show
		`grep 'oar 41' a`:               "",
		`grep oar a`:                    "",
		`grep -w 4 a; rg -w 4 a`:        "",
		`grep 'oar [4]' a; rg 'r 4+' a`: "",
		`grep -E 'oar 4\b|1' a`:         "",
		`cat a | grep 4; rg 4 < a`:      "",
		`grep -l 4 a; grep -v 'oar 4' a; grep -q 4 a; rg -l 4 a`: "",
		`echo 'grep 4 a' > p; bash p`:                            "",
	} {
		stdout, stderr, told := &bytes.Buffer{}, &bytes.Buffer{}, []string{}
		args := &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Dir: "/", Stdout: stdout, Stderr: stderr, Left: func(*LeftNumber) {},
			InNumbers: func(lines *NumberLines) {
				told = append(told, fmt.Sprintf("%d of %d: %s", lines.Count, lines.LineCount, lines.Command))
			}}
		script = "mkdir -p /tmp/in; cd /tmp/in; printf '" + text + "' > a; " + script
		if _, err := Run(context.Background(), args, script); err != nil || stderr.Len() != 0 || strings.Join(told, "\n") != want {
			t.Errorf("%s: told %q, printed %q, %q, %v", script, told, stdout, stderr, err)
		}
		person := &bytes.Buffer{}
		if _, err := Run(context.Background(), &Args{Files: NewMemoryFiles(DefaultSettings(), time.Now), Dir: "/", Stdout: person}, script); err != nil || person.String() != stdout.String() {
			t.Errorf("%s: a person's prints %q", script, person)
		}
	}
}
