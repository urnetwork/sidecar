package bash

import (
	"testing"
)

// Each answers as bash 5.2 does. Our own commands counted on the one word that stands in the text, where the shell makes
// none or several of a list or of an empty name, and the script ended by a fault of ours.
func TestAListIsOneWordWhereBashHasOne(t *testing.T) {
	for _, one := range []struct {
		script string
		stdout string
		stderr string
	}{
		{script: `[[ "$@" ]]; echo $?`, stdout: "1\n"},
		{script: `set -- p "q r"; [[ "$@" ]]; echo $?; [[ ! $@ ]]; echo $?`, stdout: "0\n1\n"},
		{script: `set -- p q; [[ -n "$@" && a ]]; echo $?; [[ -z $@ ]]; echo $?`, stdout: "0\n1\n"},
		{script: `a=(""); [[ "${a[@]}" ]]; echo $?; a=("" ""); [[ "${a[@]}" ]]; echo $?`, stdout: "1\n0\n"},
		{script: `a=(files); [[ -e ${a[@]} ]]; echo $?; a=(files x); [[ -e ${a[@]} ]]; echo $?; a=(); [[ -e ${a[@]} ]]; echo $?`, stdout: "1\n1\n1\n"},
		{script: `set -- p q; IFS=,; [[ "$@" < "p r" ]]; echo $?; [[ "$@" > "p p" ]]; echo $?`, stdout: "0\n0\n"},
		{script: `set -- p q; [[ "p q" =~ ^"$@"$ ]]; echo $?; [[ "$@" =~ ^p\ q$ ]]; echo $?`, stdout: "0\n0\n"},
		{script: `set -- a. .; [[ "a. ." =~ ^"$@"$ ]]; echo $?; [[ "ax x" =~ ^"$@"$ ]]; echo $?; [[ "ax x" =~ ^$@$ ]]; echo $?`, stdout: "0\n1\n0\n"},
		{script: `a=(b c); [[ x${a[@]}y =~ ^xb\ cy$ ]]; echo $?; [[ ${none:-"${a[@]}"} ]]; echo $?`, stdout: "0\n0\n"},
		{script: `ab1=1; ab2=2; [[ ${!ab@} =~ ^ab1\ ab2$ ]]; echo $?; n='a[@]'; a=(b c); [[ ${!n} ]]; echo $?`, stdout: "0\n0\n"},
		{script: `a=(1 + 2); [[ "${a[@]}" -eq 3 ]]; echo $?; a=(); [[ ${a[@]} -eq 0 ]]; echo $?`, stdout: "0\n0\n"},
		{script: `a=(1 2); [[ ${a[@]} -eq 3 ]]; echo $?`, stdout: "1\n", stderr: "bash: line 1: [[: 1 2: syntax error in expression (error token is \"2\")\n"},
		{script: `a=(1 - 1); ((${a[@]})); echo $?; a=(1 + 2); (( x = ${a[@]} * 2 )); echo $? $x`, stdout: "1\n0 5\n"},
		{script: `a=(); ((${a[@]})); echo $?; ((${a[@]} + 1)); echo $?`, stdout: "1\n0\n"},
		{script: `set -x; set -- p q; [[ -n "$@" ]]`, stderr: "+ set -- p q\n+ [[ -n p q ]]\n"},
		{script: `echo $(< $none); echo $?`, stdout: "\n0\n", stderr: "bash: line 1: $none: ambiguous redirect\n"},
		{script: `a=(); echo $(< "${a[@]}")`, stdout: "\n", stderr: "bash: line 1: \"${a[@]}\": ambiguous redirect\n"},
		{script: `echo x > one; echo y > two; a=(one two); echo $(< ${a[@]}); a=(two); echo $(< ${a[@]})`, stdout: "\ny\n", stderr: "bash: line 1: ${a[@]}: ambiguous redirect\n"},
	} {
		stdout, stderr, _ := corpusRun(t, corpusFiles(t), one.script)
		if stdout != one.stdout || stderr != one.stderr {
			t.Errorf("%s\ngot  %q %q\nwant %q %q", one.script, stdout, stderr, one.stdout, one.stderr)
		}
	}
}

type closerFunc func() error

func (self closerFunc) Close() error { return self() }

// A coprocess closes its streams once it is over, which may be while the script's end closes them all.
func TestAStreamThatIsClosedMeanwhileIsClosedOnce(t *testing.T) {
	one, closed := &script{}, 0
	for number := range 2 {
		one.streams.put(10+number, &stream{shared: &sharedFile{useCount: 1, file: closerFunc(func() error {
			closed += 1
			// the other one goes while this one does
			one.streams.put(11-number, nil)
			return nil
		})}})
	}
	one.closeStreams()
	if closed != 1 || len(one.streams.numbers()) != 0 {
		t.Errorf("%d closed, %v left", closed, one.streams.numbers())
	}
}
