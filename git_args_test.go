//go:build !ios_extension && !sidecar_http

// GIT-M13-07's whitelist tests (DESIGN-COMPUTE §13.5's table, §13.6, D-GIT-3, Q-GIT-1): every supported command and
// flag reads, bundles and values given apart as GitRun takes them; every unsupported command, rebase among them, and
// every flag §13.5 does not name answers "not supported by ur git; supported: …" with what is; -c and --config are
// refused, so no command sets config; -C stays inside where the command runs.

package sidecar

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestArgsWhitelist(t *testing.T) {
	for _, accepted := range []struct {
		argv  []string
		args  []string
		dir   string
		reads bool
	}{
		{argv: []string{"status"}, args: []string{"status"}, reads: true},
		{argv: []string{"status", "-sb"}, args: []string{"status", "-s", "-b"}, reads: true},
		{argv: []string{"status", "--porcelain=v1"}, args: []string{"status", "--porcelain=v1"}, reads: true},
		{argv: []string{"--no-pager", "log", "-5", "--oneline"}, args: []string{"log", "-5", "--oneline"}, reads: true},
		{argv: []string{"log", "-n3", "--format=%h %s", "main", "--", "a.txt"}, args: []string{"log", "-n", "3", "--format", "%h %s", "main", "--", "a.txt"}, reads: true},
		{argv: []string{"log", "--pretty=format:%H"}, args: []string{"log", "--pretty=format:%H"}, reads: true},
		{argv: []string{"diff", "--staged", "-U5", "--no-color"}, args: []string{"diff", "--staged", "-U", "5"}, reads: true},
		{argv: []string{"diff", "--unified=2", "HEAD~1..HEAD"}, args: []string{"diff", "--unified", "2", "HEAD~1..HEAD"}, reads: true},
		{argv: []string{"show", "HEAD:a.txt"}, args: []string{"show", "HEAD:a.txt"}, reads: true},
		{argv: []string{"add", "-A"}, args: []string{"add", "-A"}},
		{argv: []string{"add", "--", "-odd name"}, args: []string{"add", "--", "-odd name"}},
		{argv: []string{"rm", "-rf", "build"}, args: []string{"rm", "-r", "-f", "build"}},
		{argv: []string{"commit", "-am", "fix the limiter"}, args: []string{"commit", "-a", "-m", "fix the limiter"}},
		{argv: []string{"commit", "--message=one", "-m", "-two"}, args: []string{"commit", "--message", "one", "-m", "-two"}},
		{argv: []string{"-C", "repo", "branch"}, args: []string{"branch"}, dir: "repo", reads: true},
		{argv: []string{"-Crepo/sub", "branch", "topic"}, args: []string{"branch", "topic"}, dir: "repo/sub"},
		{argv: []string{"branch", "-D", "old"}, args: []string{"branch", "-D", "old"}},
		{argv: []string{"switch", "-c", "topic"}, args: []string{"switch", "-c", "topic"}},
		{argv: []string{"checkout", "--", "a.txt"}, args: []string{"checkout", "--", "a.txt"}},
		{argv: []string{"checkout", "-b", "topic", "origin/main"}, args: []string{"checkout", "-b", "topic", "origin/main"}},
		{argv: []string{"restore", "--staged", "a.txt"}, args: []string{"restore", "--staged", "a.txt"}},
		{argv: []string{"reset", "--hard", "HEAD~1"}, args: []string{"reset", "--hard", "HEAD~1"}},
		{argv: []string{"merge", "--abort"}, args: []string{"merge", "--abort"}},
		{argv: []string{"merge", "origin/main"}, args: []string{"merge", "origin/main"}},
		{argv: []string{"pull", "origin", "main"}, args: []string{"pull", "origin", "main"}},
		{argv: []string{"push", "-u", "origin", "topic"}, args: []string{"push", "-u", "origin", "topic"}},
		{argv: []string{"fetch"}, args: []string{"fetch"}},
		{argv: []string{"clone", "ur://lab/id:00000000-0000-0000-0000-000000000001", "--branch=main", "--sparse", "docs"}, args: []string{"clone", "ur://lab/id:00000000-0000-0000-0000-000000000001", "--branch", "main", "--sparse", "docs"}},
		{argv: []string{"init"}, args: []string{"init"}},
		{argv: []string{"stash", "list"}, args: []string{"stash", "list"}, reads: true},
		{argv: []string{"stash", "pop"}, args: []string{"stash", "pop"}},
		{argv: []string{"tag"}, args: []string{"tag"}, reads: true},
		{argv: []string{"tag", "-a", "v1", "-m", "first"}, args: []string{"tag", "-a", "v1", "-m", "first"}},
		{argv: []string{"grep", "-in", "TODO", "--", "src"}, args: []string{"grep", "-i", "-n", "TODO", "--", "src"}, reads: true},
		{argv: []string{"grep", "-Fl", "-e", "-x"}, args: []string{"grep", "-F", "-l", "-e", "-x"}, reads: true},
	} {
		parsed, err := gitParseArgs(accepted.argv)
		if err != nil {
			t.Errorf("%q: %v", accepted.argv, err)
			continue
		}
		if !slices.Equal(parsed.Args, accepted.args) || parsed.Dir != accepted.dir || parsed.Reads != accepted.reads {
			t.Errorf("%q: read as %q in %q, reads %v; want %q in %q, reads %v", accepted.argv, parsed.Args, parsed.Dir, parsed.Reads, accepted.args, accepted.dir, accepted.reads)
		}
	}

	// -q goes where git takes it, alone, beside others and bundled, and to no command as one of its flags
	for _, argv := range [][]string{{"commit", "-qam", "x"}, {"commit", "-q", "-m", "x"}, {"push", "--quiet"}, {"checkout", "-qb", "topic"}, {"clone", "-q", "boat"}, {"init", "-q"}} {
		if parsed, err := gitParseArgs(argv); err != nil || !parsed.Quiet || slices.Contains(parsed.Args, "-q") || slices.Contains(parsed.Args, "--quiet") {
			t.Errorf("%q: %+v, %v", argv, parsed, err)
		}
	}
	for _, argv := range [][]string{{"commit", "-m", "-q"}, {"checkout", "--", "-q"}, {"log"}} {
		if parsed, err := gitParseArgs(argv); err != nil || parsed.Quiet {
			t.Errorf("%q: %+v, %v", argv, parsed, err)
		}
	}

	// every command §13.5 does not support, and git's others, answer the supported commands
	commands := gitArgsCommandNames()
	for _, argv := range [][]string{
		{"rebase", "-i", "HEAD~3"}, {"cherry-pick", "abc"}, {"revert", "HEAD"}, {"bisect", "start"}, {"blame", "a.txt"},
		{"submodule", "update"}, {"lfs", "pull"}, {"config", "user.name", "x"}, {"help"}, {"gc"},
		{"am"}, {"filter-branch"}, {"hook", "run", "pre-commit"},
	} {
		_, err := gitParseArgs(argv)
		unsupported := (*GitUnsupportedError)(nil)
		if !errors.As(err, &unsupported) || unsupported.Command != argv[0] || unsupported.Flag != "" || unsupported.ExitCode() != 1 {
			t.Errorf("%q: %v", argv, err)
			continue
		}
		text := unsupported.Error()
		if !strings.Contains(text, "not supported by ur git; supported: "+strings.Join(commands, "; ")) {
			t.Errorf("%q answers %q", argv, text)
		}
	}
	if _, err := gitParseArgs([]string{"rebase", "main"}); err == nil || !strings.Contains(err.Error(), "hint: merge integrates") {
		t.Errorf("rebase's answer gives no way on: %v", err)
	}

	// a flag §13.5 does not name answers the command's own forms, never a default
	for _, argv := range [][]string{
		{"merge", "--no-ff", "topic"}, {"merge", "-m", "x", "topic"}, {"commit", "-S", "-m", "x"}, {"commit", "--no-verify", "-m", "x"},
		{"log", "--graph"}, {"log", "-p"}, {"diff", "--color"}, {"diff", "--word-diff"}, {"push", "--mirror"}, {"push", "--tags"},
		{"status", "-uno"}, {"status", "--ignored"}, {"add", "-p"}, {"add", "--force", "x"}, {"pull", "--rebase"},
		{"reset", "--keep"}, {"checkout", "-B", "x"}, {"branch", "-m", "a", "b"}, {"grep", "-q", "x"}, {"stash", "-u"}, {"grep", "-P", "x"},
		{"clone", "--mirror", "ur://lab/id:00000000-0000-0000-0000-000000000001"}, {"status", "--short=x"}, {"clone", "--depth"},
		{"clone", "--single-branch=x", "ur://lab/id:00000000-0000-0000-0000-000000000001"},
		{"commit", "-m"}, {"log", "-nx"},
	} {
		_, err := gitParseArgs(argv)
		unsupported := (*GitUnsupportedError)(nil)
		if !errors.As(err, &unsupported) || unsupported.Command != argv[0] || unsupported.Flag == "" || unsupported.ExitCode() != 129 {
			// -n with a value that is no count is GitRun's to refuse: it reads as a flag with a value here
			if !(argv[0] == "log" && argv[1] == "-nx" && err == nil) {
				t.Errorf("%q: %v", argv, err)
			}
			continue
		}
		if !strings.Contains(unsupported.Error(), "not supported by ur git; supported: "+strings.Join(gitArgsCommands[argv[0]].usage, "; ")) {
			t.Errorf("%q answers %q", argv, unsupported.Error())
		}
	}

	// no command sets config, and -C stays where the command runs
	for _, argv := range [][]string{
		{"-c", "user.name=x", "commit", "-m", "x"}, {"--config", "core.pager=less", "log"}, {"--config-env=x=y", "log"},
		{"-C", "/etc", "status"}, {"-C", "../outside", "status"}, {"-C", "a/../..", "status"}, {"--git-dir=/tmp/x", "status"},
		{"--work-tree", "/tmp", "status"}, {"--exec-path=/tmp", "status"}, {"-p", "log"}, {"--bare", "init"}, {"-C"}, {},
	} {
		_, err := gitParseArgs(argv)
		unsupported := (*GitUnsupportedError)(nil)
		if !errors.As(err, &unsupported) || unsupported.Command != "" {
			t.Errorf("%q: %v", argv, err)
		}
	}
	if _, err := gitParseArgs([]string{"-c", "x=y", "status"}); err == nil || !strings.Contains(err.Error(), "no command of ur git sets config") {
		t.Errorf("-c's answer: %v", err)
	}
	// a count's name holds no argument
	settings := DefaultGitSettings()
	for command, name := range map[string]string{
		"rebase": "rebase", "cherry-pick": "cherry-pick", "Rebase": GitUnsupportedOtherName, "-i": GitUnsupportedOtherName,
		"secret/path": GitUnsupportedOtherName, strings.Repeat("a", 65): GitUnsupportedOtherName, "": GitUnsupportedOtherName,
		"x y": GitUnsupportedOtherName,
	} {
		if got := gitUnsupportedName(command, settings); got != name {
			t.Errorf("%q counts as %q, not %q", command, got, name)
		}
	}
}
