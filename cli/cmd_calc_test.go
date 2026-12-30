package cli

import (
	"os"
	"strings"
	"testing"
)

// ur calc reads this computer's files and what is piped to it, by the rule that all of ur's tools tell a header by.
func TestUrCalcHere(t *testing.T) {
	t.Chdir(shortTestDirectory(t))
	if err := os.WriteFile("sales.csv", []byte("who,2024,2025\nIlse,40.00,1\nOda,2.50,2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, one := range []struct {
		args   []string
		stdin  string
		stdout string
		says   string
		code   int
	}{
		{args: []string{"0.1 + 0.2"}, stdout: "0.3\n"},
		{args: []string{"sum([2024])", "sales.csv"}, stdout: "42.50\n"},
		{args: []string{"sum(B)", "./sales.csv", "--by", "who"}, stdout: "who,sum(B)\nIlse,40.00\nOda,2.50\n"},
		{args: []string{"max(n)"}, stdin: "n\n4\n7\n", stdout: "7\n"},
		{args: []string{"sum(B)", "sale.csv"}, says: "there is no file sale.csv. In its folder: sales.csv", code: urExitUsage},
		{args: []string{"edate(2025-01-31, 1)"}, stdout: "2025-02-28\n"},
		{args: []string{"today() - today()"}, stdout: "0\n", says: "this device's own time zone"},
		{args: []string{"avrage(1)"}, says: "Nearest: average", code: urExitUsage},
	} {
		cli, _, _ := newTestUrCli("")
		stdout, stderr := &strings.Builder{}, &strings.Builder{}
		cli.stdin, cli.stdout, cli.stderr = strings.NewReader(one.stdin), stdout, stderr
		if code := testUrRun(cli, append([]string{"calc"}, one.args...)...); code != one.code || stdout.String() != one.stdout || !strings.Contains(stderr.String(), one.says) || one.says == "" && stderr.String() != "" {
			t.Errorf("%q: %d %q %q", one.args, code, stdout, stderr)
		}
	}
}
