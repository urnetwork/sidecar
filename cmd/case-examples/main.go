// case-examples keeps the folder examples/sidecar: a page for each end-to-end case, made of what a person wrote about it
// (.cases/<case>.json) and of what the case typed and was shown in its last green run (.cases/<case>.run.json).
//
//	case-examples -examples <folder> -words <localizations/keys> [-cases <user-tests.tsv>]
//	              [-records <folder> -results <log>...] [-check]
//	case-examples -examples <folder> -cases <user-tests.tsv> -draft <INTEGRATION.md> <case>...
//
// With neither -records nor -check it makes the pages anew from the runs that are kept. -records is the folder that a round
// of tests was given in SIDECAR_E2E_RECORDS, and -results, once for each program of the round, what `go test -v` printed:
// each test that was green to the end gives its example a new run, and one that wasn't loses its run, and with it its
// place in the table. A test that the round didn't run keeps the run it has. -check changes nothing and says what differs. With
// -cases, every case must have an example and every example a case. -draft starts the named cases' files from their text
// in the test design, for a person to write anew.
//
// It runs in the sidecar repository, or is told with -sidecar where that is.
//
// Whatever looks like a key, a token, a recovery code, an address, an id, or a host or folder of a test's is refused, and that
// example isn't written.
//
// exit: 0 all is right; 1 something is not, each on a line; 64 usage
//
// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bufio"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/sidecar/sidecartest/caseexample"
)

const (
	exitOk    = 0
	exitWrong = 1
	exitUsage = 64
)

// A flag that is given once for each value.
type values []string

func (self *values) String() string { return strings.Join(*self, ", ") }

func (self *values) Set(value string) error {
	*self = append(*self, value)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out io.Writer, errOut io.Writer) int {
	flags := flag.NewFlagSet("case-examples", flag.ContinueOnError)
	flags.SetOutput(errOut)
	examples := flags.String("examples", "", "the folder examples/sidecar")
	words := flags.String("words", "", "the folder localizations/keys, for the app's own words")
	source := flags.String("sidecar", ".", "the sidecar repository, for the list of recovery words")
	cases := flags.String("cases", "", "user-tests.tsv, the list of all cases")
	records := flags.String("records", "", "the folder of a round's records")
	results := values{}
	flags.Var(&results, "results", "what a program of the round printed")
	check := flags.Bool("check", false, "change nothing and say what differs")
	draft := flags.String("draft", "", "INTEGRATION.md, to start the named cases' files from")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	usage := func(text string) int {
		fmt.Fprintln(errOut, text)
		return exitUsage
	}
	wrong := func(err error) int {
		fmt.Fprintln(errOut, err)
		return exitWrong
	}
	switch {
	case *examples == "":
		return usage("-examples is needed")
	case *draft != "" && (*cases == "" || flags.NArg() == 0):
		return usage("-draft needs -cases and the ids of the cases to start")
	case *draft == "" && 0 < flags.NArg():
		return usage("only -draft takes cases: " + strings.Join(flags.Args(), " "))
	case *draft == "" && *words == "":
		return usage("-words is needed")
	case (*records == "") != (len(results) == 0):
		return usage("-records and -results go together: a record can't say alone that its test was green to the end")
	case *check && *records != "":
		return usage("-check changes nothing: take the records first")
	}

	generator := &caseexample.Generator{Folder: *examples}
	if *cases != "" {
		tests, err := readCases(*cases)
		if err != nil {
			return wrong(err)
		}
		generator.Tests = tests
	}
	if *draft != "" {
		design, err := os.ReadFile(*draft)
		if err != nil {
			return wrong(err)
		}
		exit := exitOk
		for _, caseId := range flags.Args() {
			example, err := generator.Draft(string(design), caseId)
			if err == nil {
				var path string
				if path, err = generator.WriteDraft(example); err == nil {
					fmt.Fprintln(out, path)
					continue
				}
			}
			exit = wrong(err)
		}
		return exit
	}

	rules, err := newRules(*words, *source)
	if err != nil {
		return wrong(err)
	}
	generator.Rules = rules
	if *records != "" {
		if generator.Records, err = caseexample.ReadRecords(*records); err != nil {
			return wrong(err)
		}
		generator.Results = caseexample.Results{}
		for _, path := range results {
			if err := readResults(generator.Results, path); err != nil {
				return wrong(err)
			}
		}
	}
	made, err := generator.Make()
	if err != nil {
		return wrong(err)
	}
	problems := made.Problems
	if *check {
		problems = append(problems, generator.Differences(made)...)
	} else {
		changed, err := generator.Write(made)
		if err != nil {
			return wrong(err)
		}
		fmt.Fprintf(out, "%d files changed\n", changed)
	}
	for _, note := range made.Notes {
		fmt.Fprintln(out, note)
	}
	for _, problem := range problems {
		fmt.Fprintln(errOut, problem)
	}
	fmt.Fprintf(out, "%d examples show a green run\n", len(made.Recorded))
	if 0 < len(made.Unrecorded) {
		fmt.Fprintf(out, "%d have none yet: %s\n", len(made.Unrecorded), strings.Join(made.Unrecorded, " "))
	}
	if 0 < len(problems) {
		return exitWrong
	}
	return exitOk
}

func readResults(results caseexample.Results, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return results.Read(file)
}

// Reads the list of cases, one a line with its test after a tab.
func readCases(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	tests := map[string]string{}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		if fields := strings.Split(lines.Text(), "\t"); 2 <= len(fields) && !strings.HasPrefix(fields[0], "#") {
			tests[fields[0]] = fields[1]
		}
	}
	if len(tests) == 0 && lines.Err() == nil {
		return nil, fmt.Errorf("%s lists no case", path)
	}
	return tests, lines.Err()
}

var wordKey = regexp.MustCompile(`^[a-z0-9_]+$`)

func newRules(words string, source string) (*caseexample.Rules, error) {
	recoveryWords, err := readRecoveryWords(source)
	if err != nil {
		return nil, err
	}
	names := []string{}
	if host, err := os.Hostname(); err == nil {
		names = append(names, host)
	}
	if person, err := user.Current(); err == nil {
		names = append(names, person.Username)
	}
	return &caseexample.Rules{
		Word:          func(key string) (string, error) { return readWord(words, key) },
		MachineNames:  names,
		RecoveryWords: recoveryWords,
	}, nil
}

// The English word of a localization key.
func readWord(words string, key string) (string, error) {
	if !wordKey.MatchString(key) {
		return "", fmt.Errorf("[[%s]] is no localization key", key)
	}
	encoded, err := os.ReadFile(filepath.Join(words, key+".yaml"))
	if err != nil {
		return "", fmt.Errorf("[[%s]]: the app has no such word: %w", key, err)
	}
	file := struct {
		Localizations map[string]yaml.Node `yaml:"localizations"`
	}{}
	if err := yaml.Unmarshal(encoded, &file); err != nil {
		return "", fmt.Errorf("[[%s]]: %w", key, err)
	}
	english, word := file.Localizations["en"], ""
	if english.Kind != yaml.ScalarNode || english.Decode(&word) != nil || word == "" {
		return "", fmt.Errorf("[[%s]] has no one English word", key)
	}
	return word, nil
}

// How many words the list of recovery words has.
const recoveryWordCount = 2048

// Reads the list a recovery code is made of from sidecar's own source, which exports it to nobody.
func readRecoveryWords(source string) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(source, "keys_recovery_words.go"), nil, 0)
	if err != nil {
		return nil, fmt.Errorf("-sidecar: the recovery words: %w", err)
	}
	words := []string{}
	ast.Inspect(file, func(node ast.Node) bool {
		if named, ok := node.(*ast.ValueSpec); ok && named.Names[0].Name == "recoveryWordText" && len(named.Values) == 1 {
			if literal, ok := named.Values[0].(*ast.BasicLit); ok {
				text, _ := strconv.Unquote(literal.Value)
				words = strings.Fields(text)
			}
		}
		return true
	})
	if len(words) != recoveryWordCount {
		return nil, fmt.Errorf("the recovery words: found %d and not %d", len(words), recoveryWordCount)
	}
	return words, nil
}
