//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

// The run's outcome and a local Finish share one parser. A skipped format cannot supply a passing result.
func TestThreadFinishedFileParsers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		text  string
		known bool
		valid bool
	}{
		{name: "main.go", text: "package main\nfunc main() {}", known: true, valid: true},
		{name: "main.GO", text: "package main\nfunc main( {}", known: true, valid: false},
		{name: "test.json", text: "{\"x\":true}", known: true, valid: true},
		{name: "test.json", text: "{} {}", known: true, valid: false},
		{name: "env.yml", text: "x: 1\n---\ny: true", known: true, valid: true},
		{name: "env.yaml", text: "x: 1\n---\ny: [", known: true, valid: false},
		{name: "env.yaml", text: "retries: 3\nname: app\nretries: 5", known: true, valid: false},
		{name: "env.yaml", text: "x: 1\n---\ny:\n  - {a: 1, b: 2, a: 3}", known: true, valid: false},
		{name: "env.yaml", text: "a: {x: 1}\nb: {x: 1}\n---\na: 2\n\"1\": one\n1: one", known: true, valid: true},
		{name: "readme.md", text: "[x](https://example.invalid/(abc))", known: true, valid: true},
		{name: "doc.markdown", text: "[x](%zz)", known: true, valid: false},
		{name: "doc.md", text: "[x](oops", known: true, valid: false},
		{name: "doc.md", text: "~~~\n[x](oops\n~~~", known: true, valid: true},
		{name: "script.sh", text: "exit 1", known: false, valid: true},
	} {
		known, err := harnessParseFile(tc.name, []byte(tc.text))
		if known != tc.known || (err == nil) != tc.valid {
			t.Errorf("%q %q known %v, error %v", tc.name, tc.text, known, err)
		}
	}
}

// A run that writes a file and then moves it has done nothing its end check should fail.
func TestHarnessOutcomePassesOverAFileMovedAway(t *testing.T) {
	workspace := newTestFileNames(t)
	for name, text := range map[string]string{"plans/new.json": "{}\n", "plans/broken.json": "{\n"} {
		if _, err := workspace.WriteFile(name, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if finding := harnessFileFinding(workspace, "plans/old.json"); len(finding.failures) != 0 || finding.parsed != "" {
		t.Errorf("a file moved away was found %+v", finding)
	}
	if finding := harnessFileFinding(workspace, "plans/new.json"); len(finding.failures) != 0 || finding.parsed != "plans/new.json" {
		t.Errorf("the file it became was found %+v", finding)
	}
	if finding := harnessFileFinding(workspace, "plans/broken.json"); len(finding.failures) != 1 {
		t.Errorf("a file that does not parse was found %+v", finding)
	}
}
