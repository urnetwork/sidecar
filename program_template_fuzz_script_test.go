//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The fuzzing script of a released template, run by a shell. Not in a browser's build, which starts no program: the step's
// command and the reports are read there too (program_template_steps_test.go).

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// The released script fuzzes to the end of its budget, replays a crash three times and never leaves the input behind when
// it is flaky. A stub stands for the toolchain.
func TestProgramTemplateFuzzScripts(t *testing.T) {
	checks := map[string]ProgramTemplateCheck{}
	for _, check := range releaseTemplate("properties").Template.Checks {
		if check.Reader == templateFuzzReader {
			checks[check.Tool] = check
		}
	}
	const goStub = `case "$*" in
*-fuzz=*) n=$(cat "$STATE/n" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$STATE/n"
  echo "fuzz: elapsed: 3s, execs: 10 (3/sec), new interesting: 4 (total: 4)"
  if [ "$MODE" = quiet ] || [ $n -gt 2 ]; then echo ok; exit 0; fi
  if [ "$MODE" = broken ]; then echo "no such package"; exit 1; fi
  mkdir -p parse/testdata/fuzz/FuzzParse; echo "crash $n" > "parse/testdata/fuzz/FuzzParse/in$n"; exit 1 ;;
*) r=$(cat "$STATE/r" 2>/dev/null || echo 0); r=$((r + 1)); echo $r > "$STATE/r"
  if [ "$MODE" = flaky ] && [ $r -eq 2 ]; then exit 0; fi
  if [ "$MODE" = fixed ]; then exit 0; fi
  exit 1 ;;
esac`
	const libStub = `for word in "$@"; do case "$word" in
-minimize_crash=1) exit 0 ;;
-artifact_prefix=*) prefix=${word#*=} ;;
esac; done
if [ -z "${prefix:-}" ]; then
  r=$(cat "$STATE/r" 2>/dev/null || echo 0); r=$((r + 1)); echo $r > "$STATE/r"
  if [ "$MODE" = flaky ] && [ $r -eq 2 ]; then exit 0; fi
  if [ "$MODE" = fixed ]; then exit 0; fi
  exit 1
fi
n=$(cat "$STATE/n" 2>/dev/null || echo 0); n=$((n + 1)); echo $n > "$STATE/n"
echo "#2	INITED cov: 4 ft: 5 corp: 1/1b exec/s: 0 rss: 30Mb"
echo "#9	NEW    cov: 6 ft: 9 corp: 2/2b exec/s: 0 rss: 30Mb"
if [ "$MODE" = quiet ] || [ $n -gt 2 ]; then exit 0; fi
if [ "$MODE" = broken ]; then exit 1; fi
echo "crash $n" > "${prefix}crash-in$n"
exit 77`
	for _, row := range []struct{ tool, program, stub string }{{tool: "go fuzz", program: "go", stub: goStub}, {tool: "Jazzer.js", program: "jazzer", stub: libStub}} {
		for _, mode := range []string{"quiet", "crash", "flaky", "broken", "fixed"} {
			folder, tools, state := t.TempDir(), t.TempDir(), t.TempDir()
			if err := errors.Join(os.MkdirAll(filepath.Join(folder, "parse"), 0o755), os.WriteFile(filepath.Join(tools, row.program), []byte("#!/bin/sh\n"+row.stub+"\n"), 0o755)); err != nil {
				t.Fatal(err)
			}
			input := ""
			if mode == "fixed" {
				input = "in1:" + base64.StdEncoding.EncodeToString([]byte("crash 1\n"))
			}
			step := templateStep(checks[row.tool], templateTarget{pkg: "parse", name: "FuzzParse"}, 60, input)
			command := exec.Command(step.Command[0], step.Command[1:]...)
			command.Dir, command.Env = folder, []string{"PATH=" + tools + ":/usr/bin:/bin", "STATE=" + state, "MODE=" + mode, "TMPDIR=" + state}
			var faults bytes.Buffer
			command.Stderr = &faults
			output, err := command.Output()
			if mode == "broken" {
				if err == nil {
					t.Errorf("%s: a target that doesn't build passes: %s", row.tool, output)
				}
				continue
			}
			report, readErr := templateReadFuzz(output)
			if err != nil || readErr != nil {
				t.Errorf("%s, %s: %v %v\n%s%s", row.tool, mode, err, readErr, output, faults.Bytes())
				continue
			}
			left, _ := filepath.Glob(filepath.Join(folder, "parse/testdata/fuzz/FuzzParse/*"))
			switch mode {
			case "quiet":
				if report.hits != 0 || len(report.replays) != 0 || !report.measured {
					t.Errorf("%s: a quiet target says %+v", row.tool, report)
				}
			case "crash":
				if !report.reproduced() || report.hits != 1 || string(report.input) != "crash 1\n" {
					t.Errorf("%s: a crash says %+v from\n%s", row.tool, report, output)
				}
			case "flaky":
				if report.reproduced() || report.hits != 2 || len(report.replays) != 3 || len(left) != 0 {
					t.Errorf("%s: a flaky crash says %+v and leaves %v", row.tool, report, left)
				}
			case "fixed":
				if report.hits != 0 || slices.Contains(report.replays, false) || len(report.replays) != 3 {
					t.Errorf("%s: a fixed crash replays as %+v", row.tool, report)
				}
			}
		}
	}
}
