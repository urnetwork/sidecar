//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The check tools that the enclave's image carries are the release's pins, and what no pin names stays so for a reason
// (enclave/image/README.md).
func TestEnclaveImageTemplateTools(t *testing.T) {
	inventory, err := readTemplateTools(templateToolFile)
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("enclave/image/template-tools", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	// what the recipe holds the image's files to
	sums := map[string]string{}
	for line := range strings.Lines(read("tools.sha256")) {
		sum, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  ")
		if !ok || sums[name] != "" {
			t.Fatalf("not a digest of a file: %q", line)
		}
		sums[name] = sum
	}
	pinned := map[string]string{}
	for _, tool := range inventory.tools {
		pinned[tool.file()] = tool.Sha256.String()
	}
	recipe := read("../build.sh")
	for _, field := range []string{`tools="$guest` + templateToolDirectory + `"`, `sha256sum --check --strict "$recipe/template-tools/tools.sha256"`} {
		if !strings.Contains(recipe, field) {
			t.Errorf("build.sh needs %q", field)
		}
	}
	if !maps.Equal(sums, pinned) {
		t.Errorf("the image holds %v, the release pins %v", sums, pinned)
	}
	lock := struct {
		Tools []struct{ Tool, Version string }
	}{}
	if err := json.Unmarshal([]byte(read("tools.lock")), &lock); err != nil {
		t.Fatal(err)
	}
	if len(lock.Tools) != len(pinned) {
		t.Errorf("%d tools are locked and %d pinned", len(lock.Tools), len(pinned))
	}
	for _, tool := range lock.Tools {
		if inventory.tools[tool.Tool+"@"+tool.Version] == nil {
			t.Errorf("%s %s is locked and not pinned", tool.Tool, tool.Version)
		}
	}
	missing := []string{
		"Atheris@3.1.0", "Cosmic Ray@8.9.0", "Gradle@9.9.3", "Gremlins@0.8.0", "Hypothesis@6.170.35", "Jazzer.js@4.0.0", "Kotest@6.2.7",
		"PIT@1.30.2", "PropertyBased@2.1.0", "StrykerJS@10.1.1", "Swift@6.4.3", "SwiftFormat@0.64.8", "SwiftLint@0.65.1", "cargo-fuzz@0.13.2",
		"cargo-mutants@27.1.0", "cargo-semver-checks@0.52.0", "depguard@2.15.0", "deptry@0.25.1", "detekt@1.23.8", "golangci-lint@2.15.0",
		"ktfmt@0.65.1", "nolintlint@2.15.0", "proptest@1.12.0", "pytest@9.2.0", "rapid@1.3.0", "unparam@2.15.0",
	}
	slices.Sort(missing)
	if found := inventory.missing(readTemplateRelease(templateRelease)); !slices.Equal(found, missing) {
		t.Errorf("without a pin: %q", found)
	}
}

// The running container of the image's own file system, and the folder with its tools: enclave/image/README.md says how to
// make both. Without them the test below is skipped.
const (
	templateImageContainerEnv = "SIDECAR_ENCLAVE_CONTAINER"
	templateImageToolsEnv     = "SIDECAR_ENCLAVE_TEMPLATE_TOOLS"
)

// A container of docker's in the place of systemd-nspawn's.
type templateImageContainer string

type templateImageProcess struct{ *exec.Cmd }

func (self templateImageContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	args := []string{"exec", "--interactive", "--user", "0:0", "--workdir", spec.Dir}
	for _, value := range spec.Env {
		args = append(args, "--env", value)
	}
	command := exec.Command("docker", append(append(args, string(self)), spec.Argv...)...)
	command.Stdin, command.Stdout, command.Stderr = spec.Stdin, spec.Stdout, spec.Stderr
	return templateImageProcess{Cmd: command}, command.Start()
}

func (self templateImageProcess) Pid() int { return self.Process.Pid }

func (self templateImageProcess) Wait() (int, error) {
	err := self.Cmd.Wait()
	if exit := (*exec.ExitError)(nil); errors.As(err, &exit) {
		return exit.ExitCode(), nil
	}
	return 0, err
}

func (self templateImageProcess) Signal(signal os.Signal) error { return self.Process.Signal(signal) }
func (self templateImageProcess) Terminate() error              { return self.Process.Kill() }
func (self templateImageProcess) Kill() error                   { return self.Process.Kill() }

// A small repository of each language in which every pinned check finds nothing of its own, and what is laid over it for
// each to find.
var templateImageRepositories = map[string][2]map[string]string{
	"Go": {{
		"go.mod":       "module example.test/app\n\ngo 1.27\n",
		"main.go":      "package main\n\nimport \"fmt\"\n\nfunc add(a, b int) int { return a + b }\n\nfunc main() { fmt.Println(add(1, 2)) }\n",
		"main_test.go": "package main\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif add(1, 2) != 3 {\n\t\tt.Fatal(\"sum\")\n\t}\n}\n",
		"fuzz_test.go": "package main\n\nimport \"testing\"\n\nfunc FuzzAdd(f *testing.F) {\n\tf.Add(1)\n\tf.Fuzz(func(t *testing.T, n int) {\n\t\tif add(n, 0) != n {\n\t\t\tt.Fatal(\"sum\")\n\t\t}\n\t})\n}\n",
	}, {
		"unused.go":    "package main\n\nfunc unused()  int { return 1 }\n",
		"more_test.go": "package main\n\nimport \"testing\"\n\nfunc TestFails(t *testing.T) { t.Fatal(\"fails\") }\n",
	}},
	"TypeScript and JavaScript": {{
		"package.json":      "{ \"name\": \"app\", \"version\": \"1.0.0\", \"private\": true, \"type\": \"module\", \"main\": \"src/index.ts\" }\n",
		"tsconfig.json":     "{ \"compilerOptions\": { \"strict\": true, \"module\": \"nodenext\", \"allowImportingTsExtensions\": true, \"noEmit\": true }, \"include\": [\"src\"] }\n",
		".prettierrc":       "{}\n",
		"eslint.config.mjs": "export default [{ files: [\"**/*.js\"], rules: { \"no-var\": \"error\" } }];\n",
		"src/index.ts":      "import { add } from \"./add.ts\";\n\nexport const total: number = add(1, 2);\n",
		"src/add.ts":        "export function add(a: number, b: number): number {\n  return a + b;\n}\n",
		"test/add.test.js":  "import { expect, test } from \"vitest\";\nimport { add } from \"../src/add.ts\";\n\ntest(\"add\", () => {\n  expect(add(1, 2)).toBe(3);\n});\n",
	}, {
		"src/a.ts":           "import { b } from \"./b.ts\";\nexport const a: string = 1;\nexport function use(x: any) { debugger; return b + x }\n",
		"src/b.ts":           "import { a } from \"./a.ts\";\nexport const b = a;\n",
		"src/old.js":         "var x = 1;\nexport { x };\n",
		"test/fails.test.js": "import { expect, test } from \"vitest\";\n\ntest(\"fails\", () => {\n  expect(1).toBe(2);\n});\n",
	}},
	"Python": {{
		"pyproject.toml": "[project]\nname = \"app\"\nversion = \"1.0.0\"\nrequires-python = \">=3.12\"\n\n[tool.black]\n\n[tool.mypy]\nstrict = true\n\n" +
			"[tool.importlinter]\nroot_package = \"app\"\n\n[[tool.importlinter.contracts]]\nname = \"low knows nothing of high\"\ntype = \"forbidden\"\n" +
			"source_modules = [\"app.low\"]\nforbidden_modules = [\"app.high\"]\n",
		"app/__init__.py": "\"\"\"The app.\"\"\"\n",
		"app/low.py":      "def low() -> int:\n    return 1\n",
		"app/high.py":     "from app.low import low\n\n\ndef high() -> int:\n    return low() + 1\n\n\nprint(high())\n",
	}, {
		"app/low.py": "import os\nfrom app.high import high\ndef low()->int:\n    return \"1\"\n",
	}},
	"Rust": {{
		"Cargo.toml":        "[package]\nname = \"app\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"MIT\"\npublish = false\n",
		"Cargo.lock":        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"1.0.0\"\n",
		"src/main.rs":       "fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\nfn main() {\n    println!(\"{}\", add(1, 2));\n}\n\n#[test]\nfn adds() {\n    assert_eq!(add(1, 2), 3);\n}\n",
		"helper/Cargo.toml": "[package]\nname = \"helper\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"MIT\"\npublish = false\n\n[workspace]\n",
		"helper/src/lib.rs": "pub fn help() {}\n",
	}, {
		"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"1.0.0\"\nedition = \"2024\"\nlicense = \"MIT\"\npublish = false\n\n[dependencies]\nhelper = { path = \"helper\" }\n",
		"Cargo.lock":  "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"1.0.0\"\ndependencies = [\n \"helper\",\n]\n\n[[package]]\nname = \"helper\"\nversion = \"1.0.0\"\n",
		"src/main.rs": "fn main()  {\n    let v: Vec<i32> = Vec::new();\n    if v.len() == 0 { return; }\n    println!(\"{}\", v.len());\n}\n\n#[test]\nfn fails() {\n    assert_eq!(1, 2);\n}\n",
	}},
}

// What only that tool's check can read or finds: a library that comes with it, a rewrite, a sum of no module, an input.
var templateImageToolFaults = map[string]map[string]string{
	"go fix": {"old.go": "package main\n\nfunc keep(value interface{}) interface{} { return value }\n"},
	"go mod tidy": {
		"go.sum": "example.test/gone v1.0.0 h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
	},
	"go fuzz": {
		"fuzz_test.go": "package main\n\nimport \"testing\"\n\nfunc FuzzAdd(f *testing.F) {\n\tf.Add(1)\n\tf.Fuzz(func(t *testing.T, n int) {\n\t\tif n != 1 {\n\t\t\tt.Fatal(\"found\")\n\t\t}\n\t})\n}\n",
	},
	"fast-check": {
		"test/property.test.js": "import { check, integer, property } from \"fast-check\";\nimport { expect, test } from \"vitest\";\n\ntest(\"small\", () => {\n  expect(check(property(integer(), (n) => n < 100)).failed).toBe(false);\n});\n",
	},
}

// Every pinned check, as an installation runs it and reads its report, in the image's own container: on a repository in
// order and on one with something for each to find.
func TestEnclaveImageRunsTemplateChecks(t *testing.T) {
	container, folder := os.Getenv(templateImageContainerEnv), os.Getenv(templateImageToolsEnv)
	if container == "" || folder == "" {
		t.Skipf("needs the image's container in %s and its tools in %s", templateImageContainerEnv, templateImageToolsEnv)
	}
	inventory, err := readTemplateTools(templateToolFile)
	if err != nil {
		t.Fatal(err)
	}
	open := func(tool *templateTool) (templateToolSource, error) {
		return os.Open(filepath.Join(folder, tool.file()))
	}
	settings := DefaultProgramSettings()
	environment := map[string]string{"DO_NOT_TRACK": "1", "CI": "true", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off", "CARGO_NET_OFFLINE": "true", "UV_OFFLINE": "1", "NEXT_TELEMETRY_DISABLED": "1"}
	hasAvx2 := false
	if file, err := os.Open("/proc/cpuinfo"); err == nil {
		defer file.Close()
		for lines := bufio.NewScanner(file); lines.Scan(); {
			hasAvx2 = hasAvx2 || strings.HasPrefix(lines.Text(), "flags") && slices.Contains(strings.Fields(lines.Text()), "avx2")
		}
	}
	count := func(t *testing.T, template *ProgramTemplate, check ProgramTemplateCheck, stack []*templateTool, trees ...map[string]string) int {
		ctx, cancel := context.WithTimeout(t.Context(), time.Duration(check.Seconds)*time.Second)
		defer cancel()
		guest, err := openTemplateGuest(ctx, templateImageContainer(container))
		if err != nil {
			t.Fatal(err)
		}
		defer guest.Close()
		files := map[string]string{}
		for _, tree := range trees {
			maps.Copy(files, tree)
		}
		if err := errors.Join(guest.put(ctx, files, nil, nil), guest.commit(ctx)); err != nil {
			t.Fatal(err)
		}
		installed := map[string]string{}
		for _, file := range template.Install {
			if _, stands := files[file.Path]; !stands && (file.Language == check.Language || file.Language == "Any") {
				installed[file.Path] = file.Content
			}
		}
		if err := guest.put(ctx, installed, nil, nil); err != nil {
			t.Fatal(err)
		}
		folders, drop, err := guest.lay(ctx, stack, open, settings.TemplateToolMaxByteCount)
		if err != nil {
			t.Fatal(err)
		}
		defer drop()
		if check.Reader == templateFuzzReader {
			// as a scheduled run fills its places in
			check = templateStep(check, templateTarget{pkg: ".", name: "FuzzAdd"}, 5, "")
		}
		output, exit, err := guest.check(ctx, check.Command, environment, folders, stack[len(stack)-1].Report, settings.TemplateOutputMaxByteCount)
		if err != nil {
			t.Fatal(err)
		}
		if check.Reader == templateFuzzReader {
			report, err := templateReadFuzz(output)
			if err != nil {
				t.Fatalf("%v: exit %d, %.600s", err, exit, output)
			}
			return report.hits
		}
		findings, err := templateReadCheck(check.Reader, output, exit)
		if err != nil {
			t.Fatalf("%v: exit %d, %.600s", err, exit, output)
		}
		for _, finding := range findings {
			if strings.Contains(finding, guest.dir) {
				t.Errorf("the finding is of this guest alone: %.300s", finding)
			}
		}
		return len(findings)
	}
	for _, program := range readTemplateRelease(templateRelease) {
		for number, check := range program.Template.Checks {
			stack, err := inventory.stack(check.Tool, check.Version)
			if err != nil {
				continue
			}
			t.Logf("%s/%d %s", program.Template.Id, number, check.Tool)
			func() {
				if check.Tool == "knip" && !hasAvx2 {
					t.Log("knip's parser needs a processor with AVX2, as every one that runs an enclave has")
					return
				}
				repository, ok := templateImageRepositories[check.Language]
				if !ok {
					t.Fatal("no repository in", check.Language)
				}
				inOrder := count(t, program.Template, check, stack, repository[0])
				faulty := count(t, program.Template, check, stack, repository[0], repository[1], templateImageToolFaults[check.Tool])
				if faulty <= inOrder {
					t.Errorf("%d findings in a repository in order and %d in a faulty one", inOrder, faulty)
				}
				t.Logf("%d findings in order, %d faulty", inOrder, faulty)
			}()
		}
	}
}
