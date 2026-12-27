//go:build !js && !ios && !android && !sdk_mobile_bind

// Cloud agents (MCP-M4-02): the key rule of harness_cloud.go and what §16.9 holds beside it. No key is read from the
// environment, by behavior and by a scan of every environment read in ur's own source (CC4); the key file is taken
// once and removed, and refused unless it is its owner's alone; the committed connect step is one fixed command,
// which a project install with a key file writes at the head of the session-start step and seals;
// server/mcp imports no sidecar package (D-MCP-7); and a session captured with nothing reachable spools, without a
// gap or a failed hook, and seals again once the writer does.

package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A key of the format's shape that admits nothing: test data, no real key.
const testCloudKey = harnessCloudKeyPrefix + "aaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// The files of ur's own source that may read the environment, by path in the development layout, where cli/ is under
// the module. A new reader is added here by the change that adds it, which is when someone looks at what it reads.
var testCloudEnvironmentReaders = []string{
	"cli/cmd_connect_cloud.go",
	// ur enclave boot's launch input where the provider hands it as the guest's environment (--launch=env): B and the
	// per-VM token under UR_ENCLAVE_, read once and taken out of the environment, so nothing the daemon starts inherits
	// them (DESIGN-COMPUTE §11.4; ENC-M14-10)
	"cli/cmd_enclave_boot.go",
	// ur gateway run's runner, which passes its whole environment on to the harness it starts, less the names it sets
	// to its own base URL and session key, reading no variable (DESIGN-COMPUTE §8.8, Q-GW-6; GW-M12-08)
	"cli/cmd_gateway_run.go",
	// asks an installed harness for its version, with the environment that the person's programs have
	"cli/cmd_gateway_status.go",
	"cli/commands.go",
	// APPIMAGE alone, the file that the Linux app was started from
	"cli/in_app.go",
	"cli/keychain_linux.go",
	"cli/unit_linux.go",
	// The Linux file editor uses only XDG_RUNTIME_DIR for its temporary directory.
	"daemon_file_editor_copy_unix.go",
	"daemon_socket_unix.go",
	// the enclave's seccomp shim, which passes its whole environment on to the program it execs, reading no variable
	"enclave_container_linux.go",
	// ur jj setup, which passes its whole environment on to the person's jj and compares its PATH, reading no other
	// variable. testCloudJjInheritors holds who may leave it to do so.
	"evs_local_jj.go",
	// the same shim of a private command (HUMAN-5; DESIGN-COMPUTE 37.16), whose values come on descriptors instead
	"enclave_container_private_linux.go",
	// a test binary's stand-in for the agents' container, which reads PATH alone for the commands it starts
	"harness_container_process_testhooks.go",
	"identity_host_stores.go",
	// the ur-engine helper's main, which reads what to confine itself to, three directories, and passes its whole
	// environment on to its exec into the confined image (INFER-M11-05)
	"infer_engine_helper_main.go",
	// a test binary serving as ur-engine, which confines itself by the same three directories and exec
	"infer_engine_testhooks.go",
	"mcp/restore_point.go",
	// The Antigravity desktop passes only the fixed session names checked below.
	"plan_google_process_unix.go",
	// ProgramEnvironment, the environment for git and the person's other programs less what an AppImage put there. Who
	// calls it is in this list too.
	"program_environment.go",
	"state_dir.go",
}

// The files that may open the person's jj without giving it an environment, so that it inherits this process's: the ur
// command alone. The daemon and the harnesses it starts name the environment, or a key in theirs would reach jj.
var testCloudJjInheritors = []string{"cli/cmd_jj.go"}

// A directory the release puts a tagged module in, such as v2026 (§4.9).
var testCloudVersionDirectoryPattern = regexp.MustCompile(`^v[0-9]+$`)

// The repository's top, which holds cli/, from root, the module's directory: root itself in development, and on a
// version branch, where the release moves the root module into v2026/ and leaves cli, which it never tags, in place
// (§4.9), the directory above it.
func testCloudRepositoryTop(root string) (string, error) {
	absoluteRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if testCloudVersionDirectoryPattern.MatchString(filepath.Base(absoluteRoot)) {
		return filepath.Dir(absoluteRoot), nil
	}
	return absoluteRoot, nil
}

// Every non-test Go file of ur's own packages, the root package and mcp in root, the module's directory, and cli at
// the repository's top, from its path in the development layout, as testCloudEnvironmentReaders names it, to where it
// is read.
func testCloudSourceFilePaths(root string) (map[string]string, error) {
	top, err := testCloudRepositoryTop(root)
	if err != nil {
		return nil, err
	}
	packageDirectories := map[string]string{".": root, "mcp": filepath.Join(root, "mcp"), "cli": filepath.Join(top, "cli")}
	sourceFilePaths := map[string]string{}
	for packageName, directory := range packageDirectories {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			sourceFilePaths[path.Join(packageName, name)] = filepath.Join(directory, name)
		}
	}
	return sourceFilePaths, nil
}

// testCloudSourceFilePaths, failing a scan that reads too few files to be ur's source.
func testCloudSourceFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	sourceFilePaths, err := testCloudSourceFilePaths(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(sourceFilePaths) < 100 {
		t.Fatalf("only %d source files under %s: the scan is not reading ur's source", len(sourceFilePaths), root)
	}
	return sourceFilePaths
}

// The desktop reads one name at a time from a literal list. Check the
// actual loop input and the call's binding before admitting this reader.
// No fixture or check needs to look up any value from this process.
func testCloudDesktopRead(loop *ast.RangeStmt) *ast.CallExpr {
	names := []string{"PATH", "USER", "LANG", "LC_ALL", "TMPDIR", "DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME"}
	key, ok := loop.Value.(*ast.Ident)
	if !ok || key.Name == "_" || loop.Tok != token.DEFINE || len(loop.Body.List) != 1 {
		return nil
	}
	values, ok := loop.X.(*ast.CompositeLit)
	if !ok || len(values.Elts) != len(names) {
		return nil
	}
	for i, expr := range values.Elts {
		name, ok := expr.(*ast.BasicLit)
		if !ok || name.Kind != token.STRING || name.Value != strconv.Quote(names[i]) {
			return nil
		}
	}
	// The lookup occurs first, before any statement can change the key.
	branch, ok := loop.Body.List[0].(*ast.IfStmt)
	if !ok {
		return nil
	}
	init, ok := branch.Init.(*ast.AssignStmt)
	if !ok || len(init.Rhs) != 1 {
		return nil
	}
	call, ok := init.Rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil
	}
	arg, ok := call.Args[0].(*ast.Ident)
	if !ok || arg.Name != key.Name {
		return nil
	}
	return call
}

// Each new reader gets exactly one reviewed read. An additional read,
// dynamic variable name or inherited environment fails even in a listed file.
func testCloudReviewedRead(file string, parsed *ast.File) bool {
	var allowed *ast.SelectorExpr
	var reads []*ast.SelectorExpr
	ast.Inspect(parsed, func(node ast.Node) bool {
		switch item := node.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := item.X.(*ast.Ident); ok && (pkg.Name == "os" || pkg.Name == "syscall") &&
				slices.Contains([]string{"Getenv", "LookupEnv", "Environ", "ExpandEnv"}, item.Sel.Name) {
				reads = append(reads, item)
			}
		case *ast.CallExpr:
			if file == "daemon_file_editor_copy_unix.go" && len(item.Args) == 1 {
				name, ok := item.Args[0].(*ast.BasicLit)
				if ok && name.Kind == token.STRING && name.Value == strconv.Quote("XDG_RUNTIME_DIR") {
					if access, ok := item.Fun.(*ast.SelectorExpr); ok && access.Sel.Name == "Getenv" {
						allowed = access
					}
				}
			}
		case *ast.RangeStmt:
			if file == "plan_google_process_unix.go" {
				if call := testCloudDesktopRead(item); call != nil {
					if access, ok := call.Fun.(*ast.SelectorExpr); ok && access.Sel.Name == "LookupEnv" {
						allowed = access
					}
				}
			}
		}
		return true
	})
	return len(reads) == 1 && reads[0] == allowed
}

// Whether a file opens jj without giving it an environment. Only a call with its arguments written out in place, an
// Environment among them that is not nil, gives one; any other use of OpenEvsJj counts as none.
func testCloudJjInherits(parsed *ast.File) bool {
	const open = "OpenEvsJj"
	given := map[*ast.Ident]bool{}
	inherits := false
	ast.Inspect(parsed, func(node ast.Node) bool {
		switch item := node.(type) {
		case *ast.FuncDecl:
			given[item.Name] = true
		case *ast.CallExpr:
			var name *ast.Ident
			switch fun := item.Fun.(type) {
			case *ast.Ident:
				name = fun
			case *ast.SelectorExpr:
				name = fun.Sel
			}
			if name == nil || name.Name != open || len(item.Args) != 2 {
				return true
			}
			address, ok := item.Args[1].(*ast.UnaryExpr)
			if !ok || address.Op != token.AND {
				return true
			}
			args, ok := address.X.(*ast.CompositeLit)
			if !ok {
				return true
			}
			for _, element := range args.Elts {
				field, ok := element.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				key, isIdent := field.Key.(*ast.Ident)
				value, isValueIdent := field.Value.(*ast.Ident)
				if isIdent && key.Name == "Environment" && !(isValueIdent && value.Name == "nil") {
					given[name] = true
				}
			}
		case *ast.Ident:
			// a call is seen before its name
			if item.Name == open && !given[item] {
				inherits = true
			}
		}
		return true
	})
	return inherits
}

// A call that leaves the environment out, gives nil, or hides its arguments counts as inheriting.
func TestCloudJjInheritsUnlessGivenAnEnvironment(t *testing.T) {
	for _, test := range []struct {
		name, body string
		inherits   bool
	}{
		{name: "none given", body: "sidecar.OpenEvsJj(ctx, &sidecar.EvsJjArgs{Path: path})", inherits: true},
		{name: "nil given", body: "sidecar.OpenEvsJj(ctx, &sidecar.EvsJjArgs{Path: path, Environment: nil})", inherits: true},
		{name: "arguments made elsewhere", body: "args := &EvsJjArgs{Environment: environment}; OpenEvsJj(ctx, args)", inherits: true},
		{name: "no direct call", body: "open := sidecar.OpenEvsJj; open(ctx, args)", inherits: true},
		{name: "one of two", body: "OpenEvsJj(ctx, &EvsJjArgs{Environment: environment}); OpenEvsJj(ctx, &EvsJjArgs{})", inherits: true},
		{name: "given", body: "sidecar.OpenEvsJj(ctx, &sidecar.EvsJjArgs{Path: path, Environment: environment})", inherits: false},
		{name: "not used", body: "sidecar.OpenOther(ctx, &sidecar.EvsJjArgs{Path: path})", inherits: false},
	} {
		parsed, err := parser.ParseFile(token.NewFileSet(), "fixture.go", "package fixture\nfunc OpenEvsJjFixture() { "+test.body+" }", parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s did not parse: %v", test.name, err)
		}
		if testCloudJjInherits(parsed) != test.inherits {
			t.Errorf("%s: inherits %t", test.name, !test.inherits)
		}
	}
}

// Recognize only the reviewed environment reads in their designated files.
func TestCloudReviewedEnvironmentNames(t *testing.T) {
	const editor = "daemon_file_editor_copy_unix.go"
	const desktop = "plan_google_process_unix.go"
	const read = "os.Getenv(\"XDG_RUNTIME_DIR\")"
	const loop = "for _, key := range []string{\"PATH\",\"USER\",\"LANG\",\"LC_ALL\",\"TMPDIR\",\"DISPLAY\",\"WAYLAND_DISPLAY\",\"DBUS_SESSION_BUS_ADDRESS\",\"XDG_RUNTIME_DIR\",\"XDG_CONFIG_HOME\",\"XDG_DATA_HOME\"} { if value, ok := os.LookupEnv(key); ok { use(value) } }"
	for _, test := range []struct {
		name, file, body string
		accepted         bool
	}{
		{name: "runtime directory", file: editor, body: read, accepted: true},
		{name: "desktop names", file: desktop, body: loop, accepted: true},
		{name: "different name", file: editor, body: "os.Getenv(\"ACCESS_TOKEN\")", accepted: false},
		{name: "variable editor name", file: editor, body: "os.Getenv(key)", accepted: false},
		{name: "inherited environment", file: desktop, body: loop + "; os.Environ()", accepted: false},
		{name: "changed entry", file: desktop, body: strings.Replace(loop, "LANG", "API_KEY", 1), accepted: false},
		{name: "computed entry", file: desktop, body: strings.Replace(loop, "\"LANG\"", "name", 1), accepted: false},
		{name: "reassigned key", file: desktop, body: strings.Replace(loop, "if value", "key = other; if value", 1), accepted: false},
		{name: "unbound key", file: desktop, body: strings.Replace(loop, "LookupEnv(key)", "LookupEnv(other)", 1), accepted: false},
	} {
		parsed, err := parser.ParseFile(token.NewFileSet(), "fixture.go", "package fixture\nfunc read() { "+test.body+" }", parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("%s did not parse: %v", test.name, err)
		}
		if testCloudReviewedRead(test.file, parsed) != test.accepted {
			t.Errorf("incorrect environment scope for %s", test.name)
		}
	}
}

// CC4, and QD-041's rule: nothing reads a key from the agent's environment. An environment holding an auth key's
// prefix, in a value or a name, is one ur enrolls nothing under; an ordinary one is not. And in ur's own source the
// environment is read only by the files listed, none of them by a name that says key, token, secret or password.
func TestNoKeyInAgentEnv(t *testing.T) {
	ordinary := []string{"HOME=/home/agent", "PATH=/usr/bin:/bin", "HTTPS_PROXY=http://proxy.example.test:3128", "PS1=# ", "UR_INSTANCE=cloud"}
	if HarnessCloudEnvironmentHoldsKey(ordinary) || HarnessCloudEnvironmentHoldsKey(nil) {
		t.Error("an environment with no key reads as holding one")
	}
	holding := [][]string{
		append(slices.Clone(ordinary), "UR_AUTH_KEY="+testCloudKey),
		append(slices.Clone(ordinary), "SETUP_NOTE=run ur connect --token "+testCloudKey+" first"),
		append(slices.Clone(ordinary), harnessCloudKeyPrefix+"x=1"),
		{"ANYTHING=" + harnessCloudKeyPrefix},
	}
	for index, environ := range holding {
		if !HarnessCloudEnvironmentHoldsKey(environ) {
			t.Errorf("environment %d holds a key and reads as holding none", index)
		}
	}
	// the prefix is the format's: sidecar's own redaction covers a key by it
	if shown := sidecar.RedactAuthKey("key " + testCloudKey); strings.Contains(shown, testCloudKey) || !strings.HasPrefix(shown, "key "+harnessCloudKeyPrefix) {
		t.Errorf("the prefix is not the one sidecar covers a key by: %q", shown)
	}
	if strings.Contains(ErrHarnessCloudKeyEnvironment.Error(), harnessCloudKeyPrefix) {
		t.Error("the refusal names the key's text")
	}

	// the source: every read of the environment in ur's own packages
	sourceFilePaths := testCloudSourceFiles(t, "..")
	readers := map[string]bool{}
	jjInheritors := []string{}
	fileSet := token.NewFileSet()
	for _, file := range slices.Sorted(maps.Keys(sourceFilePaths)) {
		parsed, err := parser.ParseFile(fileSet, sourceFilePaths[file], nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if (file == "daemon_file_editor_copy_unix.go" || file == "plan_google_process_unix.go") && !testCloudReviewedRead(file, parsed) {
			t.Errorf("%s reads outside its reviewed environment names", file)
		}
		if testCloudJjInherits(parsed) {
			jjInheritors = append(jjInheritors, file)
		}
		ast.Inspect(parsed, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.SelectorExpr:
				if x, ok := node.X.(*ast.Ident); ok && (x.Name == "os" || x.Name == "syscall") &&
					slices.Contains([]string{"Getenv", "LookupEnv", "Environ", "ExpandEnv"}, node.Sel.Name) {
					readers[file] = true
				}
			case *ast.CallExpr:
				name := ""
				switch fun := node.Fun.(type) {
				case *ast.Ident:
					name = fun.Name
				case *ast.SelectorExpr:
					name = fun.Sel.Name
				}
				if name == "ProgramEnvironment" {
					readers[file] = true
				}
				if lowered := strings.ToLower(name); lowered != "getenv" && lowered != "lookupenv" {
					return true
				}
				for _, arg := range node.Args {
					literal, ok := arg.(*ast.BasicLit)
					if !ok || literal.Kind != token.STRING {
						continue
					}
					variable, _ := strconv.Unquote(literal.Value)
					for _, word := range []string{"KEY", "TOKEN", "SECRET", "PASS", "AUTH"} {
						if strings.Contains(strings.ToUpper(variable), word) {
							t.Errorf("%s reads the environment's %s", file, variable)
						}
					}
				}
			}
			return true
		})
	}
	found := []string{}
	for file := range readers {
		found = append(found, file)
	}
	slices.Sort(found)
	if !slices.Equal(found, testCloudEnvironmentReaders) {
		t.Errorf("the files reading the environment:\n%s\nlisted:\n%s", strings.Join(found, "\n"), strings.Join(testCloudEnvironmentReaders, "\n"))
	}
	if !slices.Equal(jjInheritors, testCloudJjInheritors) {
		t.Errorf("the files whose jj inherits the environment: %v, listed: %v", jjInheritors, testCloudJjInheritors)
	}
}

// The scan reads cli where each layout keeps it: under the module in development, and on a version branch at the
// repository's top beside the module's v2026/ (§4.9), where the release's make check stopped at "open ../cli"
// (QD-1003). Each file keeps its development name, as testCloudEnvironmentReaders gives it, and the repository's top,
// beside which server is read, is the same directory in both.
func TestCloudSourceFilesReadCliInEitherLayout(t *testing.T) {
	write := func(filePath string) {
		if err := os.MkdirAll(filepath.Dir(filePath), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filePath, []byte("package planted\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, moduleDirectory := range []string{"sidecar", filepath.Join("sidecar", "v2026")} {
		siblings := t.TempDir()
		top := filepath.Join(siblings, "sidecar")
		root := filepath.Join(siblings, moduleDirectory)
		write(filepath.Join(root, "state_dir.go"))
		write(filepath.Join(root, "state_dir_test.go"))
		write(filepath.Join(root, "mcp", "restore_point.go"))
		write(filepath.Join(top, "cli", "commands.go"))
		sourceFilePaths, err := testCloudSourceFilePaths(root)
		if err != nil {
			t.Fatalf("%s: %v", moduleDirectory, err)
		}
		want := map[string]string{
			"state_dir.go":         filepath.Join(root, "state_dir.go"),
			"mcp/restore_point.go": filepath.Join(root, "mcp", "restore_point.go"),
			"cli/commands.go":      filepath.Join(top, "cli", "commands.go"),
		}
		if !maps.Equal(sourceFilePaths, want) {
			t.Errorf("%s: read %v, want %v", moduleDirectory, sourceFilePaths, want)
		}
		if got, err := testCloudRepositoryTop(root); err != nil || got != top {
			t.Errorf("%s: the repository's top reads as %q, %v, want %q", moduleDirectory, got, err, top)
		}
	}
}

// The key file is read once and gone: the key comes back without its line end, the file is removed, and a second
// take finds nothing.
func TestCloudKeyFileIsTakenOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owner-only file mode")
	}
	path := filepath.Join(t.TempDir(), "authkey")
	if err := os.WriteFile(path, []byte(testCloudKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := TakeHarnessCloudKeyFile(path, nil)
	if err != nil || string(key) != testCloudKey {
		t.Fatalf("the key taken: %d bytes, %v", len(key), err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the key file is still there: %v", err)
	}
	if _, err := TakeHarnessCloudKeyFile(path, nil); !errors.Is(err, ErrHarnessCloudKeyFile) {
		t.Errorf("a second take: %v", err)
	}
	// a read-only file of its owner's is taken too
	if err := os.WriteFile(path, []byte(testCloudKey), 0o400); err != nil {
		t.Fatal(err)
	}
	if key, err := TakeHarnessCloudKeyFile(path, nil); err != nil || string(key) != testCloudKey {
		t.Errorf("a 0400 key file: %v", err)
	}
}

// A file that is not its owner's alone, a link, a directory, a relative path, an empty file and one longer than a key
// are refused by the one error, which names neither the path nor the key, and a file refused for what it is stays
// where it was.
func TestCloudKeyFileRefusals(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no owner-only file mode")
	}
	directory := t.TempDir()
	write := func(name string, content string, mode os.FileMode) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	settings := &sidecar.AuthKeySettings{MaxByteCount: len(testCloudKey)}
	target := write("target", testCloudKey, 0o600)
	link := filepath.Join(directory, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	kept := map[string]string{
		"group-readable": write("group", testCloudKey, 0o640),
		"world-readable": write("world", testCloudKey, 0o604),
		"a link":         link,
		"a directory":    directory,
		"too long":       write("long", testCloudKey+"0123", 0o600),
	}
	for name, path := range kept {
		key, err := TakeHarnessCloudKeyFile(path, settings)
		if !errors.Is(err, ErrHarnessCloudKeyFile) || key != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s: the refused file was removed: %v", name, err)
		}
	}
	if _, err := os.Lstat(target); err != nil {
		t.Errorf("the link's target was removed: %v", err)
	}
	for name, path := range map[string]string{
		"relative": "authkey",
		"missing":  filepath.Join(directory, "none"),
		"empty":    write("empty", "\n", 0o600),
	} {
		if key, err := TakeHarnessCloudKeyFile(path, settings); !errors.Is(err, ErrHarnessCloudKeyFile) || key != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if text := ErrHarnessCloudKeyFile.Error(); strings.Contains(text, directory) || strings.Contains(text, harnessCloudKeyPrefix) {
		t.Errorf("the refusal's text: %q", text)
	}
}

// The committed SessionStart step is one command of ur's path, the key file and the instance, each one shell word.
func TestCloudConnectCommand(t *testing.T) {
	if got := HarnessCloudConnectCommand("/usr/local/bin/ur", "/home/agent/.ur-authkey", ""); got != "/usr/local/bin/ur connect --token-file /home/agent/.ur-authkey --ephemeral" {
		t.Errorf("the command: %q", got)
	}
	got := HarnessCloudConnectCommand("/opt/my tools/ur", "/home/agent/key file", "cloud")
	if got != "'/opt/my tools/ur' connect --token-file '/home/agent/key file' --ephemeral --instance cloud" {
		t.Errorf("the quoted command: %q", got)
	}
	if words := harnessShellWords(got); len(words) != 7 || words[0] != "/opt/my tools/ur" || words[3] != "/home/agent/key file" {
		t.Errorf("the command's words: %q", words)
	}
	if strings.Contains(got, harnessCloudKeyPrefix) {
		t.Error("the committed command holds a key's prefix")
	}
}

// The hook's line at a session's start names the machine's network, for the person: by name and id, by the id alone where
// the name holds an address, and which device was left behind where a sign-in was given up. It is a JSON object with the
// one field Claude Code shows the user, and no other harness, event or half-read event gets one.
func TestHookNamesTheEphemeralMachinesNetwork(t *testing.T) {
	networkId, clientId := sidecar.NewId(), sidecar.NewId()
	event := &HookEvent{Harness: claudeHookHarness, Kind: HookEventSessionStart}
	message := func(network *sidecar.DaemonEphemeralNetwork) string {
		t.Helper()
		answer := map[string]string{}
		if err := json.Unmarshal(HookEphemeralNetworkNotice(event, network), &answer); err != nil || len(answer) != 1 {
			t.Fatalf("the notice of %+v: %v, %v", network, answer, err)
		}
		return answer["systemMessage"]
	}
	named := message(&sidecar.DaemonEphemeralNetwork{NetworkId: networkId, Name: `a "synthetic" net`})
	if !strings.Contains(named, `"a \"synthetic\" net" (`+networkId.String()+`)`) || !strings.Contains(named, "end this session") {
		t.Errorf("a named network: %q", named)
	}
	for _, name := range []string{"", "dana@example.com"} {
		if text := message(&sidecar.DaemonEphemeralNetwork{NetworkId: networkId, Name: name}); !strings.Contains(text, "the network "+networkId.String()+".") || strings.Contains(text, "@") {
			t.Errorf("the name %q: %q", name, text)
		}
	}
	left := message(&sidecar.DaemonEphemeralNetwork{NetworkId: networkId, LeftClientId: &clientId})
	if !strings.Contains(left, "not signed in") || !strings.Contains(left, clientId.String()) || !strings.Contains(left, networkId.String()) {
		t.Errorf("a device left behind: %q", left)
	}
	network := &sidecar.DaemonEphemeralNetwork{NetworkId: networkId}
	for _, other := range []*HookEvent{
		nil,
		{Harness: "codex", Kind: HookEventSessionStart},
		{Harness: claudeHookHarness, Kind: HookEventStop},
		{Harness: claudeHookHarness, Kind: HookEventSessionStart, Drifted: true},
		{Harness: claudeHookHarness, Kind: HookEventSessionStart, Unknown: true},
	} {
		if notice := HookEphemeralNetworkNotice(other, network); notice != nil {
			t.Errorf("%+v is answered %q", other, notice)
		}
	}
	if notice := HookEphemeralNetworkNotice(event, nil); notice != nil {
		t.Errorf("no network is answered %q", notice)
	}
}

// The key file's path a project install of args takes, named as the VM reads it.
const testCloudKeyFile = "/run/ur/authkey"

// The cloud profile (§16.9; QD-041): a project install with a key file commits one session-start step that takes the
// key file with ur connect --token-file --ephemeral and then runs ur hook, every other step ur hook alone; no
// committed file holds a key; the seal holds the path, so the daemon's check reads the install unchanged, a
// session-start step with its connect cut reads changed, and running the install again restores it.
func TestProjectCloudProfileCommitsConnectStep(t *testing.T) {
	for _, harness := range []string{"claude", "codex"} {
		home := testHarnessHome(t, harness)
		project := t.TempDir()
		state := t.TempDir()
		args := testHarnessArgs(harness, home, state)
		args.ProjectDirectory = project
		args.CloudKeyFile = testCloudKeyFile
		plan := testInstallHarness(t, args)
		if plan.Seal.CloudKeyFile != testCloudKeyFile {
			t.Errorf("%s: the seal's key file: %q", harness, plan.Seal.CloudKeyFile)
		}
		connect := HarnessCloudConnectCommand(testHarnessUrPath, testCloudKeyFile, "")
		start := connect + " </dev/null >/dev/null 2>&1; " + testHarnessUrPath + " hook " + harness
		holders := 0
		for _, file := range plan.Files {
			content, err := os.ReadFile(file.Path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(content), harnessCloudKeyPrefix) {
				t.Errorf("%s: %s holds an auth key's prefix", harness, file.Path)
			}
			if count := strings.Count(string(content), "connect "+HarnessCloudKeyFileFlag); count != 0 {
				holders += count
				encoded, err := harnessJsonEncode(start, "", "")
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(content), encoded) {
					t.Errorf("%s: %s holds no session-start step %s:\n%s", harness, file.Path, encoded, content)
				}
			}
		}
		if holders != 1 {
			t.Errorf("%s: %d connect steps committed, want the session start's one", harness, holders)
		}
		if words := harnessShellWords(start); !harnessUrStepWords(words) || !plan.template.ownsCommand(start) {
			t.Errorf("%s: the session-start step is not read as ur's: %q", harness, words)
		}
		check := testHarnessCheck(state)
		if testHarnessChanged(t, check, harness, project) {
			t.Errorf("%s: the cloud profile as installed reads changed", harness)
		}
		again, err := PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		if changed, err := again.Changed(); err != nil || changed {
			t.Errorf("%s: a second install changes something: %t %v", harness, changed, err)
		}

		// the connect step cut from the committed file: the check reads it changed, and the install restores it
		var hooksPath string
		for _, file := range plan.Files {
			if content, _ := os.ReadFile(file.Path); strings.Contains(string(content), "connect "+HarnessCloudKeyFileFlag) {
				hooksPath = file.Path
			}
		}
		encodedStart, _ := harnessJsonEncode(start, "", "")
		encodedHook, _ := harnessJsonEncode(testHarnessUrPath+" hook "+harness, "", "")
		content, err := os.ReadFile(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		cut := strings.Replace(string(content), encodedStart, encodedHook, 1)
		if err := os.WriteFile(hooksPath, []byte(cut), 0o644); err != nil {
			t.Fatal(err)
		}
		if !testHarnessChanged(t, check, harness, project) {
			t.Errorf("%s: a session-start step with its connect cut reads unchanged", harness)
		}
		testInstallHarness(t, args)
		restored, err := os.ReadFile(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(restored) != string(content) {
			t.Errorf("%s: the install did not restore the session-start step:\n%s", harness, restored)
		}
		if testHarnessChanged(t, check, harness, project) {
			t.Errorf("%s: the restored profile reads changed", harness)
		}

		// without a key file the same project commits ur hook alone, and the seal changes with it
		args.CloudKeyFile = ""
		plain := testInstallHarness(t, args)
		if plain.Seal.ConfigSha256 == plan.Seal.ConfigSha256 {
			t.Errorf("%s: the seal is the same with and without the connect step", harness)
		}
		after, err := os.ReadFile(hooksPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(after), "connect") {
			t.Errorf("%s: an install with no key file left a connect step:\n%s", harness, after)
		}
	}
}

// What the cloud profile refuses, each beside the install that passes: a key file with no project, a harness that
// reports no session start, a path the VM would read against a working directory, one holding a control character,
// and a key pasted where the path belongs.
func TestProjectCloudProfileRefusals(t *testing.T) {
	plan := func(harness string, update func(args *HarnessInstallArgs)) error {
		args := testHarnessArgs(harness, testHarnessHome(t, harness), t.TempDir())
		args.ProjectDirectory = t.TempDir()
		args.CloudKeyFile = testCloudKeyFile
		update(args)
		_, err := PlanHarnessInstall(args)
		return err
	}
	if err := plan("claude", func(args *HarnessInstallArgs) {}); err != nil {
		t.Fatalf("the twin: %v", err)
	}
	refusals := map[string]func(args *HarnessInstallArgs){
		"no project":          func(args *HarnessInstallArgs) { args.ProjectDirectory = "" },
		"a relative path":     func(args *HarnessInstallArgs) { args.CloudKeyFile = "run/ur/authkey" },
		"a directory's path":  func(args *HarnessInstallArgs) { args.CloudKeyFile = "/run/ur/" },
		"a control character": func(args *HarnessInstallArgs) { args.CloudKeyFile = "/run/ur/auth\nkey" },
		"a key as the path":   func(args *HarnessInstallArgs) { args.CloudKeyFile = "/" + testCloudKey },
	}
	for name, update := range refusals {
		if err := plan("claude", update); !errors.Is(err, ErrHarnessCloudProfile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := plan("grok", func(args *HarnessInstallArgs) {}); !errors.Is(err, ErrHarnessCloudProfile) {
		t.Errorf("a harness with no session start: %v", err)
	}
	if err := plan("grok", func(args *HarnessInstallArgs) { args.CloudKeyFile = "" }); err != nil {
		t.Errorf("cursor's twin, with no key file: %v", err)
	}
}

// D-MCP-7: no URnetwork-hosted MCP serves sidecar tools, so server/mcp imports no sidecar package. The server
// repository is this one's sibling in every checkout that builds both, beside the repository's top, which on a version
// branch is above the module's v2026/ (§4.9); where it is absent there is nothing to read.
func TestServerMcpImportsNoSidecar(t *testing.T) {
	top, err := testCloudRepositoryTop("..")
	if err != nil {
		t.Fatal(err)
	}
	// this repository's path in either spelling, development's or the release's with its /vN, put together so the
	// release's rewrite of quoted paths leaves it as it is
	sidecarPath := "github.com/urnetwork/" + "sidecar"
	directory := filepath.Join(filepath.Dir(top), "server", "mcp")
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("no server repository beside this one")
	}
	if err != nil {
		t.Fatal(err)
	}
	fileSet := token.NewFileSet()
	read := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		parsed, err := parser.ParseFile(fileSet, filepath.Join(directory, entry.Name()), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		read += 1
		for _, spec := range parsed.Imports {
			path, _ := strconv.Unquote(spec.Path.Value)
			if path == sidecarPath || strings.HasPrefix(path, sidecarPath+"/") {
				t.Errorf("server/mcp/%s imports %s", entry.Name(), path)
			}
		}
	}
	if read == 0 {
		t.Fatal("server/mcp holds no Go file: the test read nothing")
	}
}

// A writer with nothing reachable: every draft waits in the spool while offline, and seals once it is not.
type testCloudSpoolingWriter struct {
	inner     *testRecordWriter
	stateLock sync.Mutex
	offline   bool
	spooled   []*sidecar.RecordDraft
}

func (self *testCloudSpoolingWriter) Append(draft *sidecar.RecordDraft) ([]*sidecar.RecordEntryRef, error) {
	spooled := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.offline {
			self.spooled = append(self.spooled, draft)
		}
		return self.offline
	}()
	if spooled {
		return []*sidecar.RecordEntryRef{{Spooled: true}}, nil
	}
	return self.inner.Append(draft)
}

func (self *testCloudSpoolingWriter) setOffline(offline bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.offline = offline
}

func (self *testCloudSpoolingWriter) spooledCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.spooled)
}

// Codex's agent phase blocks the internet, so ur's daemon spools: a session captured while the writer can seal
// nothing loses no event, fails no hook and counts no missed event, and its entries seal again once the writer does.
func TestOfflinePhaseSpools(t *testing.T) {
	env := newIngestTestEnv(t)
	writer := &testCloudSpoolingWriter{inner: env.writer, offline: true}
	env.ingest.detach()
	env.ingest = NewIngest(&IngestArgs{
		Server:    env.server,
		Writers:   func(network McpNetwork) (sidecar.RecordWriter, error) { return writer, nil },
		Redactors: func(network McpNetwork) (*sidecar.Redactor, error) { return env.redactor, nil },
		Record:    sidecar.DefaultSidecarSettings().Record,
	})
	harness := env.harnessIn(sidecartest.FakeHarnessCodex)
	steps := []error{
		harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "Fix the build"})),
		harness.ToolCall("s1", true, "Bash", map[string]any{"command": "make"}),
		harness.ToolCall("s1", false, "Bash", map[string]any{"command": "make"}),
	}
	for index, err := range steps {
		if err != nil {
			t.Fatalf("offline step %d failed its hook: %v", index, err)
		}
	}
	runId := env.runOf("codex", "s1")
	offlineCount := writer.spooledCount()
	if offlineCount == 0 {
		t.Fatal("nothing was handed to the writer while offline")
	}
	if sealed := len(directoryAllDrafts(env.writer)); sealed != 0 {
		t.Fatalf("%d entries sealed while offline", sealed)
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Error("a spooled event was counted as missed")
	}

	// the phase ends: the writer seals again, and the run's later entries are sealed ones
	writer.setOffline(false)
	if err := harness.ToolCall("s1", false, "Bash", map[string]any{"command": "make test"}); err != nil {
		t.Fatal(err)
	}
	if writer.spooledCount() != offlineCount {
		t.Error("an entry spooled after the writer could seal")
	}
	if len(directoryAllDrafts(env.writer)) == 0 {
		t.Error("nothing sealed after the writer could seal")
	}
	if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
		t.Error("an event was counted as missed")
	}
}

// §16.9's witness bound (owner decision 129; D-TRUST-10): from witness_bound_hours a cloud sidecar's shared-group
// writes stop, which reaches its record writer as evs refusing its deposits. Through RECORD's own writer, depositing
// to its sponsor's vault as a tagged sidecar does: while evs refuses, every hook still succeeds, each entry is sealed
// and kept in the writer's journal, nothing reaches evs, and the run counts no missed event; once evs takes deposits
// again the same entries land, none lost. The twin, a gate never closed, lands them at the first flush.
func TestWitnessBoundSpoolsCapture(t *testing.T) {
	for _, bound := range []bool{true, false} {
		env := newIngestTestEnv(t)
		ctx := context.Background()
		streams := sidecartest.NewFakeRecordStreams(env.clock, nil, nil)
		vaultId, err := streams.NewRepo(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, key, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		// the agent's identity key, the double key of key's seed (owner decision 821)
		publicKey := sidecartest.IdentityPublicKeyOf(key)
		// the cloud agent: tagged, so it has a sponsor and no member, and the sponsor's vault takes its deposits alone
		agentId := sidecar.NewId()
		sponsorId := sidecar.NewId()
		ownerDeviceId := sidecar.NewId()
		if err := streams.Grant(vaultId, agentId, sidecartest.RecordStreamsScope{Deposit: true}); err != nil {
			t.Fatal(err)
		}
		if err := streams.Grant(vaultId, ownerDeviceId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true}); err != nil {
			t.Fatal(err)
		}
		auth := sidecartest.NewFakeRecordAuth()
		auth.Append(&sidecartest.FakeRecordAuthFixture{
			TimeMillis:   env.clock.Now().UnixMilli(),
			IdentityKeys: map[sidecar.Id][]byte{agentId: publicKey},
			Members:      map[sidecar.Id]sidecar.Id{ownerDeviceId: sponsorId},
			Sponsors:     map[sidecar.Id]sidecar.Id{agentId: sponsorId},
			Repos: map[sidecar.Id]*sidecartest.FakeRecordRepoAuth{vaultId: {
				Readers:    []sidecar.Id{ownerDeviceId},
				Writers:    []sidecar.Id{ownerDeviceId},
				Consented:  []sidecar.Id{ownerDeviceId},
				Depositors: []sidecar.Id{agentId},
			}},
			Vaults: map[sidecar.Id]sidecar.Id{sponsorId: vaultId},
		})
		store, err := env.network.LocalStore().Directory("record", "record")
		if err != nil {
			t.Fatal(err)
		}
		record, err := sidecar.NewSidecarRecord(&sidecar.SidecarRecordArgs{
			SidecarId:         agentId,
			IdentityPublicKey: publicKey,
			Store:             store,
			Sign: func(purpose string, signedType bridge.SignedType, body []byte, signAgentId *sidecar.Id) (*bridge.Signed, error) {
				return &bridge.Signed{
					Body:      bytes.Clone(body),
					SignerId:  agentId.Bytes(),
					Signature: sidecartest.SigningKeyOf(key).Sign(purpose, signedType, body),
					Type:      uint32(signedType),
				}, nil
			},
			Runs:     &ingestTestRunView{network: env.network},
			Streams:  streams.For(agentId),
			Auth:     func() sidecar.RecordAuthView { return auth.Tip() },
			Clock:    env.clock,
			Settings: sidecar.DefaultSidecarSettings().Record,
		})
		if err != nil {
			t.Fatal(err)
		}
		env.ingest.detach()
		env.ingest = NewIngest(&IngestArgs{
			Server:    env.server,
			Writers:   func(network McpNetwork) (sidecar.RecordWriter, error) { return record.Writer(), nil },
			Redactors: func(network McpNetwork) (*sidecar.Redactor, error) { return env.redactor, nil },
			Record:    sidecar.DefaultSidecarSettings().Record,
		})
		deposited := func() int {
			heads, err := streams.For(ownerDeviceId).DepositRefs(ctx, vaultId)
			if err != nil {
				t.Fatal(err)
			}
			return len(heads)
		}

		streams.SetGateClosed(vaultId, bound)
		harness := env.harnessIn(sidecartest.FakeHarnessCodex)
		steps := []error{
			harness.Hook(harness.Payload("s1", "UserPromptSubmit", map[string]any{"prompt": "Fix the build"})),
			harness.ToolCall("s1", true, "Bash", map[string]any{"command": "make"}),
			harness.ToolCall("s1", false, "Bash", map[string]any{"command": "make"}),
		}
		for index, err := range steps {
			if err != nil {
				t.Fatalf("bound %t: step %d failed its hook: %v", bound, index, err)
			}
		}
		runId := env.runOf("codex", "s1")
		flushErr := record.Flush(ctx)
		if bound {
			if flushErr == nil || deposited() != 0 {
				t.Errorf("past the bound: the flush answered %v with %d deposit refs", flushErr, deposited())
			}
			if code, refused := sidecar.RecordStreamRefusalCode(flushErr); !refused {
				t.Errorf("the stop did not arrive as an evs refusal: %v (%v)", flushErr, code)
			}
			if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
				t.Error("an entry evs refused was counted as a missed event")
			}
			// a hook past the bound still succeeds, its entry kept behind the others
			if err := harness.ToolCall("s1", false, "Bash", map[string]any{"command": "make test"}); err != nil {
				t.Fatalf("a hook past the bound failed: %v", err)
			}
			// the witness returns: evs takes the deposits, the kept entries among them
			streams.SetGateClosed(vaultId, false)
			flushErr = record.Flush(ctx)
		}
		if flushErr != nil {
			t.Fatalf("bound %t: the flush once evs takes deposits: %v", bound, flushErr)
		}
		if deposited() == 0 {
			t.Errorf("bound %t: nothing was deposited", bound)
		}
		if env.hasGap(runId, sidecar.RecordCoverageGapMissedEvent) {
			t.Errorf("bound %t: an event was counted as missed", bound)
		}
		if violations := streams.Violations(); len(violations) != 0 {
			t.Errorf("bound %t: %v", bound, violations)
		}
		env.ingest.detach()
	}
}
