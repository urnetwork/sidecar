package goappbuilder

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

const testManifest = `{"formatVersion":1,"goVersion":"go1.27.5","id":"test","packages":[
	{"importPath":"fmt","file":"lib/fmt.a","imports":["runtime"]},{"importPath":"runtime","file":"lib/runtime.a"}]}`

// A wasm file that imports ur.evs.read and nothing else.
const testFile = "\x00asm\x01\x00\x00\x00" + "\x01\x04\x01\x60\x00\x00" + "\x02\x0f\x01" + "\x06ur.evs" + "\x04read" + "\x00\x00"

// Answers each compile with an archive, or the fault, and the link with the file above.
type testRunner struct {
	fault string
}

func (self *testRunner) RunTool(ctx context.Context, call *goapp.ToolCall) (*goapp.ToolResult, error) {
	if call.Arguments[0] == "compile" && self.fault != "" {
		return &goapp.ToolResult{ExitCode: 2, Stdout: []byte(self.fault)}, nil
	}
	return &goapp.ToolResult{PathOutputs: map[string][]byte{call.OutputPaths[0]: []byte(testFile)}}, nil
}

func testSource(imported string) fstest.MapFS {
	return fstest.MapFS{"main.go": {Data: []byte("package main\n\nimport _ \"" + imported + "\"\n\nfunc main() {}\n")}}
}

func TestBuilderBuildsForTheCore(t *testing.T) {
	readCount := 0
	builder := NewGoAppBuilder(&GoAppBuilderArgs{
		ReadManifest:   func(ctx context.Context) ([]byte, error) { readCount += 1; return []byte(testManifest), nil },
		Runner:         &testRunner{},
		ToolsByteCount: func() int64 { return 30 },
		LoadTools: func(ctx context.Context, progress func(doneByteCount int64, byteCount int64)) error {
			progress(10, 30)
			progress(30, 30)
			return nil
		},
	})
	if goVersion, toolsByteCount := builder.GoAppToolchain(); goVersion != "go1.27.5" || toolsByteCount != 30 {
		t.Errorf("toolchain %s with %d bytes to come", goVersion, toolsByteCount)
	}
	for range 2 {
		steps := []sidecar.GoAppBuildProgress{}
		built, err := builder.BuildGoApp(t.Context(), &sidecar.GoAppBuildRun{Source: testSource("fmt"), Progress: func(progress *sidecar.GoAppBuildProgress) {
			steps = append(steps, *progress)
		}})
		if err != nil {
			t.Fatal(err)
		}
		if string(built.File) != testFile || built.GoVersion != "go1.27.5" || !slices.Equal(built.Modules, []string{"ur.evs"}) || string(built.ChangedFiles["go.mod"]) != "module app\n\ngo 1.27\n" {
			t.Errorf("built %+v", built)
		}
		if len(steps) < 3 || steps[0] != (sidecar.GoAppBuildProgress{Phase: sidecar.GoAppPhaseTools, DoneCount: 10, TotalCount: 30}) ||
			steps[len(steps)-1] != (sidecar.GoAppBuildProgress{Phase: sidecar.GoAppPhaseCompile, DoneCount: 1, TotalCount: 1}) {
			t.Errorf("steps %+v", steps)
		}
	}
	if readCount != 1 {
		t.Errorf("the manifest was read %d times", readCount)
	}
}

func TestBuilderNamesFaultsAsTheCore(t *testing.T) {
	builder := NewGoAppBuilder(&GoAppBuilderArgs{
		ReadManifest: func(ctx context.Context) ([]byte, error) { return []byte(testManifest), nil },
		Runner:       &testRunner{fault: "src/app/main.go:5:8: undefined: x\n"},
	})
	sourceErr := (*sidecar.GoAppSourceError)(nil)
	if _, err := builder.BuildGoApp(t.Context(), &sidecar.GoAppBuildRun{Source: testSource("fmt")}); !errors.As(err, &sourceErr) || len(sourceErr.Faults) != 1 ||
		*sourceErr.Faults[0] != (sidecar.GoAppFault{Path: "main.go", Line: 5, Column: 8, Message: "undefined: x"}) {
		t.Errorf("a compiler's fault: %v", err)
	}
	if _, err := builder.BuildGoApp(t.Context(), &sidecar.GoAppBuildRun{Source: testSource("text.example/fold")}); !errors.As(err, &sourceErr) || len(sourceErr.Faults) != 1 ||
		sourceErr.Faults[0].MissingImport != "text.example/fold" || sourceErr.Faults[0].Line != 3 {
		t.Errorf("a missing module: %v", err)
	}
}

// A way out that leads nowhere, and whether it was closed.
type testSession struct {
	closeCount int
}

func (self *testSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, errors.New("no way out")
}

func (self *testSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return nil, errors.New("no way out")
}

func (self *testSession) Close() error {
	self.closeCount += 1
	return nil
}

func TestBuilderNamesModulesThatDoNotCome(t *testing.T) {
	session, openCount := &testSession{}, 0
	builder := NewGoAppBuilder(&GoAppBuilderArgs{
		ReadManifest:      func(ctx context.Context) ([]byte, error) { return []byte(testManifest), nil },
		Runner:            &testRunner{},
		OpenModuleSession: func(ctx context.Context) (sidecar.FetchSession, error) { openCount += 1; return session, nil },
	})
	source := testSource("text.example/fold")
	source["go.mod"] = &fstest.MapFile{Data: []byte("module app\n\ngo 1.27\n\nrequire text.example/fold v1.0.0\n")}
	modulesErr := (*sidecar.GoAppModulesError)(nil)
	if _, err := builder.BuildGoApp(t.Context(), &sidecar.GoAppBuildRun{Source: source}); !errors.As(err, &modulesErr) ||
		!slices.ContainsFunc(modulesErr.Modules, func(module string) bool { return strings.HasPrefix(module, "text.example/fold") }) {
		t.Errorf("a module that can't be fetched: %v", err)
	}
	if openCount == 0 || session.closeCount != openCount {
		t.Errorf("%d sessions opened and %d closed", openCount, session.closeCount)
	}
}
