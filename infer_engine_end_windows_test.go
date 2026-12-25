//go:build windows && !ios_extension && !sidecar_http

package sidecar

// The helper ends with the process that started it, however that one ends (inferEngineJob): a test process starts a
// helper as the app does, is ended the hard way, as Task Manager ends an app, and the helper is gone. Once with this
// test binary as a helper that never looks at its input, so that only the job can end it, and once with the ur-engine.exe
// that UR_TEST_LOCAL_ENGINE names. Compiled on the windows leg and run by hand on a Windows host.

import (
	"bufio"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// Makes this test binary the starter of the helper it names.
	testInferEngineWindowsStarterVariable = "UR_TEST_INFER_ENGINE_WINDOWS_STARTER"
	// Makes this test binary a helper that only sleeps.
	testInferEngineWindowsSleeperVariable = "UR_TEST_INFER_ENGINE_WINDOWS_SLEEPER"

	testInferEngineWindowsEndWait = 10 * time.Second
)

func init() {
	if os.Getenv(testInferEngineWindowsSleeperVariable) != "" {
		time.Sleep(time.Minute)
		os.Exit(0)
	}
}

// Not a test: what TestEngineHelperEndsWithItsStarterWindows starts and ends. It starts the helper, says so, and waits.
func TestInferEngineWindowsStarter(t *testing.T) {
	helper := os.Getenv(testInferEngineWindowsStarterVariable)
	if helper == "" {
		return
	}
	confinement := testInferEngineConfinement(t)
	child, err := inferEngineStartChild(&inferEngineChildSpec{
		Path:        helper,
		Args:        []string{"-test.run=^$"},
		Env:         []string{testInferEngineWindowsSleeperVariable + "=1"},
		Directory:   confinement.EngineDirectory,
		Stderr:      os.Stderr,
		Confinement: confinement,
	})
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout.WriteString("started\n")
	child.wait()
	os.Stdout.WriteString("the helper ended by itself\n")
}

// The processes that processId started and that still run, by a snapshot of all.
func testInferEngineWindowsChildren(t *testing.T, processId uint32) []uint32 {
	t.Helper()
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(snapshot)
	children := []uint32{}
	entry := windows.ProcessEntry32{}
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		// a console's own process is no helper
		if entry.ParentProcessID == processId && !strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), "conhost.exe") {
			children = append(children, entry.ProcessID)
		}
	}
	return children
}

func TestEngineHelperEndsWithItsStarterWindows(t *testing.T) {
	testInferEngineEndsWithItsStarter(t, testInferEngineWindowsSelf(t))
}

func TestEngineHelperEndsWithItsStarterWindowsBuilt(t *testing.T) {
	helper := os.Getenv("UR_TEST_LOCAL_ENGINE")
	if helper == "" {
		t.Skip("UR_TEST_LOCAL_ENGINE names no engine")
	}
	testInferEngineEndsWithItsStarter(t, helper)
}

// This test binary: a helper that never reads its input, and the starter of every helper.
func testInferEngineWindowsSelf(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return executable
}

// Starts helper through a starter, ends the starter the hard way, and waits for the helper's end.
func testInferEngineEndsWithItsStarter(t *testing.T, path string) {
	t.Helper()
	if err := inferEngineConfineAvailable(); err != nil {
		t.Skipf("this Windows makes no AppContainer: %s", err)
	}
	starter := exec.Command(testInferEngineWindowsSelf(t), "-test.run=^TestInferEngineWindowsStarter$")
	starter.Env = append(os.Environ(), testInferEngineWindowsStarterVariable+"="+path)
	starter.Stderr = os.Stderr
	output, err := starter.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := starter.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		starter.Process.Kill()
		starter.Wait()
	})
	if line, err := bufio.NewReader(output).ReadString('\n'); strings.TrimSpace(line) != "started" {
		t.Fatalf("the starter said %q: %v", line, err)
	}
	children := testInferEngineWindowsChildren(t, uint32(starter.Process.Pid))
	if len(children) != 1 {
		t.Fatalf("the starter has %d processes, not its one helper", len(children))
	}
	helper, err := windows.OpenProcess(windows.SYNCHRONIZE, false, children[0])
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(helper)
	// still at work, so what ends it is the end of its starter
	if event, err := windows.WaitForSingleObject(helper, 500); err != nil || event != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("the helper did not stay: %d, %v", event, err)
	}
	if err := starter.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	event, err := windows.WaitForSingleObject(helper, uint32(testInferEngineWindowsEndWait.Milliseconds()))
	if err != nil || event != windows.WAIT_OBJECT_0 {
		t.Fatalf("the helper outlived its starter by %s: %d, %v", testInferEngineWindowsEndWait, event, err)
	}
}
