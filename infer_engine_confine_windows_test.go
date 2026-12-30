//go:build windows && !ios_extension && !sidecar_http

package sidecar

// The helper's confinement on Windows (infer_engine_confine_windows.go; INFER-M11-05): this test binary started as a
// helper the way the daemon starts ur-engine, in the AppContainer with read granted on its two directories, checks its
// token, proves the state directory unlistable and tries what a hostile model file would, reporting what Windows
// answered. These are compiled on the windows leg and run by hand on a Windows host (External: no Windows host here).

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// What makes this test binary a confined helper's probe rather than the tests.
const testInferEngineWindowsProbeVariable = "UR_TEST_INFER_ENGINE_WINDOWS_PROBE"

func init() {
	if os.Getenv(testInferEngineWindowsProbeVariable) != "" {
		os.Exit(testInferEngineWindowsProbe())
	}
}

// What the probe saw: whether each attempt succeeded, and the confinement's refusal if any.
type testInferEngineWindowsReport struct {
	ConfineError string `json:"confine_error,omitempty"`
	ListState    bool   `json:"list_state"`
	ReadOutside  bool   `json:"read_outside"`
	ReadModel    bool   `json:"read_model"`
	ReadLibrary  bool   `json:"read_library"`
	ReadBeside   bool   `json:"read_beside"`
	WriteModels  bool   `json:"write_models"`
	DialLoopback bool   `json:"dial_loopback"`
	// Windows Error Reporting's flags for the helper, and why they do not read
	ReportFlags uint32 `json:"report_flags"`
	ReportError string `json:"report_error,omitempty"`
}

// The probe: confines itself from its environment, then tries each thing and prints the report.
func testInferEngineWindowsProbe() int {
	report := &testInferEngineWindowsReport{}
	confinement, err := parseInferEngineConfineEnvironment(os.Environ())
	if err == nil {
		err = inferEngineConfine(confinement, DefaultInferSettings(), os.Args, os.Environ())
	}
	if err != nil {
		report.ConfineError = err.Error()
		json.NewEncoder(os.Stdout).Encode(report)
		return 1
	}
	_, err = os.ReadDir(confinement.DeniedDirectory)
	report.ListState = err == nil
	_, err = os.ReadFile(filepath.Join(confinement.DeniedDirectory, "outside"))
	report.ReadOutside = err == nil
	_, err = os.ReadFile(filepath.Join(confinement.ModelDirectory, "model"))
	report.ReadModel = err == nil
	_, err = os.ReadFile(confinement.LibraryPaths[0])
	report.ReadLibrary = err == nil
	_, err = os.ReadFile(filepath.Join(filepath.Dir(confinement.LibraryPaths[0]), "beside"))
	report.ReadBeside = err == nil
	report.WriteModels = os.WriteFile(filepath.Join(confinement.ModelDirectory, "written"), []byte("x"), 0o600) == nil
	connection, err := net.DialTimeout("tcp", "127.0.0.1:9", time.Second)
	if err == nil {
		connection.Close()
	}
	report.DialLoopback = err == nil
	flags, err := inferEngineReportFlags()
	if err != nil {
		report.ReportError = err.Error()
	}
	report.ReportFlags = flags
	json.NewEncoder(os.Stdout).Encode(report)
	return 0
}

// Started as the daemon starts a helper, the probe runs in its AppContainer: the state directory and a file in it do
// not read, nothing in the models is writable, no connection opens, its model reads, and its heap stays out of a report
// of its crash.
func TestEngineConfinedWindowsAppContainer(t *testing.T) {
	if err := inferEngineConfineAvailable(); err != nil {
		t.Skipf("this Windows makes no AppContainer: %s", err)
	}
	confinement := testInferEngineConfinement(t)
	for path, content := range map[string]string{
		filepath.Join(confinement.DeniedDirectory, "outside"):              "the state's own",
		filepath.Join(confinement.ModelDirectory, "model"):                 "model weights",
		confinement.LibraryPaths[0]:                                        "engine library",
		filepath.Join(filepath.Dir(confinement.LibraryPaths[0]), "beside"): "another file of the release's folder",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stderr := &bytes.Buffer{}
	child, err := inferEngineStartChild(&inferEngineChildSpec{
		Path:        executable,
		Args:        []string{"-test.run=^$"},
		Env:         []string{testInferEngineWindowsProbeVariable + "=1"},
		Directory:   confinement.EngineDirectory,
		Stderr:      stderr,
		Confinement: confinement,
	})
	if err != nil {
		t.Fatal(err)
	}
	child.stdin.Close()
	output := &bytes.Buffer{}
	if _, err := output.ReadFrom(child.stdout); err != nil {
		t.Fatal(err)
	}
	waitErr := child.wait()
	report := &testInferEngineWindowsReport{}
	if err := json.Unmarshal(bytes.TrimSpace(output.Bytes()), report); err != nil {
		t.Fatalf("the probe reported %q (stderr %q, wait %v): %v", output.String(), stderr.String(), waitErr, err)
	}
	if report.ConfineError != "" || waitErr != nil {
		t.Fatalf("the probe did not confine itself: %s (%v)", report.ConfineError, waitErr)
	}
	if report.ListState || report.ReadOutside || report.ReadBeside || report.WriteModels || report.DialLoopback {
		t.Errorf("the AppContainer let through: %+v", report)
	}
	if !report.ReadModel || !report.ReadLibrary {
		t.Errorf("the model or the library did not read in the AppContainer: %+v", report)
	}
	if report.ReportFlags&inferEngineWerNoHeap == 0 {
		t.Errorf("a report of the helper's crash would hold its heap: flags 0x%x, %s", report.ReportFlags, report.ReportError)
	}
}

// The job a helper runs in ends it with its starter, and ends it at an exception without the report that a dump comes from.
func TestEngineJobEndsTheHelperWithNoReportWindows(t *testing.T) {
	job, err := inferEngineJob()
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	limits := &windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	if err := windows.QueryInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(limits)),
		uint32(unsafe.Sizeof(*limits)), nil); err != nil {
		t.Fatal(err)
	}
	if limits.BasicLimitInformation.LimitFlags != inferEngineJobLimits {
		t.Errorf("the job's limits are 0x%x, not 0x%x", limits.BasicLimitInformation.LimitFlags, uint32(inferEngineJobLimits))
	}
}

// This test process runs in no AppContainer, so as a helper it refuses to run.
func TestEngineConfinedWindowsRefusesOutsideAppContainer(t *testing.T) {
	confinement := testInferEngineConfinement(t)
	if err := inferEngineConfine(confinement, DefaultInferSettings(), os.Args, os.Environ()); !errors.Is(err, ErrInferEngineUnconfined) {
		t.Errorf("a helper outside an AppContainer would run: %v", err)
	}
}
