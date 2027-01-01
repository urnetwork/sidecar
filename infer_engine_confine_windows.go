//go:build windows && !ios_extension && !sidecar_http

// The helper's confinement on Windows (DESIGN-COMPUTE §6.5; infer_engine_confine.go): the daemon starts the helper in
// an AppContainer with no capabilities, so it has no network, no access to the user's files and no named object of the
// user's session, and grants the container's SID read and execute by ACL on the engine and model directories, inherited
// by what they hold, and on the helper's own executable where containers cannot read it already: a copy in the user's
// profile needs the grant, and an installed app's in Program Files neither needs nor allows it. The helper's stdio are
// the only handles it inherits. It starts in a job of this process's that ends with it (inferEngineJob). The helper
// refuses to run outside an AppContainer, and then proves it cannot list the instance's state directory.
//
// Its memory holds a conversation, so a crash of the helper leaves no dump of it: the job ends the helper at an exception
// nothing handles, before Windows makes a report; the helper keeps its heap out of a report a fail-fast end makes all the
// same (inferEngineKeepHeapOutOfReports); and the person's Windows makes none for ur-engine.exe at all
// (inferEngineExcludeFromReports). What is left is a computer whose administrator has every crash dumped
// (Windows Error Reporting's LocalDumps), at a fail-fast end alone.
//
// One AppContainer profile serves every helper of the user: CreateAppContainerProfile makes it at the first start, and
// DeriveAppContainerSidFromAppContainerName names it after. Granting read again is idempotent, so each start grants it,
// and a directory made since is covered.

package sidecar

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The AppContainer profile every helper runs in.
const (
	inferEngineAppContainerName        = "network.ur.engine"
	inferEngineAppContainerDisplayName = "ur engine"
	inferEngineAppContainerDescription = "ur's local model engine, confined to reading its engine and model files"
)

// Windows' values the start is made of (WinBase.h, WinNT.h, winerror.h), which x/sys does not name: identifiers.
const (
	// PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
	inferEngineProcThreadAttributeSecurityCapabilities = 0x00020009
	// PROC_THREAD_ATTRIBUTE_JOB_LIST
	inferEngineProcThreadAttributeJobList = 0x0002000d
	// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS), which CreateAppContainerProfile answers for a profile made before
	inferEngineHresultAlreadyExists = 0x800700b7
	// TOKEN_INFORMATION_CLASS's TokenIsAppContainer
	inferEngineTokenIsAppContainer = 29
	// SECURITY_BUILTIN_PACKAGE_ANY_PACKAGE, ALL APPLICATION PACKAGES: every AppContainer
	inferEngineAllApplicationPackages = "S-1-15-2-1"
	// WER_FAULT_REPORTING_FLAG_NOHEAP (werapi.h)
	inferEngineWerNoHeap = 0x1
	// what running a program from a file takes
	inferEngineFileReadExecute = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE
)

// SECURITY_CAPABILITIES (WinNT.h): the container, and no capability.
type inferEngineSecurityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

// userenv.dll's AppContainer calls, resolved at their first use.
var (
	inferEngineUserenv                       = windows.NewLazySystemDLL("userenv.dll")
	inferEngineCreateAppContainerProfile     = inferEngineUserenv.NewProc("CreateAppContainerProfile")
	inferEngineDeriveAppContainerSidFromName = inferEngineUserenv.NewProc("DeriveAppContainerSidFromAppContainerName")
)

// Windows Error Reporting's calls: a process's own flags, and the programs a person's Windows reports no crash of.
var (
	inferEngineKernel32                  = windows.NewLazySystemDLL("kernel32.dll")
	inferEngineWerGetFlags               = inferEngineKernel32.NewProc("WerGetFlags")
	inferEngineWerSetFlags               = inferEngineKernel32.NewProc("WerSetFlags")
	inferEngineWerAddExcludedApplication = windows.NewLazySystemDLL("wer.dll").NewProc("WerAddExcludedApplication")
)

// See infer_engine_confine.go: an AppContainer is made where userenv offers its calls, Windows 8 on.
func inferEngineConfineAvailable() error {
	for _, proc := range []*windows.LazyProc{inferEngineCreateAppContainerProfile, inferEngineDeriveAppContainerSidFromName} {
		if err := proc.Find(); err != nil {
			return fmt.Errorf("%w: this Windows makes no AppContainer (%s), so local inference is unavailable here", ErrInferEngineUnconfined, err)
		}
	}
	return nil
}

// See infer_engine_confine.go: ur-engine.exe beside ur.exe, its links resolved: winget puts a link to ur.exe on PATH, and a
// process started through one names the link.
func inferEngineDefaultHelperPath(executable string) string {
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	return filepath.Join(filepath.Dir(executable), inferEngineHelperName())
}

// The helpers' AppContainer's SID, the profile made at the first call, and what frees it.
func inferEngineAppContainerSid() (*windows.SID, func(), error) {
	if err := inferEngineConfineAvailable(); err != nil {
		return nil, nil, err
	}
	name, err := windows.UTF16PtrFromString(inferEngineAppContainerName)
	if err != nil {
		return nil, nil, err
	}
	display, err := windows.UTF16PtrFromString(inferEngineAppContainerDisplayName)
	if err != nil {
		return nil, nil, err
	}
	description, err := windows.UTF16PtrFromString(inferEngineAppContainerDescription)
	if err != nil {
		return nil, nil, err
	}
	var sid *windows.SID
	result, _, _ := inferEngineCreateAppContainerProfile.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(display)),
		uintptr(unsafe.Pointer(description)), 0, 0, uintptr(unsafe.Pointer(&sid)))
	if uint32(result) == inferEngineHresultAlreadyExists {
		result, _, _ = inferEngineDeriveAppContainerSidFromName.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid)))
	}
	if uint32(result) != 0 || sid == nil {
		return nil, nil, fmt.Errorf("%w: the AppContainer profile answered 0x%08x", ErrInferEngineUnconfined, uint32(result))
	}
	return sid, func() { windows.FreeSid(sid) }, nil
}

// Grants sid read and execute on path by an ACE in its DACL, inherited by what a directory holds where inherit.
func inferEngineGrantRead(path string, sid *windows.SID, inherit bool) error {
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	inheritance := uint32(windows.NO_INHERITANCE)
	if inherit {
		inheritance = windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ | windows.GENERIC_EXECUTE,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, dacl)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// Whether the file at path is one every AppContainer may read and run already, by an entry for ALL APPLICATION PACKAGES,
// as the installer's files in Program Files inherit it: a person who is no administrator can change nothing there. An
// entry that denies, before it or after, leaves it to the grant.
func inferEngineReadableByContainers(path string) bool {
	packages, err := windows.StringToSid(inferEngineAllApplicationPackages)
	if err != nil {
		return false
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil {
		return false
	}
	readable := false
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if windows.EqualSid(sid, packages) && (ace.Mask&inferEngineFileReadExecute == inferEngineFileReadExecute || ace.Mask&windows.GENERIC_ALL != 0) {
			readable = true
		}
	}
	return readable
}

// This process's error reporting flags.
func inferEngineReportFlags() (uint32, error) {
	if err := inferEngineWerGetFlags.Find(); err != nil {
		return 0, err
	}
	var flags uint32
	if result, _, _ := inferEngineWerGetFlags.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&flags))); uint32(result) != 0 {
		return 0, fmt.Errorf("WerGetFlags answered 0x%08x", uint32(result))
	}
	return flags, nil
}

// Keeps this process's heap out of any report Windows makes of its crash, its other flags as they were. The helper's own
// first step; the job it runs in ends it with no report at an exception, so this is for a fail-fast end alone.
func inferEngineKeepHeapOutOfReports() error {
	if err := inferEngineWerSetFlags.Find(); err != nil {
		return err
	}
	// flags that do not read count as none
	flags, _ := inferEngineReportFlags()
	if result, _, _ := inferEngineWerSetFlags.Call(uintptr(flags | inferEngineWerNoHeap)); uint32(result) != 0 {
		return fmt.Errorf("WerSetFlags answered 0x%08x", uint32(result))
	}
	return nil
}

// Has the person's Windows report no crash of the program named name, under their own registry key, which outlasts this
// process. Best effort: a computer that refuses it keeps the job's and the helper's own steps. Only ever ur-engine.exe,
// so that a test binary run as a helper changes nothing of the person's.
func inferEngineExcludeFromReports(name string) error {
	if !strings.EqualFold(name, inferEngineHelperName()) {
		return nil
	}
	if err := inferEngineWerAddExcludedApplication.Find(); err != nil {
		return err
	}
	program, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	if result, _, _ := inferEngineWerAddExcludedApplication.Call(uintptr(unsafe.Pointer(program)), 0); uint32(result) != 0 {
		return fmt.Errorf("WerAddExcludedApplication answered 0x%08x", uint32(result))
	}
	return nil
}

// Once a process: the exclusion lasts.
var inferEngineExcludeOnce sync.Once

// The limits of the job a helper runs in: it ends with the job, and at an exception nothing handles it ends there and
// then, with no error report and so no dump.
const inferEngineJobLimits = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION

// A job that ends every process in it once its last handle closes, which Windows does for a process that ends however it
// ends: the helper goes with the app, killed or not. The handle is this process's alone, never inherited.
func inferEngineJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	limits := &windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = inferEngineJobLimits
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(limits)), uint32(unsafe.Sizeof(*limits))); err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// env as a Unicode environment block, with what it names none of from Windows' own directory rather than this process's
// environment, and the names sorted as CreateProcess asks:
//
//	SYSTEMROOT    as os/exec adds it
//	LOCALAPPDATA  without which CreateProcess starts nothing in an AppContainer (ERROR_ENVVAR_NOT_FOUND). Its value here
//	              doesn't matter: Windows puts the container's own folder in its place
func inferEngineEnvironmentBlock(env []string) ([]uint16, error) {
	entries := slices.Clone(env)
	root, rootErr := windows.GetSystemWindowsDirectory()
	for _, name := range []string{"SYSTEMROOT=", "LOCALAPPDATA="} {
		if rootErr == nil && !slices.ContainsFunc(entries, func(entry string) bool { return strings.HasPrefix(strings.ToUpper(entry), name) }) {
			entries = append(entries, name+root)
		}
	}
	sort.SliceStable(entries, func(i int, j int) bool {
		return strings.ToUpper(entries[i]) < strings.ToUpper(entries[j])
	})
	block := []uint16{}
	for _, entry := range entries {
		if strings.ContainsRune(entry, 0) {
			return nil, errors.New("an environment entry holds a NUL")
		}
		encoded, err := windows.UTF16FromString(entry)
		if err != nil {
			return nil, err
		}
		block = append(block, encoded...)
	}
	// an empty block is two NULs; any other ends with one more after its last entry's
	if len(block) == 0 {
		block = append(block, 0)
	}
	return append(block, 0), nil
}

// An inheritable pipe whose child end the helper reads (stdin) or writes (stdout, stderr): the parent's end is not
// inheritable.
func inferEngineChildPipe(childReads bool) (windows.Handle, windows.Handle, error) {
	attributes := &windows.SecurityAttributes{InheritHandle: 1}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	var read, write windows.Handle
	if err := windows.CreatePipe(&read, &write, attributes, 0); err != nil {
		return 0, 0, err
	}
	parent, child := read, write
	if childReads {
		parent, child = write, read
	}
	if err := windows.SetHandleInformation(parent, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		windows.CloseHandle(read)
		windows.CloseHandle(write)
		return 0, 0, err
	}
	return parent, child, nil
}

// See infer_engine_confine.go: the helper in the AppContainer, read granted on the two directories and its executable,
// its stdio the only handles it inherits.
func inferEngineStartChild(spec *inferEngineChildSpec) (*inferEngineChild, error) {
	if err := spec.Confinement.validate(); err != nil {
		return nil, err
	}
	sid, freeSid, err := inferEngineAppContainerSid()
	if err != nil {
		return nil, err
	}
	defer freeSid()
	for _, grant := range []struct {
		path    string
		inherit bool
	}{
		{path: spec.Confinement.EngineDirectory, inherit: true},
		{path: spec.Confinement.ModelDirectory, inherit: true},
		{path: spec.Path, inherit: false},
	} {
		if grant.path == spec.Path && inferEngineReadableByContainers(grant.path) {
			continue
		}
		if err := inferEngineGrantRead(grant.path, sid, grant.inherit); err != nil {
			return nil, fmt.Errorf("%w: read could not be granted to the AppContainer: %s", ErrInferEngineUnconfined, err)
		}
	}
	inferEngineExcludeOnce.Do(func() { inferEngineExcludeFromReports(filepath.Base(spec.Path)) })
	application, err := windows.UTF16PtrFromString(spec.Path)
	if err != nil {
		return nil, err
	}
	commandLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(spec.argv()))
	if err != nil {
		return nil, err
	}
	var directory *uint16
	if spec.Directory != "" {
		if directory, err = windows.UTF16PtrFromString(spec.Directory); err != nil {
			return nil, err
		}
	}
	environment, err := inferEngineEnvironmentBlock(spec.environment())
	if err != nil {
		return nil, err
	}

	// the three pipes, each child end inheritable and named in the handle list alone
	ends := []windows.Handle{}
	closeAll := func(handles []windows.Handle) {
		for _, handle := range handles {
			windows.CloseHandle(handle)
		}
	}
	stdinParent, stdinChild, err := inferEngineChildPipe(true)
	if err != nil {
		return nil, err
	}
	ends = append(ends, stdinParent, stdinChild)
	stdoutParent, stdoutChild, err := inferEngineChildPipe(false)
	if err != nil {
		closeAll(ends)
		return nil, err
	}
	ends = append(ends, stdoutParent, stdoutChild)
	stderrParent, stderrChild, err := inferEngineChildPipe(false)
	if err != nil {
		closeAll(ends)
		return nil, err
	}
	ends = append(ends, stderrParent, stderrChild)
	childEnds := []windows.Handle{stdinChild, stdoutChild, stderrChild}

	job, err := inferEngineJob()
	if err != nil {
		closeAll(ends)
		return nil, fmt.Errorf("the engine helper has no job to end it with this process: %w", err)
	}
	// closed once the helper has ended, or at a return without one
	started := false
	defer func() {
		if !started {
			windows.CloseHandle(job)
		}
	}()

	attributes, err := windows.NewProcThreadAttributeList(3)
	if err != nil {
		closeAll(ends)
		return nil, err
	}
	defer attributes.Delete()
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&childEnds[0]),
		uintptr(len(childEnds))*unsafe.Sizeof(childEnds[0])); err != nil {
		closeAll(ends)
		return nil, err
	}
	jobs := []windows.Handle{job}
	if err := attributes.Update(inferEngineProcThreadAttributeJobList, unsafe.Pointer(&jobs[0]), unsafe.Sizeof(jobs[0])); err != nil {
		closeAll(ends)
		return nil, err
	}
	capabilities := &inferEngineSecurityCapabilities{AppContainerSid: sid}
	if err := attributes.Update(inferEngineProcThreadAttributeSecurityCapabilities, unsafe.Pointer(capabilities),
		unsafe.Sizeof(*capabilities)); err != nil {
		closeAll(ends)
		return nil, err
	}
	startup := &windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(*startup))
	startup.Flags = windows.STARTF_USESTDHANDLES
	startup.StdInput = stdinChild
	startup.StdOutput = stdoutChild
	startup.StdErr = stderrChild
	information := &windows.ProcessInformation{}
	err = windows.CreateProcess(application, commandLine, nil, nil, true,
		windows.CREATE_UNICODE_ENVIRONMENT|windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_NO_WINDOW|windows.BELOW_NORMAL_PRIORITY_CLASS,
		&environment[0], directory, &startup.StartupInfo, information)
	runtime.KeepAlive(childEnds)
	runtime.KeepAlive(jobs)
	runtime.KeepAlive(capabilities)
	runtime.KeepAlive(environment)
	// the child holds its ends now, or there is no child
	closeAll(childEnds)
	if err != nil {
		closeAll([]windows.Handle{stdinParent, stdoutParent, stderrParent})
		return nil, fmt.Errorf("the engine helper does not start in its AppContainer: %w", err)
	}
	started = true
	windows.CloseHandle(information.Thread)
	process := information.Process

	stderr := os.NewFile(uintptr(stderrParent), "ur-engine stderr")
	go func() {
		defer stderr.Close()
		if spec.Stderr != nil {
			io.Copy(spec.Stderr, stderr)
		} else {
			io.Copy(io.Discard, stderr)
		}
	}()
	var closeOnce sync.Once
	closeProcess := func() {
		closeOnce.Do(func() {
			windows.CloseHandle(process)
			windows.CloseHandle(job)
		})
	}
	var waitLock sync.Mutex
	waited := false
	return &inferEngineChild{
		stdin:  os.NewFile(uintptr(stdinParent), "ur-engine stdin"),
		stdout: os.NewFile(uintptr(stdoutParent), "ur-engine stdout"),
		kill: func() error {
			waitLock.Lock()
			defer waitLock.Unlock()
			if waited {
				return nil
			}
			return windows.TerminateProcess(process, 1)
		},
		wait: func() error {
			if _, err := windows.WaitForSingleObject(process, windows.INFINITE); err != nil {
				return err
			}
			var code uint32
			err := windows.GetExitCodeProcess(process, &code)
			func() {
				waitLock.Lock()
				defer waitLock.Unlock()
				waited = true
			}()
			closeProcess()
			if err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("the engine helper exited with status %d", code)
			}
			return nil
		},
	}, nil
}

// See infer_engine_confine.go: the daemon started this process in its AppContainer, which holds already, so this only
// checks the token is one, proves the state directory unlistable and keeps its heap out of a crash report.
func inferEngineConfine(confinement *inferEngineConfinement, settings *InferSettings, argv []string, env []string) error {
	if err := confinement.validate(); err != nil {
		return err
	}
	var isAppContainer uint32
	var returned uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), inferEngineTokenIsAppContainer,
		(*byte)(unsafe.Pointer(&isAppContainer)), uint32(unsafe.Sizeof(isAppContainer)), &returned)
	if err != nil || isAppContainer == 0 {
		return fmt.Errorf("%w: the helper does not run in an AppContainer", ErrInferEngineUnconfined)
	}
	if err := inferEngineConfineProbe(confinement.DeniedDirectory); err != nil {
		return err
	}
	// the job this helper was started in holds without it, so a Windows that refuses it still runs a model
	if err := inferEngineKeepHeapOutOfReports(); err != nil {
		fmt.Fprintf(os.Stderr, "ur-engine: a report of a crash could hold its heap: %s\n", err)
	}
	return nil
}
