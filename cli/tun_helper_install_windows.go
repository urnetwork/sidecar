//go:build windows

// Installing and removing ur tun's helper on Windows (§17.11.1): ur tun helper install and remove, and the question ur
// tun itself asks where there is none.
//
//	asks   one yes on the terminal, No by default, then Windows' own permission window, which an account that is no
//	       administrator answers with an administrator's. Never an agent: a caller below one is refused
//	right  one program has it, the helper beside ur, which installs and removes itself for the SID it is told
//	       (cli/ur-tun-helper/windows). --dry-run shows its very steps, which it prints itself. ur never has the right,
//	       but where it runs from a terminal that has: then no window comes
//	callers any program of the account, since one may put its code into ur there: the question says so

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	urTunHelperProgramName = "ur-tun-helper.exe"
	urTunHelperFolderName  = "URnetwork Tunnel Helper"
	// The service of the installed app, which carries the network itself.
	urInstallAppServiceName = "urnetworkd.exe"
)

func init() {
	urTunHelperPlatform = newUrTunHelperWindows
	urTunHelperSays = urTunHelperWords{
		ask: "ur tun needs a small helper with administrator rights, since only an administrator may open a tunnel on this " +
			"system. It opens ur's tunnel and sets its addresses, routes and names, nothing else. Where your network or you " +
			"turn that on, the tunnel carries all internet traffic of this computer, other accounts' too. It answers any " +
			"program of your account.\n",
		asks:    "Windows asks for permission",
		rowAsks: "asks for permission",
		runs:    "as administrator: ",
	}
	urInstallTunHelperApp = func(*urCli, string) bool {
		programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
		if err != nil {
			return false
		}
		_, err = os.Stat(filepath.Join(programs, urWintunAppFolderName, urInstallAppServiceName))
		return err == nil
	}
}

// The helper on this computer for one person.
type urTunHelperWindows struct {
	sid string
	// Whether this process has an administrator's rights, which spares the window.
	elevated func() bool
	// Runs program with args, through the window where window is set, and answers its exit code.
	run func(ctx context.Context, window bool, program string, args []string) (uint32, error)
	// What the helper beside ur prints of its steps.
	steps func(ctx context.Context, program string, mode string) ([]string, error)
}

func newUrTunHelperWindows(account string) (urTunHelperPlace, error) {
	self := &urTunHelperWindows{sid: urTunHelperSid(), elevated: urTunHelperElevated, run: urTunHelperRun}
	if account != "" {
		sid, _, kind, err := windows.LookupSID("", account)
		if err != nil || kind != windows.SidTypeUser {
			return nil, fmt.Errorf("no account %s on this computer", account)
		}
		self.sid = sid.String()
	}
	if self.sid == "" {
		return nil, errors.New("Windows doesn't say whose account this is")
	}
	self.steps = func(ctx context.Context, program string, mode string) ([]string, error) {
		output, err := exec.CommandContext(ctx, program, mode, self.sid, "--dry-run").Output()
		if err != nil {
			return nil, err
		}
		return strings.Split(strings.TrimSpace(strings.ReplaceAll(string(output), "\r\n", "\n")), "\n"), nil
	}
	return self, nil
}

// Where the helper is installed, "" where Windows doesn't say.
func urTunHelperFolder() string {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return ""
	}
	return filepath.Join(programs, urTunHelperFolderName)
}

// The helper beside this ur.
func (self *urTunHelperWindows) beside() (string, error) {
	executable, err := urRunningExecutable()
	if err != nil {
		return "", err
	}
	if executable, err = filepath.EvalSymlinks(executable); err != nil {
		return "", err
	}
	program := filepath.Join(filepath.Dir(executable), urTunHelperProgramName)
	for _, path := range []string{program, filepath.Join(filepath.Dir(executable), urWintunDllName)} {
		if _, err := os.Stat(path); err != nil {
			return "", fmt.Errorf("this ur came without its tunnel helper: %w", err)
		}
	}
	return program, nil
}

func (self *urTunHelperWindows) Installed() bool {
	service, err := urTunHelperService(self.sid, windows.SERVICE_QUERY_STATUS)
	if err == nil {
		windows.CloseServiceHandle(service)
	}
	// another account's may not be asked after, and is there
	return !errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST)
}

func (self *urTunHelperWindows) Fits(ctx context.Context) bool {
	handle, err := urTunHelperService(self.sid, windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false
	}
	service := &mgr.Service{Name: urTunHelperServicePrefix + self.sid, Handle: handle}
	defer service.Close()
	config, err := service.Config()
	return err == nil && config.BinaryPathName == syscall.EscapeArg(filepath.Join(urTunHelperFolder(), urTunHelperProgramName))+" serve "+self.sid
}

// The helper answers any program of the account on Windows, whoever built ur, and the question always says so.
func (self *urTunHelperWindows) OwnBuild(ctx context.Context) bool {
	return false
}

// An account that is no administrator's is asked for one's name and password in Windows' window.
func (self *urTunHelperWindows) Administers() bool {
	return true
}

func (self *urTunHelperWindows) Build() (int, error) {
	packets, welcome, err := urTunHelperCall(self.sid, false, defaultUrTunSettings())
	if err != nil {
		return 0, err
	}
	packets.Close()
	return welcome.Build, nil
}

func (self *urTunHelperWindows) Silent(err error) string {
	switch {
	case errors.Is(err, errUrTunHelperMissing):
		return "Its service is gone: run ur tun helper install"
	case errors.Is(err, errUrTunHelperOff):
		return "Windows' list of services has it turned off: look for URnetwork Tunnel Helper in services.msc, or run ur tun helper install"
	}
	return strings.TrimSpace(err.Error()) + ". Its log is " + filepath.Join(urTunHelperFolder(), urTunHelperServicePrefix+self.sid+".log")
}

func (self *urTunHelperWindows) InstallSteps(ctx context.Context) ([]*urTunHelperStep, error) {
	return self.modeSteps(ctx, "install")
}

func (self *urTunHelperWindows) RemoveSteps(ctx context.Context) ([]*urTunHelperStep, error) {
	return self.modeSteps(ctx, "remove")
}

func (self *urTunHelperWindows) modeSteps(ctx context.Context, mode string) ([]*urTunHelperStep, error) {
	program, err := self.beside()
	if err != nil {
		return nil, err
	}
	does, err := self.steps(ctx, program, mode)
	if err != nil {
		return nil, fmt.Errorf("the tunnel helper beside ur doesn't run: %w", err)
	}
	return []*urTunHelperStep{{argv: []string{program, mode, self.sid}, does: does}}, nil
}

func (self *urTunHelperWindows) Run(ctx context.Context, silent bool, step *urTunHelperStep) error {
	window := !self.elevated()
	if window && silent {
		return errors.New("with no terminal it takes an administrator's rights: Windows can't ask here")
	}
	code, err := self.run(ctx, window, step.argv[0], step.argv[1:])
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return errors.New("Windows' question was answered with no")
	}
	if err != nil {
		return err
	}
	if code == 0 {
		return nil
	}
	// the helper's own answer: which step, and Windows' error
	what := step.argv[1]
	if at := int(code >> 16); 0 < at && at <= len(step.does) {
		what = "it " + step.does[at-1]
	}
	if errno := windows.Errno(code & 0xffff); errno != 0 {
		return fmt.Errorf("%s: %w", what, errno)
	}
	return fmt.Errorf("%s: that failed", what)
}

// <shellapi.h>'s SHELLEXECUTEINFOW.
type urTunHelperShellExecuteInfo struct {
	size       uint32
	mask       uint32
	window     windows.HWND
	verb       *uint16
	file       *uint16
	parameters *uint16
	directory  *uint16
	show       int32
	instance   windows.Handle
	idList     uintptr
	class      *uint16
	classKey   windows.Handle
	hotKey     uint32
	icon       windows.Handle
	process    windows.Handle
}

var urTunHelperShellExecute = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// Runs program and waits for its end: by itself, or through Windows' permission window.
func urTunHelperRun(ctx context.Context, window bool, program string, args []string) (uint32, error) {
	if !window {
		command, err := urTools.command(ctx, append([]string{program}, args...))
		if err != nil {
			return 0, err
		}
		command.Stderr = os.Stderr
		exited := &exec.ExitError{}
		if err := command.Run(); errors.As(err, &exited) {
			return uint32(exited.ExitCode()), nil
		} else if err != nil {
			return 0, err
		}
		return 0, nil
	}
	const (
		noCloseProcess = 0x40
		noAsync        = 0x100
	)
	quoted := []string{}
	for _, arg := range args {
		quoted = append(quoted, syscall.EscapeArg(arg))
	}
	info := &urTunHelperShellExecuteInfo{
		mask:       noCloseProcess | noAsync,
		verb:       windows.StringToUTF16Ptr("runas"),
		file:       windows.StringToUTF16Ptr(program),
		parameters: windows.StringToUTF16Ptr(strings.Join(quoted, " ")),
		// not the folder that ur was started in
		directory: windows.StringToUTF16Ptr(filepath.Dir(program)),
		show:      windows.SW_HIDE,
	}
	info.size = uint32(unsafe.Sizeof(*info))
	if ok, _, err := urTunHelperShellExecute.Call(uintptr(unsafe.Pointer(info))); ok == 0 {
		return 0, err
	}
	if info.process == 0 {
		return 0, errors.New("Windows started nothing")
	}
	defer windows.CloseHandle(info.process)
	// the window was answered, so what runs is ours, and ends by itself
	if _, err := windows.WaitForSingleObject(info.process, windows.INFINITE); err != nil {
		return 0, err
	}
	code := uint32(0)
	err := windows.GetExitCodeProcess(info.process, &code)
	return code, err
}

// Refuses a helper whose folder, program or driver anybody but an administrator can change: what the system runs from
// there would be theirs to choose.
func (self *urTunHelperWindows) RootsAlone() error {
	folder := urTunHelperFolder()
	for _, path := range []string{folder, filepath.Join(folder, urTunHelperProgramName), filepath.Join(folder, urWintunDllName)} {
		descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if !urTunHelperAdministratorsAlone(descriptor) {
			return fmt.Errorf("%s can be changed by others than administrators", path)
		}
	}
	return nil
}

// Whether nobody but the system and administrators owns what descriptor is of, or may write, remove or take it.
func urTunHelperAdministratorsAlone(descriptor *windows.SECURITY_DESCRIPTOR) bool {
	const (
		writes = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES |
			0x40 /* FILE_DELETE_CHILD */ | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
		// the service that installs Windows itself, and who makes a file in a folder, for that file
		trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
		creatorOwner     = "S-1-3-0"
	)
	administrators := func(sid *windows.SID) bool {
		return sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.String() == trustedInstaller
	}
	owner, _, err := descriptor.Owner()
	if err != nil || !administrators(owner) {
		return false
	}
	access, _, err := descriptor.DACL()
	if err != nil || access == nil {
		return false
	}
	for i := range uint32(access.AceCount) {
		var entry *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(access, i, &entry) != nil {
			return false
		}
		if entry.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || entry.Mask&writes == 0 {
			continue
		}
		if sid := (*windows.SID)(unsafe.Pointer(&entry.SidStart)); !administrators(sid) && sid.String() != creatorOwner {
			return false
		}
	}
	return true
}
