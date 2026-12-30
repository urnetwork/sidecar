// Installing and removing the helper, which this program does itself, started by ur through Windows' permission window.
// "--dry-run" prints the very steps that would run, and needs no right.
//
//	program  this file and wintun.dll beside it go to a folder under Program Files, which only an administrator can
//	         change. The folder they come from is the person's, so each is read once, while nobody can change it: this
//	         file has to be the one that runs, and wintun.dll its makers' own, by its pin
//	service  one for each person, whom the command line names by their SID, since the window may have been answered by
//	         another account. The person may start it and ask after it, and change nothing
//	answer   the exit code: 0, or the step that failed, from 1, in the high 16 bits, and Windows' error in the low ones

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	folderName    = "URnetwork Tunnel Helper"
	programName   = "ur-tun-helper.exe"
	driverName    = "wintun.dll"
	servicePrefix = "ur-tun-helper-"

	// The service's access list: the system and administrators as Windows has it for any, and the person may read how it
	// is set up (CC, RC), ask whether it runs (LC) and start it (RP).
	serviceAccess = "D:P(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCRPRC;;;%s)"

	// How long a service has to stop.
	serviceStopTimeout = 30 * time.Second
)

// The SHA-256 of wintun.dll 0.14.1 as WireGuard LLC signed it, which cli/tun_wintun.go has too.
var driverPins = map[string]string{
	"amd64": "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
	"arm64": "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80",
}

func serviceName(sid string) string {
	return servicePrefix + sid
}

// One step, as the person may read it before.
type step struct {
	text string
	do   func() error
}

// Runs the steps of mode for the person sid, or prints them, and answers the exit code.
func runSteps(mode string, sid string, dryRun bool) int {
	person, account, err := personOf(sid)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return exitCode(1, err)
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return exitCode(1, err)
	}
	folder := filepath.Join(programs, folderName)
	steps := map[string]func(string, string, string) []step{"install": installSteps, "remove": removeSteps}[mode](folder, person, account)
	for i, step := range steps {
		if dryRun {
			fmt.Println(step.text)
			continue
		}
		if err := step.do(); err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", step.text, err)
			return exitCode(i+1, err)
		}
	}
	return 0
}

func exitCode(number int, err error) int {
	errno := syscall.Errno(0)
	errors.As(err, &errno)
	return number<<16 | int(errno)&0xffff
}

// The person's SID, written as Windows writes it, and their account's name. Never a group, whose every member would be
// heard.
func personOf(text string) (string, string, error) {
	sid, err := windows.StringToSid(text)
	if err != nil {
		return "", "", fmt.Errorf("no account's SID: %w", err)
	}
	account, domain, kind, err := sid.LookupAccount("")
	if err != nil {
		return "", "", fmt.Errorf("no account has this SID: %w", err)
	}
	if kind != windows.SidTypeUser {
		return "", "", errors.New("this SID is no person's")
	}
	return sid.String(), domain + `\` + account, nil
}

func installSteps(folder string, sid string, account string) []step {
	files := map[string][]byte{}
	return []step{
		{text: "reads " + programName + " and " + driverName + ", and checks that they are the ones to install", do: func() (err error) {
			if files[programName], err = ownProgram(); err != nil {
				return err
			}
			files[driverName], err = driver()
			return err
		}},
		{text: "puts both into " + folder, do: func() error {
			if err := os.Mkdir(folder, 0o755); err != nil && !os.IsExist(err) {
				return err
			}
			for name, content := range files {
				if err := os.WriteFile(filepath.Join(folder, name+".new"), content, 0o755); err != nil {
					return err
				}
			}
			for name := range files {
				if err := replace(filepath.Join(folder, name)); err != nil {
					return err
				}
			}
			return nil
		}},
		{text: "makes the service " + serviceName(sid) + ", which " + account + " may start", do: func() error {
			return makeService(filepath.Join(folder, programName), sid, account)
		}},
		{text: "stops an older helper that runs: its tunnel comes back by itself", do: func() error {
			err := eachService(stopService)
			for name := range files {
				// one that is in use a moment longer goes at the next installation
				os.Remove(filepath.Join(folder, name+".old"))
			}
			return err
		}},
	}
}

func removeSteps(folder string, sid string, account string) []step {
	othersCount := 0
	return []step{
		{text: "removes the service " + serviceName(sid) + " of " + account + ", which ends its tunnels", do: func() error {
			return eachService(func(service *mgr.Service) error {
				if service.Name != serviceName(sid) {
					othersCount += 1
					return nil
				}
				// first the mark, after which nothing starts it again
				if err := service.Delete(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
					return err
				}
				return stopService(service)
			})
		}},
		{text: "removes " + folder + ", if no other account has a helper", do: func() error {
			if 0 < othersCount {
				err := os.Remove(filepath.Join(folder, serviceName(sid)+".log"))
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			return os.RemoveAll(folder)
		}},
	}
}

// The bytes of this very program. Where it lies, the person's programs may write, and one could have put another file in
// its place by now, to have an administrator install that. So the file is opened with nobody let in to change or move it,
// and has to be the one Windows runs: it names the file of a running program where that lies now, however it was moved.
func ownProgram() ([]byte, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	file, err := openHeld(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	held := make([]uint16, windows.MAX_LONG_PATH)
	const deviceNames = 0x2
	if _, err := windows.GetFinalPathNameByHandle(windows.Handle(file.Fd()), &held[0], uint32(len(held)), deviceNames); err != nil {
		return nil, err
	}
	var module windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &module); err != nil {
		return nil, err
	}
	running := make([]uint16, windows.MAX_LONG_PATH)
	getMappedFileName := windows.NewLazySystemDLL("kernel32.dll").NewProc("K32GetMappedFileNameW")
	if count, _, err := getMappedFileName.Call(uintptr(windows.CurrentProcess()), uintptr(module),
		uintptr(unsafe.Pointer(&running[0])), uintptr(len(running))); count == 0 {
		return nil, err
	}
	if windows.UTF16ToString(held) != windows.UTF16ToString(running) {
		return nil, errors.New("another file came to lie in this program's place")
	}
	return io.ReadAll(file)
}

// wintun.dll beside this program, held to its pin.
func driver() ([]byte, error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	content, err := os.ReadFile(filepath.Join(filepath.Dir(path), driverName))
	if err != nil {
		return nil, err
	}
	if digest := sha256.Sum256(content); hex.EncodeToString(digest[:]) != driverPins[runtime.GOARCH] {
		return nil, errors.New("wintun.dll is not the one of ur's release")
	}
	return content, nil
}

// Opens a file so that nobody can write, move or remove it meanwhile.
func openHeld(path string) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

// Has path's .new take its place. A program that runs keeps its file, which only moves aside.
func replace(path string) error {
	os.Remove(path + ".old")
	if err := os.Rename(path, path+".old"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Rename(path+".new", path)
}

// Makes the person's service, or sets it up anew.
func makeService(program string, sid string, account string) error {
	descriptor, err := windows.SecurityDescriptorFromString(fmt.Sprintf(serviceAccess, sid))
	if err != nil {
		return err
	}
	access, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	config := mgr.Config{
		ServiceType:    windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:      mgr.StartManual,
		ErrorControl:   mgr.ErrorNormal,
		BinaryPathName: serviceCommand(program, sid),
		// Windows lets no two have the same
		DisplayName: "URnetwork Tunnel Helper (" + account + ")",
		Description: "Opens ur tun's tunnel for one account, and runs only while that is up. ur tun helper remove takes it away.",
	}
	service, err := manager.OpenService(serviceName(sid))
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		service, err = manager.CreateService(serviceName(sid), program, config, "serve", sid)
	} else if err == nil {
		err = service.UpdateConfig(config)
	}
	if err != nil {
		return err
	}
	defer service.Close()
	// after a crash once more at once, to take off what the crash left, and not again before an hour without one
	if err := service.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Second}, {Type: mgr.NoAction}}, 3600); err != nil {
		return err
	}
	// of the system's rights, the one that Wintun's driver takes: a list, which one more zero ends
	privileges := append(windows.StringToUTF16("SeLoadDriverPrivilege"), 0)
	required := &privileges[0]
	if err := windows.ChangeServiceConfig2(service.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, (*byte)(unsafe.Pointer(&required))); err != nil {
		return err
	}
	return windows.SetSecurityInfo(service.Handle, windows.SE_SERVICE,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, access, nil)
}

func serviceCommand(program string, sid string) string {
	return syscall.EscapeArg(program) + " serve " + sid
}

// Does it to each person's service there is.
func eachService(do func(service *mgr.Service) error) error {
	manager, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer manager.Disconnect()
	names, err := manager.ListServices()
	if err != nil {
		return err
	}
	for _, name := range names {
		if !strings.HasPrefix(name, servicePrefix) {
			continue
		}
		service, err := manager.OpenService(name)
		if err != nil {
			return err
		}
		err = do(service)
		service.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Stops a service and waits until its program ended.
func stopService(service *mgr.Service) error {
	for deadline := time.Now().Add(serviceStopTimeout); ; time.Sleep(100 * time.Millisecond) {
		status, err := service.Query()
		if err != nil {
			return err
		}
		if status.State == svc.Stopped {
			return nil
		}
		process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, status.ProcessId)
		if err == nil {
			service.Control(svc.Stop)
			windows.WaitForSingleObject(process, uint32(serviceStopTimeout/time.Millisecond))
			windows.CloseHandle(process)
		}
		if deadline.Before(time.Now()) {
			return windows.ERROR_SERVICE_REQUEST_TIMEOUT
		}
	}
}
