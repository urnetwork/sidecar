// The service and its pipe. Windows keeps a service for each person: root's word for whose it is stands in the service's
// command line, which only an administrator writes.
//
// The pipe is that person's. Its name lies in a part of the pipes' names where only an administrator may make one, so no
// other program can answer in the service's place, and its access list, which the system holds to at each opening, has
// that person and the system alone. A program that runs with less than the person's rights, as a browser's pages do, may
// not open it, and nobody can from another computer.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	pipePrefix = `\\.\pipe\ProtectedPrefix\Administrators\ur-tun-helper\`
	// Each side's bytes on their way: a few full frames.
	pipeByteCount = 512 * 1024
	// The most calls at once: the tunnels, and as many that only ask.
	pipeMaxCount = 2 * tunnelMaxCount
	// The access list. 0x12019b is reading and writing, without the right to make another end of the pipe.
	pipeAccess = "O:SYG:SYD:P(A;;GA;;;SY)(A;;0x12019b;;;%s)S:(ML;;NWNR;;;ME)"

	logMaxByteCount = 1024 * 1024
	// How long Windows is told that a stop may take.
	stopTimeout = 15 * time.Second

	// In an exit code: what failed came before the first step.
	noStep = 0x7fff
)

func main() {
	if err := windowsLibrariesOnly(); err != nil {
		fmt.Fprintln(os.Stderr, "the tunnel helper stops here, since it can't hold Windows to its own libraries:", err)
		os.Exit(exitCode(noStep, err))
	}
	log.SetOutput(io.Discard)
	mode, args := "", os.Args[1:]
	if 0 < len(args) {
		mode, args = args[0], args[1:]
	}
	switch mode {
	case "serve":
		if len(args) == 1 {
			serve(args[0])
			return
		}
	case "install", "remove":
		if len(args) == 1 || len(args) == 2 && args[1] == "--dry-run" {
			os.Exit(runSteps(mode, args[0], len(args) == 2))
		}
	}
	fmt.Fprintln(os.Stderr, "ur starts this program: see ur tun helper")
	os.Exit(1)
}

// From then on a library comes from Windows' own folder. Go's start takes its few from there by itself, and wintun.dll is
// asked for beside this program. What Windows reads before the program's first line, ur-tun-helper.manifest settles.
func windowsLibrariesOnly() error {
	return windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
}

// Runs as the service of the person sid.
func serve(sid string) {
	path := ""
	if executable, err := os.Executable(); err == nil {
		path = filepath.Join(filepath.Dir(executable), serviceName(sid)+".log")
	}
	flags := os.O_CREATE | os.O_APPEND | os.O_WRONLY
	if info, err := os.Stat(path); err == nil && logMaxByteCount < info.Size() {
		flags |= os.O_TRUNC
	}
	if file, err := os.OpenFile(path, flags, 0o644); err == nil {
		logger.SetOutput(file)
	}
	if err := svc.Run(serviceName(sid), &service{sid: sid}); err != nil {
		logger.Printf("Windows didn't start this as a service: %v", err)
	}
}

type service struct {
	sid string
}

// Serves until Windows says stop, or nobody is left. svc runs it.
func (self *service) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	logger.Print("the service starts")
	go func() {
		listener := &pipeListener{name: pipePrefix + self.sid, access: fmt.Sprintf(pipeAccess, self.sid)}
		ended <- newHelper(&windowsSystem{sid: self.sid}).run(ctx, listener, idleTimeout)
	}()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-ended:
			if err != nil {
				logger.Printf("the service ends: %v", err)
				return false, 1
			}
			logger.Print("the service ends")
			return false, 0
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopTimeout / time.Millisecond)}
				cancel()
			}
		}
	}
}

// Makes one end of the pipe for each caller.
type pipeListener struct {
	name   string
	access string
	// whether the first end was made, which no other program may have made before
	made bool
}

func (self *pipeListener) accept(ctx context.Context, timeout time.Duration) (connection, error) {
	descriptor, err := windows.SecurityDescriptorFromString(self.access)
	if err != nil {
		return nil, fmt.Errorf("the pipe's access list doesn't read: %w", err)
	}
	attributes := &windows.SecurityAttributes{SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))
	flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
	if !self.made {
		flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
	}
	pipe, err := windows.CreateNamedPipe(windows.StringToUTF16Ptr(self.name), flags,
		windows.PIPE_TYPE_BYTE|windows.PIPE_REJECT_REMOTE_CLIENTS, pipeMaxCount, pipeByteCount, pipeByteCount, 0, attributes)
	if errors.Is(err, windows.ERROR_PIPE_BUSY) {
		// as many call as may
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
			return nil, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("the pipe wasn't made: %w", err)
	}
	self.made = true
	called, err := waitForCall(ctx, pipe, timeout)
	if err != nil || !called {
		windows.CloseHandle(pipe)
		return nil, err
	}
	return os.NewFile(uintptr(pipe), "pipe"), nil
}

// Waits until somebody opened the other end of pipe, and answers false where nobody did in time.
func waitForCall(ctx context.Context, pipe windows.Handle, timeout time.Duration) (bool, error) {
	connected, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(connected)
	stopped, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false, err
	}
	defer windows.CloseHandle(stopped)
	stopping := make(chan struct{})
	stopWatching := context.AfterFunc(ctx, func() {
		defer close(stopping)
		windows.SetEvent(stopped)
	})
	defer func() {
		if !stopWatching() {
			<-stopping
		}
	}()

	// Windows writes to it until the call is there or was given up
	overlapped := &windows.Overlapped{HEvent: connected}
	pinner := runtime.Pinner{}
	pinner.Pin(overlapped)
	defer pinner.Unpin()
	switch err := windows.ConnectNamedPipe(pipe, overlapped); {
	case errors.Is(err, windows.ERROR_PIPE_CONNECTED), errors.Is(err, windows.ERROR_NO_DATA):
		// somebody called before, and may be gone again, which the first read says
		return true, nil
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return false, fmt.Errorf("the pipe didn't listen: %w", err)
	}
	event, err := windows.WaitForMultipleObjects([]windows.Handle{connected, stopped}, false, uint32(timeout/time.Millisecond))
	if err != nil || event != windows.WAIT_OBJECT_0 {
		windows.CancelIoEx(pipe, overlapped)
	}
	// also where it was given up: somebody may have called just before
	count := uint32(0)
	if err := windows.GetOverlappedResult(pipe, overlapped, &count, true); err == nil {
		return true, nil
	} else if !errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		return false, fmt.Errorf("the pipe didn't listen: %w", err)
	}
	return false, ctx.Err()
}
