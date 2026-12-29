//go:build linux

// unlockstand: the system bus, polkit and pkttyagent of a test container that has none of the three
// (sidecartest/computer's SystemBus), so that the released ur and its root helper ask a person there as they do on a
// computer.
//
//	unlockstand serve                                             as root: the bus at /run/dbus/system_bus_socket
//	pkttyagent --process PID --fallback --notify-fd FD            installed under that name: polkit's terminal agent
//
// server's sidecare2e/container/unlock.sh installs it, and only where no real one is.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/urnetwork/sidecar/sidecartest/computer"
)

const (
	busPath    = "/run/dbus/system_bus_socket"
	agentsPath = "/run/dbus/polkit_agents_socket"
	agentName  = "pkttyagent"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil && ctx.Err() == nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	if filepath.Base(os.Args[0]) == agentName {
		return runAgent(ctx)
	}
	if len(os.Args) != 2 || os.Args[1] != "serve" {
		return errors.New("usage: unlockstand serve")
	}
	return serve(ctx)
}

// The bus, until ctx ends.
func serve(ctx context.Context) error {
	listeners := []net.Listener{}
	for _, path := range []string{agentsPath, busPath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		listener, err := net.Listen("unix", path)
		if err != nil {
			return err
		}
		// anyone may speak to it, as to the real one, which tells its programs apart itself
		if err := os.Chmod(path, 0o666); err != nil {
			return err
		}
		listeners = append(listeners, listener)
	}
	bus := computer.ServeSystemBus(listeners[1], listeners[0], log.New(os.Stderr, "unlockstand: ", log.LstdFlags|log.Lmicroseconds), computer.DefaultSystemBusSettings())
	<-ctx.Done()
	return bus.Close()
}

func runAgent(ctx context.Context) error {
	process := flag.Int("process", 0, "the process whose prompts are shown")
	flag.Bool("fallback", false, "takes no prompt that another agent of the person's session shows; none is here")
	notify := flag.Int("notify-fd", -1, "is closed once polkit knows the agent")
	flag.Parse()
	if *process <= 0 || flag.NArg() != 0 {
		return errors.New("usage: pkttyagent --process PID [--fallback] [--notify-fd FD]")
	}
	return computer.RunTerminalAgent(ctx, agentsPath, *process, func() {
		if 0 <= *notify {
			syscall.Close(*notify)
		}
	})
}
