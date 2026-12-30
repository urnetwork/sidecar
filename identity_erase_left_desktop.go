//go:build !ios_extension && !sidecar_http && !js && !android && (!ios || macos)

// What identity_erase_left_closed.go does, for the instance of a computer, by the instance's own name: its app runs no ur
// services while nobody is signed in, so nothing else would erase what is left there.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
)

// What instance keeps. It makes nothing where nothing is. ErrDaemonRunning while a daemon has it:
// that isn't left, it is in use.
func SidecarInstanceLeft(instance string) (SidecarStateLeft, error) {
	args, err := closedInstanceArgs(instance)
	if err != nil || args == nil {
		return SidecarStateLeft{}, err
	}
	directory, err := SidecarStateDirectory(instance)
	if err != nil {
		return SidecarStateLeft{}, err
	}
	if held, err := DaemonLockHeld(directory); err != nil || held {
		return SidecarStateLeft{}, cmp.Or(err, ErrDaemonRunning)
	}
	return SidecarStateLeftOf(args)
}

// EraseSidecarStateLeft for instance, under its own lock: ErrDaemonRunning while a daemon has it, the person's own ur
// included, which changed nothing. nil where nothing is.
func EraseSidecarInstanceLeft(ctx context.Context, instance string, networkIds []Id, origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	directory, err := SidecarStateDirectory(instance)
	if err != nil {
		return err
	}
	if _, err := os.Stat(directory); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	lock, err := acquireDaemonLock(directory)
	if err != nil {
		return err
	}
	defer lock.Close()
	return eraseInstanceLeftWithLock(ctx, instance, networkIds, origin)
}

// Erases what earlier sign-ins left under a computer's instance of this name, for the named networks.
func eraseInstanceLeftWithLock(ctx context.Context, instance string, networkIds []Id, origin SidecarActOrigin) error {
	args, err := closedInstanceArgs(instance)
	if err != nil || args == nil {
		return err
	}
	return EraseSidecarStateLeft(ctx, args, "", networkIds, origin)
}

// The state of instance while no daemon has it, nil where it never ran. No key is read, so no key store is named.
func closedInstanceArgs(instance string) (*SidecarInstanceArgs, error) {
	directory, err := SidecarStateDirectory(instance)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(directory); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	backend, err := NewSidecarOsBackend(directory)
	if err != nil {
		return nil, err
	}
	return &SidecarInstanceArgs{Backend: backend, MachineId: SidecarMachineId(), Settings: DefaultSidecarSettings()}, nil
}
