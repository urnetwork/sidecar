// The person's programs that Windows starts at sign-in, HKCU's Run key, as the URnetwork app's own "Launch on system
// startup" uses it (the Windows app's Common/StartupRegistration.h): Task Manager's Startup apps page can switch one off
// without removing it, with an odd first byte in its own record.

package cli

import (
	"errors"

	"golang.org/x/sys/windows/registry"
)

const (
	urWindowsRunPath         = `Software\Microsoft\Windows\CurrentVersion\Run`
	urWindowsRunApprovedPath = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
)

type urWindowsRunKey struct{}

// See urRunKey.
func (self urWindowsRunKey) read(name string) (string, bool, error) {
	command := ""
	err := withUrRegistryKey(urWindowsRunPath, registry.QUERY_VALUE, func(key registry.Key) (err error) {
		command, _, err = key.GetStringValue(name)
		return err
	})
	if err != nil || command == "" {
		return "", false, err
	}
	approval := []byte{}
	err = withUrRegistryKey(urWindowsRunApprovedPath, registry.QUERY_VALUE, func(key registry.Key) (err error) {
		approval, _, err = key.GetBinaryValue(name)
		return err
	})
	return command, 0 < len(approval) && approval[0]&1 != 0, err
}

// See urRunKey.
func (self urWindowsRunKey) write(name string, command string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, urWindowsRunPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.SetStringValue(name, command); err != nil {
		return err
	}
	return removeUrRegistryValue(urWindowsRunApprovedPath, name)
}

// See urRunKey.
func (self urWindowsRunKey) remove(name string) error {
	return errors.Join(removeUrRegistryValue(urWindowsRunPath, name), removeUrRegistryValue(urWindowsRunApprovedPath, name))
}

func removeUrRegistryValue(path string, name string) error {
	return withUrRegistryKey(path, registry.SET_VALUE, func(key registry.Key) error {
		return key.DeleteValue(name)
	})
}

// Runs f on the person's key at path. A key or value that is not there is no error.
// See nativeHostRegistry.
type urWindowsRegistry struct{}

func (self urWindowsRegistry) setDefault(path string, value string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue("", value)
}

func (self urWindowsRegistry) remove(path string) error {
	if err := registry.DeleteKey(registry.CURRENT_USER, path); !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func withUrRegistryKey(path string, access uint32, f func(key registry.Key) error) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, access)
	if err == nil {
		defer key.Close()
		err = f(key)
	}
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}
