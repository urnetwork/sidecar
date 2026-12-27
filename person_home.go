//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// Where a person's own files begin, which no watched folder may hold whole.
package sidecar

import (
	"os"
	"os/user"
	"path/filepath"
)

// The person's home directories: the environment's, and the account's own
// where that is another. macOS tells an app in its sandbox that its container
// is its home, so only the account names the folder with the person's files.
func personHomes() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	homes := []string{home}
	if account, err := user.Current(); err == nil && filepath.IsAbs(account.HomeDir) && filepath.Clean(account.HomeDir) != filepath.Clean(home) {
		if info, err := os.Stat(account.HomeDir); err == nil && info.IsDir() {
			homes = append(homes, account.HomeDir)
		}
	}
	return homes, nil
}
