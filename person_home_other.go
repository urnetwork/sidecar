//go:build (js || (ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios))) && !ios_extension && !sidecar_http

// A phone or a page has no account's home beside the environment's.
package sidecar

import "os"

// The environment's home directory alone.
func personHomes() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	return []string{home}, nil
}
