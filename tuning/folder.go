//go:build !ios_extension && !sidecar_http && !js

package tuning

import (
	"os"
	"path/filepath"
	"strings"
)

// Makes the folder the runs' throwaway folders go in, and removes those that a crash left there.
func readyFolder(folder string) error {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	left, err := os.ReadDir(folder)
	if err != nil {
		return err
	}
	for _, entry := range left {
		if strings.HasPrefix(entry.Name(), "ur-harness-") {
			if err := os.RemoveAll(filepath.Join(folder, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}
