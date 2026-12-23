//go:build !linux && !ios_extension && !sidecar_http && !js

package sidecar

import (
	"io/fs"
	"os"
)

// No enclave runs on this system: a layer here is a plain folder of the process's own files.
func programImportLayerStatOf(info fs.FileInfo) (*programImportLayerStat, error) {
	return &programImportLayerStat{}, nil
}

func programImportLayerXattrs(*os.Root, string) (map[string]string, error) { return nil, nil }

func programImportLayerSetXattr(*os.Root, string, string, string) error {
	return ErrProgramImportSnapshot
}

func programImportLayerChown(*os.Root, string, int, int) error { return nil }

func programImportLayerWhiteout(*os.Root, string) error { return ErrProgramImportSnapshot }

func programImportRootName(handle *os.File) string { return handle.Name() }

func programImportFileKey(fs.FileInfo) ([5]uint64, bool) { return [5]uint64{}, false }
