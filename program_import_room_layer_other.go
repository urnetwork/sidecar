//go:build !linux && !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

import (
	"io/fs"
	"os"
)

// No enclave runs on this system: a layer here is a plain folder of the process's own files.
func programImportLayerStatOf(info fs.FileInfo) (*programImportLayerStat, error) {
	return &programImportLayerStat{}, nil
}

// A plain folder's files carry none.
func programImportLayerXattrs(*os.Root, string) (map[string]string, error) { return nil, nil }

// A plain folder's files take none.
func programImportLayerSetXattr(*os.Root, string, string, string) error {
	return ErrProgramImportSnapshot
}

// Every file stays the process' own.
func programImportLayerChown(*os.Root, string, int, int) error { return nil }

// A plain folder has no layer under it to hide a file of.
func programImportLayerWhiteout(*os.Root, string) error { return ErrProgramImportSnapshot }

// The folder's path, as it was opened.
func programImportRootName(handle *os.File) string { return handle.Name() }

// No key tells one file from another here.
func programImportFileKey(fs.FileInfo) ([5]uint64, bool) { return [5]uint64{}, false }
