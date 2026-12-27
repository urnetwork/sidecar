//go:build !linux && !darwin && !ios_extension

package sidecar

import "os"

// Has an exported file on the disk to stay.
func evsExportSyncFile(file *os.File) error { return file.Sync() }

// Nothing is left to do where each file was synced as it was written.
func evsExportSyncFolder(dir string) error { return nil }
