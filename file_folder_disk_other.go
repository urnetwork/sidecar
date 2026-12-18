//go:build !darwin && !linux && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// Use in-memory identity only on hosts without a stable disk identifier.
package sidecar

import "io/fs"

// SameFile still matches a rename in memory. Do not infer a disk id
// from just the path and time after an event gap.
func folderDiskId(fs.FileInfo) (uint64, uint64) { return 0, 0 }
