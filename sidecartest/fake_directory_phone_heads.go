//go:build !ios_extension && !sidecar_http && !sidecar_page

package sidecartest

import "github.com/urnetwork/sidecar"

// A phone's head reads, on the legs that have the phone's part of the directory's notices.
var _ sidecar.DirectoryHeadReader = (*FakeDirectoryPhone)(nil)
