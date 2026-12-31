//go:build !sidecar_http

package sidecar

// What a plan answers whose ref's path epoch moved while it was read, before anything of it was sent.
var ErrEvsPlanEpochMovedForTest = errEvsPlanEpochMoved
