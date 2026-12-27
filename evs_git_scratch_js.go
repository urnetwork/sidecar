//go:build js && !ios_extension && !sidecar_http

package sidecar

// A page has no directory: a git act's own repository is in its memory (evs_git_reset.go).
const gitScratchInMemory = true
