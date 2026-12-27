//go:build !ios_extension && !sidecar_http

package sidecar

import "runtime"

// The system this build runs on, as the rule for who serves reads it.
const assistantGoos = runtime.GOOS
