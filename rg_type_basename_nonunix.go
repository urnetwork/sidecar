//go:build !unix && !ios_extension

// The non-Unix basename rule for ripgrep file types and discovery visibility.

package sidecar

// Ripgrep delegates to the host path helper on these platforms, including Windows.
const rgTypeBasenameUsesUnixRule = false
