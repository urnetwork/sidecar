//go:build unix && !ios_extension

// The Unix basename rule for ripgrep file types and discovery visibility.

package sidecar

// Ripgrep's Unix basename helper rejects names ending in a literal dot.
const rgTypeBasenameUsesUnixRule = true
