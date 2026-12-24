//go:build android || ios || js

// The owner's rule is that no phone and no page runs a Go app with wazero (DESIGN-COMPUTE.md §58.2, D-WASM-2): each has a
// browser engine that does it, and Apple's rules allow no other there. This file is part of such a build alone, and the
// name below is declared nowhere, so the build fails and says why.
package goappengine

var _ = wazero_does_not_run_on_phones_or_in_a_page
