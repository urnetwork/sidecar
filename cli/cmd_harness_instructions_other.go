//go:build !darwin && !linux && !windows

// Systems with no ur controlling terminal cannot edit standing instructions.

package main

import "context"

// Refuses to create an edit file where the terminal cannot be opened.
func makeUrHarnessInstructionsEditDirectory() (string, error) {
	return "", errUrNoTty
}

// Refuses to stage plaintext where the terminal cannot be opened.
func prepareUrHarnessInstructionsEditFile(_, _ string) (func(), error) {
	return nil, errUrNoTty
}

// Refuses to use ordinary input in place of a controlling terminal.
func editUrHarnessInstructionsOnTty(_ context.Context, _, _ string) error {
	return errUrNoTty
}
