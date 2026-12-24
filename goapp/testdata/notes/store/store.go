package store

import "runtime"

// The file and the line of its own call.
func Where() (string, int) {
	_, file, line, _ := runtime.Caller(0)
	return file, line
}
