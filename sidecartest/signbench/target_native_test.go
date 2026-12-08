//go:build !js

// Native target metadata for the measurement goes in the Go report.
package signbench

func benchRuntime() (string, string) {
	return "native test binary", ""
}
