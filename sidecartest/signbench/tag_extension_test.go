//go:build ios_extension

// Records the extension-tag test build, including where test binaries omit build information.
package signbench

func init() {
	benchBuildTags = append(benchBuildTags, "ios_extension")
}
