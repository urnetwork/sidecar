//go:build sidecar_http

// Records the Worker test build, including where test binaries omit build information.
package signbench

func init() {
	benchBuildTags = append(benchBuildTags, "sidecar_http")
}
