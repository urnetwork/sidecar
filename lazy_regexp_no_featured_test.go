//go:build !ios_extension && !sidecar_http && js && !sidecar_page

package sidecar

// This build has no program_import_featured_build.go: TestLazyRegexpsCompile finds the name in the source, and the builds
// that have the file compile its expressions.
func testProgramFeaturedTextsCompile() error { return nil }
