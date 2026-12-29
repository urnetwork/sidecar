//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

// program_import_featured_build.go's expressions, for TestLazyRegexpsCompile.
func testProgramFeaturedTextsCompile() error {
	for _, forbidden := range programFeaturedForbiddenTexts {
		forbidden.pattern()
	}
	return nil
}
