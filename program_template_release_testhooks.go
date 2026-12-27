//go:build sidecar_testhooks && !ios_extension && !sidecar_http

// The template release's seam for the test worlds outside this package (DESIGN-COMPUTE §41.20, §41.22): a release that
// carries a newer template, drops one, or holds the bench's measurements, none of which the build under test embeds.
// The archives are still checked against the manifest that names them. Only the sidecar_testhooks build has it, so no
// shipped build reads another release than its own.

package sidecar

import (
	"io/fs"
)

// The release this build embeds, programtemplates/manifest.json and its archives.
func ProgramTemplateReleaseForTest() fs.FS {
	return templateRelease
}

// Has this process read files and the bench's report as its release, until the answered restore runs. A nil report is
// the embedded one.
func SetProgramTemplateReleaseForTest(files fs.FS, report []byte) (restore func()) {
	if report == nil {
		report = templateBenchReport
	}
	release := &templateReleaseSource{files: files, report: report}
	previous := templateReleaseStandIn.Swap(release)
	return func() {
		templateReleaseStandIn.CompareAndSwap(release, previous)
	}
}
