//go:build sidecar_http && !ios_extension

// The extension's own Worker reads for a person and is no enrolled member: a file that names the page's tag is no part of
// that leg (§18.10; owner decision 794), so its half of the switch stands here.
package sidecar

// This leg holds no device's key and acts for none.
const sidecarEnrolledPageLeg = false
