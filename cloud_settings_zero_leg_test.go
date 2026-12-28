//go:build ios_extension || sidecar_http || (js && !sidecar_page)

package sidecar

// These legs run no cloud wizard, or read no more of its settings than an invite's.
var testCloudZeroSettingNames = []string{}
