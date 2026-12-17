//go:build sidecar_page && !sidecar_http && !ios_extension

// The cloud wizard's skeleton on ur.io's page Worker leg (STORAGE-814 T65), which runs no cloud wizard: every cloud_
// file carries !sidecar_page. It is sidecar_cloud_leg.go's twin on its own line, since a file naming sidecar_page links
// on neither the sidecar_http leg nor a forwarding leg (check/legs_page_test.go).

package sidecar

// The wizard's settings, which this leg does not run (cloud_settings.go on the others).
type CloudSettings struct{}

// Nothing: this leg runs no cloud wizard.
func DefaultCloudSettings() *CloudSettings {
	return &CloudSettings{}
}
