//go:build ios_extension || sidecar_http

// The cloud wizard's skeleton on the legs that run none (STORAGE-814 T65): the forwarding leg, which runs only IP and
// port forwarding (owner decision 197), and the extension's sidecar_http Worker. settings.go, which every leg builds,
// holds the wizard's settings, so the type is declared here empty, with a default that sets nothing, in place of
// cloud_settings.go, which these legs leave out by its build line. sidecar_cloud_page_leg.go does the same for ur.io's
// page Worker. Nothing here is ever read: no cloud code builds on these legs.

package sidecar

// The wizard's settings, which these legs do not run (cloud_settings.go on the others).
type CloudSettings struct{}

// Nothing: these legs run no cloud wizard.
func DefaultCloudSettings() *CloudSettings {
	return &CloudSettings{}
}
