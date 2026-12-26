//go:build sidecar_page && !sidecar_http && !ios_extension

// The cloud wizard's settings on ur.io's page Worker leg (STORAGE-814 T65), which runs no cloud wizard: every file of
// the wizard carries !sidecar_page. What is left is the invite of a room that URnetwork's broker starts
// (enclave_provision_broker.go, cloud_device_invite.go). It is on its own line beside sidecar_cloud_leg.go, since a
// file naming sidecar_page links on neither the sidecar_http leg nor a forwarding leg (check/legs_page_test.go).

package sidecar

import (
	"time"
)

// The settings that this leg reads (cloud_settings.go on the others).
type CloudSettings struct {
	// How long an invite holds, and the least a caller may ask, which the server holds to as well.
	InviteLifetime    time.Duration
	InviteMinLifetime time.Duration
}

// As cloud_settings.go has them.
func DefaultCloudSettings() *CloudSettings {
	return &CloudSettings{
		InviteLifetime:    15 * time.Minute,
		InviteMinLifetime: 5 * time.Minute,
	}
}
