//go:build js && !sidecar_page && !sidecar_http && !ios_extension

// The cloud wizard's settings on the js leg without ur.io's page Worker (STORAGE-814 T65), which runs no cloud wizard. What
// is left is the invite of a room that URnetwork's broker starts (enclave_provision_broker.go, cloud_device_invite.go).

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
