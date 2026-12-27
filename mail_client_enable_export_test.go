//go:build !sidecar_http && !js

// What the config writer's tests, which run in a package of their own, turn mail on through. Tests only.

package sidecar

import "testing"

// Turns mail on from a device that follows its network's config through client, whose writer saves its heads, as
// `ur mail enable` and an app's switch do.
func EnableMailOverConfigForTest(t *testing.T, client *ConfigClient) error {
	t.Helper()
	world := newMailClientTestWorld(t)
	local := newTestSidecar(t)
	local.authorities.authority = &ConfigAuthority{client: client}
	world.client.sidecar = local
	_, err := world.client.Enable(t.Context())
	return err
}
