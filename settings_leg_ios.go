//go:build ios && !macos

// The iPhone's legs (check/legs_test.go): gomobile's iPhone and simulator slices and the iPhone's and simulator's
// network extensions, not its macOS slices, whose binding step type-checks with GOOS=ios and the macos tag
// (daemon_client.go). Their defaults are a phone's, iOS's (owner decision 815): settings_leg_android.go is Android's,
// settings_leg_js.go the browser Workers' and settings_leg_other.go every other leg's.

package sidecar

// This leg's class.
const sidecarSettingsLeg = sidecarLegIos
