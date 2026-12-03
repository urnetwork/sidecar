//go:build !((ios && !macos) || android || js)

// Every other leg: desktops, the CLI, the engines and gomobile's macOS slices, the app's and the extension's, whose
// defaults are the desktop daemon's (owner decision 815). settings_leg_ios.go, settings_leg_android.go and
// settings_leg_js.go are the iPhone's, Android's and the browser Workers'.

package sidecar

// This leg's class.
const sidecarSettingsLeg = sidecarLegDesktop
