//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

// Whether ur's daemon can run in this build. A Mac's app has the files of the daemon that the server of outside assistants
// is made of (mcp's outside_own.go), and none of what they add to a daemon by themselves at a start.
const daemonBuild = true
