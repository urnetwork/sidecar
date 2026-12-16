//go:build !ios_extension && !sidecar_http && !js

// The model egress choices' leg on the native legs (models_egress.go): desktops, phones and servers, whose own address
// is a route a call may leave by.

package sidecar

// Whether this leg runs in a browser page's Worker, which opens no connection of its own: not here.
const modelEgressInPage = false
