//go:build js && !ios_extension && !sidecar_http

// The model egress choices' leg on the js legs, ur.io's page Worker's (GOOS=js -tags sidecar_page) among them
// (models_egress.go). A page opens no connection of its own: the key origin's CSP lets it reach URnetwork's hosts alone,
// and its calls travel over its connect client (DESIGN-COMPUTE §30.8's ur.io paragraph, §7.5), as the direct route's
// absence on this leg says too (oauth_egress_direct_js.go).

package sidecar

// Whether this leg runs in a browser page's Worker: it does, so device is never offered here, and a call whose choice
// is device leaves by auto unless the person picks an exit.
const modelEgressInPage = true
