//go:build (!js || !wasm || !sidecar_page || !sidecar_page_whole) && !ios_extension && !sidecar_http

package sidecar

// See sidecar_page_whole_leg.go.
const sidecarPageWholeLeg = false
