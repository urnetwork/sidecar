//go:build ios_extension || sidecar_http || js || (ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios))

package sidecar

// Nothing is kept here (scrub_stores_none.go).
type redactionStores struct{}
