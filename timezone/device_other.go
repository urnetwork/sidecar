//go:build !unix && !js && !windows

// Use the system clock where a host cannot name its zone.

package timezone

// This platform has no source for a named device zone.
func deviceName() string { return "" }
