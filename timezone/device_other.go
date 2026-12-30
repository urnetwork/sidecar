//go:build !unix && !js && !windows

package timezone

func deviceName() string { return "" }
