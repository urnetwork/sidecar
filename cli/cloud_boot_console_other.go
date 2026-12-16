//go:build !linux || android

// Only a cloud VM's Linux image has the serial console a first start writes to (cloud_boot_console_linux.go), so on
// every other host --cloud-boot refuses before it reads any metadata, and no invite is spent there.

package main

// None on this host.
var cloudBootSerialWrite func(device string, line []byte) (int, error)
