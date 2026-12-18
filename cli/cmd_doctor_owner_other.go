//go:build !unix

// Non-Unix hosts rely on ACLs. There is no Unix mode repair.
package main

import "os"

// Refuse Unix link and mode repairs on systems without a Unix owner.
func urDoctorOwned(info os.FileInfo) bool { return false }
