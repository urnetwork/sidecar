//go:build !ios_extension && !sidecar_http

// This device's own time zone, for a schedule whose person names none (§29.10).
package sidecar

import (
	"os"
	"strings"
	"time"
)

// The zone's portable IANA name, or "" where the system gives only an offset: a schedule never reads an offset as a
// zone.
func ProgramLocalZone() string {
	if local := time.Local.String(); local != "Local" {
		return local
	}
	path, err := os.Readlink("/etc/localtime")
	if err == nil {
		if _, name, ok := strings.Cut(path, "/zoneinfo/"); ok {
			return name
		}
	}
	return ""
}
