//go:build !ios_extension

package sidecar

import (
	"runtime"
	"slices"
	"testing"
)

func TestProgramEnvironmentLeavesTheAppImageOut(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an AppImage runs on Linux alone")
	}
	own := []string{"PATH=/usr/bin", "HOME=/home/ada", "LD_LIBRARY_PATH=/opt/lib", "GIO_MODULE_DIR=/usr/lib/gio/modules"}
	if environment := programEnvironment(own); !slices.Equal(environment, own) {
		t.Errorf("outside an AppImage: %q", environment)
	}
	environment := programEnvironment([]string{
		"PATH=/usr/bin", "APPDIR=/tmp/.mount_URnetw1/", "APPIMAGE=/home/ada/URnetwork.AppImage", "ARGV0=URnetwork.AppImage", "OWD=/home/ada",
		"LD_LIBRARY_PATH=/tmp/.mount_URnetw1/usr/lib:/tmp/.mount_URnetw1/usr/lib/urnetwork:/opt/lib:/tmp/.mount_URnetw12/usr/lib",
		"XDG_DATA_DIRS=/tmp/.mount_URnetw1/usr/share:/usr/local/share:/usr/share",
		"GSETTINGS_SCHEMA_DIR=/tmp/.mount_URnetw1/usr/share/glib-2.0/schemas", "GIO_MODULE_DIR=/usr/lib/gio/modules",
		"GDK_PIXBUF_MODULE_FILE=/home/ada/.cache/urnetwork/gdk-pixbuf-loaders.cache", "EMPTY=",
	})
	want := []string{
		"PATH=/usr/bin", "LD_LIBRARY_PATH=/opt/lib:/tmp/.mount_URnetw12/usr/lib", "XDG_DATA_DIRS=/usr/local/share:/usr/share",
		"GIO_MODULE_DIR=/usr/lib/gio/modules", "EMPTY=",
	}
	if !slices.Equal(environment, want) {
		t.Errorf("in an AppImage: %q", environment)
	}
	if environment := programEnvironment([]string{"APPDIR=/m", "LD_LIBRARY_PATH=/m/usr/lib"}); len(environment) != 0 {
		t.Errorf("an empty library path means the current folder: %q", environment)
	}
}
