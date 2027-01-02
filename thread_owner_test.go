//go:build !ios_extension && !sidecar_http

package sidecar

import "testing"

// Work in another device's folder is told by its path on every system, in whatever way the other one writes it. What
// stands at the same path here would otherwise close or count that device's thread.
func TestThreadElsewhereWhateverTheSystem(t *testing.T) {
	here, there := NewId(), NewId()
	for _, c := range []struct {
		repository string
		folder     bool
	}{
		{repository: "/Users/ann/app", folder: true},
		{repository: "/workspace", folder: true},
		{repository: `C:\Users\ann\app`, folder: true},
		{repository: "D:/app", folder: true},
		{repository: `\\nas\ann\app`, folder: true},
		{repository: "ur://home-net/app"},
		{repository: "app"},
		{repository: "C:"},
		{repository: ""},
	} {
		version := &ThreadVersion{Thread: &Thread{Kind: ThreadKindWork, Where: ThreadWhere{Repository: c.repository}}, WriterSidecarId: there}
		if elsewhere := threadElsewhere(version, here); elsewhere != c.folder {
			t.Errorf("another device's work in %q is elsewhere: %t", c.repository, elsewhere)
		}
		if threadElsewhere(version, there) {
			t.Errorf("a device's own work in %q is elsewhere", c.repository)
		}
	}
}
