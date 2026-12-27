//go:build !ios_extension && !sidecar_http

// A file that is no text is recognised by its first bytes and has a card alone; text keeps every reason it had.
package sidecar

import (
	"strings"
	"testing"
)

// An image is named by its kind, and a text past the size to edit says the size.
func TestFileEditorKinds(t *testing.T) {
	settings := DefaultFileEditorSettings()
	image := fileEditorDecode([]byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), settings)
	if !image.foreign || image.kind != "image/png" || image.reason != "Can't be edited here yet" || image.text != "" {
		t.Errorf("an image reads as %q, %q", image.kind, image.reason)
	}
	for _, text := range []string{"plain\n", "bad\xff", "\xef\xbb\xbfmarked\r\n", "\xff\xfea\x00"} {
		view := fileEditorDecode([]byte(text), settings)
		if view.kind != "" {
			t.Errorf("%q is taken for %q", text, view.kind)
		}
		if view.foreign != strings.HasPrefix(view.reason, "Not UTF-8") {
			t.Errorf("%q, which says %q, reads as foreign %v", text, view.reason, view.foreign)
		}
	}
	long := fileEditorDecode([]byte(strings.Repeat("line\n", settings.EditByteCount/5+1)), settings)
	if long.foreign || long.reason != "Read only: past 4 MiB" || long.text == "" {
		t.Errorf("a long text says %q and shows %d bytes", long.reason, len(long.text))
	}
}
