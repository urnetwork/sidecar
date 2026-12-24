//go:build (!ios || macos) && !ios_extension && !sidecar_http

// macOS' notices of what changed in a watched folder, down to the file, for
// ur daemon and for a Mac app that runs its Sidecar itself. The folder's
// records and its stream cursor use the same sealed local store. An
// unavailable cursor always starts with a fresh baseline.
package sidecar

import (
	"encoding/json"
	"io"

	"github.com/urnetwork/sidecar/internal/fileevents"
)

// A FileFolderEventSource over macOS' file events. The cursor is bound to
// the opaque folder key and the volume's UUID.
func MacFolderEvents(store SidecarStore, key, root string, settings *FileFindSettings, changed func(string)) (func(), func() func(), error) {
	name := key + "-cursor"
	var previous fileevents.Cursor
	if reader, err := store.Open(name); err == nil {
		decoder := json.NewDecoder(reader)
		decoder.DisallowUnknownFields()
		var cursor fileevents.Cursor
		if decoder.Decode(&cursor) == nil && decoder.Decode(new(any)) == io.EOF {
			previous = cursor
		}
		_ = reader.Close()
	}
	watch, err := fileevents.Start(root, previous, settings.FolderRefreshDelay, changed)
	if err != nil {
		return nil, nil, err
	}
	checkpoint := func() func() {
		cursor := watch.Cursor()
		return func() {
			file, err := store.Create(name)
			if err != nil {
				return
			}
			defer file.Close()
			if json.NewEncoder(file).Encode(cursor) == nil {
				_ = file.Commit()
			}
		}
	}
	return watch.Stop, checkpoint, nil
}
