//go:build darwin && cgo && !ios && !sdk_mobile_bind && !ios_extension && !sidecar_http

// The folder's records and its stream cursor use the same sealed local
// store. An unavailable cursor always starts with a fresh baseline.
package main

import (
	"encoding/json"
	"io"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/internal/fileevents"
)

// Register the file-level stream only on a desktop macOS build.
func init() {
	urFileFolderNative = fileFolderStartDarwin
}

// Bind the event cursor to the opaque folder key and volume UUID.
func fileFolderStartDarwin(store sidecar.SidecarStore, key, root string, settings *sidecar.FileFindSettings, changed func(string)) (func(), func() func(), error) {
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
