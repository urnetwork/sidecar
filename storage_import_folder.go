//go:build !sidecar_http && !ios_extension

// What a person picks as their export, read as the folder an import takes (storage_folder.go). An export is one directory,
// ur-store-<network_id>-<export_id>, and a person has it in one of three ways:
//
//	around    a folder that holds that directory, as an export into it leaves it. It is read as it stands
//	itself    that directory, or a copy of it under another name: its manifest lies at the top, and says which export it is
//	parts     the .tar files that a browser saves an export as, each with whole files of it. They lie at the folder's top,
//	          among whatever else is there. Their headers are read once, and each file's bytes where they lie
//
// Nothing here says that an export is whole: a part that is missing, cut short or not an export's leaves files missing, which
// the check then finds (VerifyStorageExport). Nothing is written.

package sidecar

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
)

// The end of a part's name.
const storageImportPartSuffix = ".tar"

// The folder that an import reads picked as, picked itself once opened so: see the file header.
func openStorageImportFolder(ctx context.Context, picked StorageFolder, settings *StorageExportSettings) (StorageFolder, error) {
	switch picked.(type) {
	case *storageImportItself, *storageImportParts:
		return picked, nil
	}
	isItself, partNames := false, []string{}
	err := picked.ListFiles("", func(name string, byteCount int64) error {
		switch {
		case strings.Contains(name, "/"):
		case name == StorageExportManifestName:
			isItself = true
		case strings.EqualFold(path.Ext(name), storageImportPartSuffix):
			partNames = append(partNames, name)
		}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	if isItself {
		return openStorageImportItself(picked, settings)
	}
	if len(partNames) == 0 {
		return picked, nil
	}
	return openStorageImportParts(ctx, picked, partNames)
}

// A folder that is only read.
type storageImportReadOnly struct{}

// Refused.
func (storageImportReadOnly) CreateFile(name string) (StorageFolderWriter, error) {
	return nil, ErrStorageExportReadOnly
}

// An export's own directory as a folder that holds it under its name.
type storageImportItself struct {
	storageImportReadOnly
	picked    StorageFolder
	directory string
}

// picked under the name its manifest gives it. A manifest that names no export leaves picked as it is, in which no export is
// then found.
func openStorageImportItself(picked StorageFolder, settings *StorageExportSettings) (StorageFolder, error) {
	settings = storageExportSettingsOrDefault(settings)
	file, _, err := picked.OpenFile(StorageExportManifestName)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	signedBytes, err := io.ReadAll(io.LimitReader(file, int64(settings.ManifestMaxByteCount)+1))
	if err != nil {
		return nil, err
	}
	_, manifest, err := ParseStorageExportManifest(signedBytes)
	if err != nil {
		return picked, nil
	}
	networkId, networkErr := IdFromBytes(manifest.GetNetworkId())
	exportId, exportErr := IdFromBytes(manifest.GetExportId())
	if networkErr != nil || exportErr != nil {
		return picked, nil
	}
	return &storageImportItself{picked: picked, directory: StorageExportDirectoryName(networkId, exportId)}, nil
}

// The file at name: see StorageFolder.
func (self *storageImportItself) OpenFile(name string) (io.ReadCloser, int64, error) {
	rest, isInside := strings.CutPrefix(name, self.directory+"/")
	if !isInside {
		return nil, 0, fs.ErrNotExist
	}
	return self.picked.OpenFile(rest)
}

// Every file under prefix: see StorageFolder.
func (self *storageImportItself) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	rest := ""
	if prefix != "" && prefix != self.directory {
		inside, isInside := strings.CutPrefix(prefix, self.directory+"/")
		if !isInside {
			return nil
		}
		rest = inside
	}
	return self.picked.ListFiles(rest, func(name string, byteCount int64) error {
		return visit(self.directory+"/"+name, byteCount)
	})
}

// Where one file of an export lies in a part.
type storageImportPartFile struct {
	partName  string
	offset    int64
	byteCount int64
}

// The files that a folder's parts hold, beside the folder's own.
type storageImportParts struct {
	storageImportReadOnly
	picked    StorageFolder
	nameFiles map[string]storageImportPartFile
	// why a part was not read, nil for none: said where no export is found without it
	unread error
}

// picked with what partNames hold. A part that does not read to its end gives the files before that place.
func openStorageImportParts(ctx context.Context, picked StorageFolder, partNames []string) (StorageFolder, error) {
	parts := &storageImportParts{picked: picked, nameFiles: map[string]storageImportPartFile{}}
	for _, partName := range partNames {
		if err := parts.read(ctx, partName); err != nil {
			return nil, err
		}
	}
	return parts, nil
}

// Notes the files of an export that one part holds.
func (self *storageImportParts) read(ctx context.Context, partName string) error {
	file, partByteCount, err := self.picked.OpenFile(partName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	seeker, ok := file.(io.ReadSeeker)
	if !ok {
		self.unread = errStorageImportPartInOrder
		return nil
	}
	archive := tar.NewReader(seeker)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := archive.Next()
		if err != nil {
			return nil
		}
		// the reader takes whole headers and nothing past them, so the file stands at the entry's first byte
		offset, err := seeker.Seek(0, io.SeekCurrent)
		if err != nil {
			self.unread = errStorageImportPartInOrder
			return nil
		}
		directory, _, isInside := strings.Cut(header.Name, "/")
		if _, _, isExport := ParseStorageExportDirectoryName(directory); !isInside || !isExport || header.Typeflag != tar.TypeReg ||
			!storageFolderNameValid(header.Name) || partByteCount-offset < header.Size {
			continue
		}
		self.nameFiles[header.Name] = storageImportPartFile{partName: partName, offset: offset, byteCount: header.Size}
	}
}

// A part of a folder whose files are only read from their start, as some a phone keeps on a server: finding each file in it
// would read the part again and again.
var errStorageImportPartInOrder = fmt.Errorf("%w: a part whose files are read only in order", fs.ErrPermission)

// A file inside a part.
type storageImportPartBody struct {
	io.Reader
	io.Closer
}

// The file at name: see StorageFolder.
func (self *storageImportParts) OpenFile(name string) (io.ReadCloser, int64, error) {
	held, ok := self.nameFiles[name]
	if !ok {
		return self.picked.OpenFile(name)
	}
	file, _, err := self.picked.OpenFile(held.partName)
	if err != nil {
		return nil, 0, err
	}
	seeker, ok := file.(io.ReadSeeker)
	if !ok {
		file.Close()
		return nil, 0, errStorageImportPartInOrder
	}
	if _, err := seeker.Seek(held.offset, io.SeekStart); err != nil {
		file.Close()
		return nil, 0, err
	}
	return &storageImportPartBody{Reader: io.LimitReader(file, held.byteCount), Closer: file}, held.byteCount, nil
}

// Every file under prefix: see StorageFolder. A file that lies in the folder and in a part is named once.
func (self *storageImportParts) ListFiles(prefix string, visit func(name string, byteCount int64) error) error {
	for name, held := range self.nameFiles {
		if prefix != "" && !strings.HasPrefix(name, prefix+"/") {
			continue
		}
		if err := visit(name, held.byteCount); err != nil {
			return err
		}
	}
	return self.picked.ListFiles(prefix, func(name string, byteCount int64) error {
		if _, held := self.nameFiles[name]; held {
			return nil
		}
		return visit(name, byteCount)
	})
}
