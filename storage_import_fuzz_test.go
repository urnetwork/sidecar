//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Storage import decoders (§22.6). The source is an in-memory export, with
// no destination writer and no ability to open paths outside the fixture.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
)

// A read-only export. Fail any attempt to write during verification.
type storageImportFuzzFolder struct {
	t     *testing.T
	files map[string][]byte
}

// Open only a named member of this export.
func (self *storageImportFuzzFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	data, ok := self.files[name]
	if !ok {
		return nil, 0, fs.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(data)), int64(len(data)), nil
}

// A missing or malformed object cannot create a destination.
func (self *storageImportFuzzFolder) CreateFile(name string) (StorageFolderWriter, error) {
	self.t.Fatal("import wrote while checking the export")
	return nil, fs.ErrPermission
}

// Enumerate only the synthetic export.
func (self *storageImportFuzzFolder) ListFiles(prefix string, visit func(string, int64) error) error {
	for name, data := range self.files {
		if strings.HasPrefix(name, prefix) {
			if err := visit(name, int64(len(data))); err != nil {
				return err
			}
		}
	}
	return nil
}

// Start at a real format-one envelope and list. Even a well-formed manifest
// must fail verification against another network or absent object bodies.
func FuzzStorageImportManifest(f *testing.F) {
	data, err := os.ReadFile(storageManifestVectorsPath)
	if err != nil {
		f.Fatal(err)
	}
	var v storageManifestVectors
	if err := json.Unmarshal(data, &v); err != nil {
		f.Fatal(err)
	}
	seed, err := hex.DecodeString(v.SignedManifest)
	if err != nil || len(seed) == 0 {
		f.Fatal("empty or invalid manifest vector")
	}
	network, export, ok := ParseStorageExportDirectoryName(v.DirectoryName)
	if !ok {
		f.Fatal("invalid export directory vector")
	}
	list := []byte(strings.Join(v.Lines, ""))
	settings := DefaultStorageExportSettings()
	f.Add(seed)
	f.Add(seed[:len(seed)/2])
	f.Add([]byte{})
	f.Add(make([]byte, settings.ManifestMaxByteCount+1))
	f.Fuzz(func(t *testing.T, signed []byte) {
		source := &storageImportFuzzFolder{t: t, files: map[string][]byte{
			v.DirectoryName + "/" + StorageExportManifestName: signed,
			v.DirectoryName + "/" + StorageExportListName:     list,
		}}
		reader, err := OpenStorageExportReadOnly(source, v.DirectoryName, settings)
		if err != nil {
			if reader != nil || !errors.Is(err, ErrStorageExportInvalid) || bytes.Equal(seed, signed) {
				t.Fatal("incorrect manifest refusal")
			}
			return
		}
		defer reader.Close()
		manifest := reader.Manifest()
		if len(signed) > settings.ManifestMaxByteCount || !bytes.Equal(manifest.GetNetworkId(), network[:]) || !bytes.Equal(manifest.GetExportId(), export[:]) {
			t.Fatal("accepted an oversized or misplaced manifest")
		}
		if bytes.Equal(seed, signed) {
			count := 0
			err := reader.Objects(t.Context(), func(*StorageObject) error { count++; return nil })
			if err != nil || count == 0 || count != len(v.Lines) {
				t.Fatal("the frozen object list did not match its manifest")
			}
		}
		foreign := network
		foreign[0] ^= 1
		for _, id := range []Id{foreign, network} {
			checked, err := VerifyStorageExport(t.Context(), source, v.DirectoryName, &StorageExportCheck{NetworkId: id}, settings)
			if checked != nil || !errors.Is(err, ErrStorageExportInvalid) {
				t.Fatal("an export without its objects or for another network was not refused")
			}
		}
	})
}

// Exercise the list spelling and the body reader separately. Reading to
// completion must enforce both byte count and digest, including empty files.
func FuzzStorageImportObject(f *testing.F) {
	const key = "repo/33333333333333333333333333333333"
	for _, data := range [][]byte{{}, []byte("fixture")} {
		sum := sha256.Sum256(data)
		row, err := StorageExportListLine(&StorageObject{Key: key, ByteCount: int64(len(data)), Sha256: sum[:]})
		if err != nil {
			f.Fatal(err)
		}
		line := strings.TrimSuffix(row, "\n")
		f.Add(line, data)
		f.Add(line, append(bytes.Clone(data), 0))
		if len(data) > 0 {
			f.Add(line, bytes.Repeat([]byte{1}, len(data)))
		}
	}
	f.Add("../invalid -1 00", []byte{})
	settings := DefaultStorageExportSettings()
	f.Add(strings.Repeat("x", settings.LineMaxByteCount), []byte{})
	f.Fuzz(func(t *testing.T, line string, body []byte) {
		if len(line) >= settings.LineMaxByteCount && !strings.ContainsRune(line, '\n') {
			list := NewStorageExportListReader(strings.NewReader(line[:settings.LineMaxByteCount]), settings)
			if _, err := list.Next(); !errors.Is(err, ErrStorageExportInvalid) {
				t.Fatal("accepted an oversized list line")
			}
			return
		}
		object, err := ParseStorageExportListLine(line)
		if err != nil {
			if object != nil || !errors.Is(err, ErrStorageExportInvalid) {
				t.Fatal("incorrect object refusal")
			}
			return
		}
		encoded, err := StorageExportListLine(object)
		if err != nil || encoded != line+"\n" {
			t.Fatal("accepted a noncanonical list line")
		}
		const directory = "export"
		name, err := storageExportObjectName(directory, object.Key)
		if err != nil {
			return
		}
		if key, ok := storageExportObjectKey(directory, name); !ok || key != object.Key {
			t.Fatal("object did not round trip through its file name")
		}
		source := &storageImportFuzzFolder{t: t, files: map[string][]byte{name: body}}
		reader := &StorageExportReader{folder: source, directory: directory, settings: settings}
		stream, err := reader.Open(t.Context(), object)
		if err == nil {
			_, err = io.Copy(io.Discard, stream)
			stream.Close()
		}
		sum := sha256.Sum256(body)
		match := object.ByteCount == int64(len(body)) && bytes.Equal(object.Sha256, sum[:])
		if (err == nil) != match || err != nil && !errors.Is(err, ErrStorageExportInvalid) {
			t.Fatal("body verification disagreed with the list")
		}
	})
}
