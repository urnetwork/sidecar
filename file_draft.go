//go:build !ios_extension && !sidecar_http

// Editor checkpoints are sealed in the person's vault. A thread names a
// checkpoint but never carries any of its text or authorizes a file read.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A draft can be replaced by the device that still holds its latest
// version. A stale or malformed draft cannot initialize a session.
var ErrFileDraftChanged = errors.New("the draft changed or is unavailable")

// The format-1 object at drafts/<id>. Byte slices are JSON base64.
type fileDraftBody struct {
	Format        uint32             `json:"format"`
	Id            string             `json:"id"`
	File          *protocol.FileLink `json:"file"`
	Path          string             `json:"path"`
	Base          []byte             `json:"base"`
	Edited        []byte             `json:"edited"`
	Waiting       bool               `json:"waiting"`
	DroppedMillis int64              `json:"dropped_ms"`
}

// The object as encoding/json writes it, its texts encoded as they are read: a whole copy would take three times a file
// at the editor's bound, which a browser's Worker (DESIGN §18.4) has no room for beside the texts. An absent text is
// null, as there, which fileDraftDecode refuses. The source reads the body's texts, which nobody changes in place.
func (self *fileDraftBody) source() (BlobSource, error) {
	head, err := json.Marshal(struct {
		Format uint32             `json:"format"`
		Id     string             `json:"id"`
		File   *protocol.FileLink `json:"file"`
		Path   string             `json:"path"`
	}{Format: self.Format, Id: self.Id, File: self.File, Path: self.Path})
	if err != nil {
		return nil, err
	}
	sources := []BlobSource{BlobOf(head[:len(head)-1])}
	for _, field := range []struct {
		name string
		text []byte
	}{{name: "base", text: self.Base}, {name: "edited", text: self.Edited}} {
		if field.text == nil {
			sources = append(sources, BlobOf([]byte(`,"`+field.name+`":null`)))
			continue
		}
		sources = append(sources, BlobOf([]byte(`,"`+field.name+`":"`)), fileDraftText(field.text), BlobOf([]byte(`"`)))
	}
	tail := fmt.Sprintf(`,"waiting":%t,"dropped_ms":%d}`, self.Waiting, self.DroppedMillis)
	return BlobConcat(append(sources, BlobOf([]byte(tail)))...), nil
}

// A text's bytes as the base64 encoding/json writes, encoded where they are read.
type fileDraftText []byte

// The encoding's size.
func (self fileDraftText) Size() int64 {
	return int64(base64.StdEncoding.EncodedLen(len(self)))
}

// Encodes the groups of three bytes that p's place in the encoding falls in.
func (self fileDraftText) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errBlobOffset
	}
	read := 0
	for read < len(p) && off+int64(read) < self.Size() {
		at := off + int64(read)
		text := self[at/4*3:]
		if whole := (len(p) - read) / 4 * 3; at%4 == 0 && 0 < whole {
			text = text[:min(whole, len(text))]
			base64.StdEncoding.Encode(p[read:], text)
			read += base64.StdEncoding.EncodedLen(len(text))
			continue
		}
		var group [4]byte
		base64.StdEncoding.Encode(group[:], text[:min(3, len(text))])
		read += copy(p[read:], group[at%4:])
	}
	if read < len(p) {
		return read, io.EOF
	}
	return read, nil
}

// An empty text where there is none, sharing the bytes of any other.
func fileDraftPresent(text []byte) []byte {
	if text == nil {
		return []byte{}
	}
	return text
}

// Compare the file identity and its version independently. An in-place
// change has a new digest and a concurrent replacement a different id.
func fileVersionToken(link *protocol.FileLink) string {
	if link == nil || len(link.Sha256) != sha256.Size {
		return ""
	}
	return hex.EncodeToString(link.FileId) + "/" + strconv.FormatUint(link.Version, 10) + "/" + hex.EncodeToString(link.Sha256)
}

// Bind the object to both the expected thread and the freshly authorized
// target. Never re-resolve a target chosen by the stored object.
func fileDraftDecode(data []byte, id Id, expected *protocol.FileLink, name string, settings *FileEditorSettings, now time.Time) (*fileDraftBody, error) {
	var body fileDraftBody
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF ||
		id == (Id{}) || body.Format != 1 || body.Id != hex.EncodeToString(id[:]) || name == "" || body.Path != name ||
		body.Base == nil || body.Edited == nil || len(body.Base) > settings.EditByteCount || len(body.Edited) > settings.EditByteCount ||
		body.DroppedMillis < 0 || body.Waiting && body.DroppedMillis != 0 {
		return nil, ErrFileDraftChanged
	}
	if body.DroppedMillis != 0 {
		dropped := time.UnixMilli(body.DroppedMillis)
		if dropped.After(now) || !now.Before(dropped.Add(settings.RestoreDuration)) {
			return nil, ErrFileDraftChanged
		}
	}
	identity, ok := fileLinkIdentity(expected)
	stored, valid := fileLinkIdentity(body.File)
	if !ok || !valid || identity != stored || stored.id == (Id{}) || body.File.Kind != 7 || body.File.Who != 1 || body.File.Path != expected.Path ||
		fileEditorDecode(body.Base, settings).reason != "" || fileEditorDecode(body.Edited, settings).reason != "" {
		return nil, ErrFileDraftChanged
	}
	sum := sha256.Sum256(body.Base)
	if !bytes.Equal(body.File.Sha256, sum[:]) {
		return nil, ErrFileDraftChanged
	}
	return &body, nil
}

// A storage adapter resolves the vault anew on each access. No agent or
// session may choose a vault, thread or path on the person's behalf.
type fileDraftVault interface {
	load(ctx context.Context, id Id) ([]byte, uint64, error)
	// a nil data removes the draft
	replace(ctx context.Context, id Id, version uint64, data BlobSource) (uint64, error)
	file(ctx context.Context, id Id, name string) error
	close(ctx context.Context, id Id, dropped bool) error
}

// Only the editor session writing this checkpoint mutates these fields.
type fileDraftCheckpoint struct {
	id      Id
	version uint64
	vault   fileDraftVault
	clock   Clock
	body    *fileDraftBody
	filed   bool
}

// Fresh checkpoints cannot replace a draft started on another device.
// An empty edit is distinct from an absent byte field. The body holds the caller's two texts, which nobody changes in
// place.
func (self *fileDraftCheckpoint) write(ctx context.Context, base *fileEditorVersion, link *protocol.FileLink, edit []byte, waiting bool) error {
	if self.id == (Id{}) {
		self.id = newFileIdentity()
	}
	if self.vault == nil || base == nil || base.token == "" || fileVersionToken(link) != base.token || strings.TrimSpace(base.path) == "" {
		return ErrFileDraftChanged
	}
	sum := sha256.Sum256(base.data)
	if !bytes.Equal(sum[:], link.Sha256) {
		return ErrFileVersionChanged
	}
	body := &fileDraftBody{Format: 1, Id: hex.EncodeToString(self.id[:]), File: link, Path: base.path, Base: fileDraftPresent(base.data), Edited: fileDraftPresent(edit), Waiting: waiting}
	if err := self.replace(ctx, body); err != nil {
		return err
	}
	if !self.filed {
		if err := self.vault.file(ctx, self.id, base.path); err != nil {
			return err
		}
		self.filed = true
	}
	return nil
}

// Publish the new version only after the compare-and-swap committed.
func (self *fileDraftCheckpoint) replace(ctx context.Context, body *fileDraftBody) error {
	var data BlobSource
	if body != nil {
		var err error
		data, err = body.source()
		if err != nil {
			return err
		}
	}
	version, err := self.vault.replace(ctx, self.id, self.version, data)
	if err != nil {
		return err
	}
	if version <= self.version {
		return ErrFileDraftChanged
	}
	self.version, self.body = version, body
	return nil
}

// A drop keeps the bytes for the recovery window. A save removes the
// separate checkpoint, leaving the committed file as the live version.
func (self *fileDraftCheckpoint) finish(ctx context.Context, dropped bool) error {
	if self.id == (Id{}) {
		return nil
	}
	if self.body != nil {
		var next *fileDraftBody
		if dropped {
			body := *self.body
			body.Waiting = false
			body.DroppedMillis = self.clock.Now().UnixMilli()
			next = &body
		}
		if err := self.replace(ctx, next); err != nil {
			return err
		}
	}
	if self.filed {
		if err := self.vault.close(ctx, self.id, dropped); err != nil {
			return err
		}
	}
	self.id, self.version, self.filed, self.body = Id{}, 0, false, nil
	return nil
}

// A dropped draft is live again with its edit as it was, and its thread is open.
func (self *fileDraftCheckpoint) reopen(ctx context.Context, name string) error {
	if self.body.DroppedMillis != 0 {
		kept := *self.body
		kept.DroppedMillis = 0
		if err := self.replace(ctx, &kept); err != nil {
			return err
		}
	}
	return self.vault.file(ctx, self.id, name)
}

// A loaded draft is still based on the opened version. The first save
// compares it with the current file and may require a merge or a choice.
func (self *fileDraftCheckpoint) resume(ctx context.Context, id Id, expected *protocol.FileLink, name string, settings *FileEditorSettings, restore bool) (*fileEditorVersion, []byte, bool, error) {
	data, version, err := self.vault.load(ctx, id)
	if err != nil {
		return nil, nil, false, err
	}
	body, err := fileDraftDecode(data, id, expected, name, settings, self.clock.Now())
	if err != nil || version == 0 || (body.DroppedMillis != 0) != restore {
		return nil, nil, false, ErrFileDraftChanged
	}
	self.id, self.version, self.body, self.filed = id, version, body, true
	if restore {
		if err := self.reopen(ctx, name); err != nil {
			return nil, nil, false, err
		}
	}
	return &fileEditorVersion{path: name, token: fileVersionToken(body.File), link: body.File, data: slices.Clone(body.Base)}, slices.Clone(body.Edited), body.Waiting, nil
}

// Look at the pending flag before issuing a target read. The complete
// validation and id checks still run immediately before a retry.
func fileDraftWaiting(data []byte) bool {
	var marker struct {
		Waiting bool `json:"waiting"`
	}
	return json.Unmarshal(data, &marker) == nil && marker.Waiting
}
