//go:build !ios_extension && !sidecar_http && !js

// An import's snapshot (§43.7): the changed files of its container, which is the upper layer of the container's root,
// as a tar under zstd. The enclave's daemon packs and unpacks it outside the container, while no container runs over it,
// and takes the layer as it is on the disk: owners, modes, links between files, what the layer hides of the image, and
// the file capabilities a setup gave. A socket, a pipe or a device has nothing to keep and is left out.
//
// The archive is unpacked only after its SHA-256 matched the signed record's (ProgramImportRoom), and even so nothing in
// it can reach outside the layer.
package sidecar

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
)

// The bounds of a snapshot.
type ProgramImportLayerSettings struct {
	// The most a packed snapshot holds (§43.7). An import past it is refused. Zero refuses every snapshot.
	PackedMaxByteCount int64
	// The most files one holds, and the most bytes they come to unpacked.
	EntryMaxCount        int
	UnpackedMaxByteCount int64
	// The zstd window one unpacks with at most.
	WindowMaxByteCount uint64
}

// The design's 2 GiB, and bounds on what it unpacks to that a toolchain stays far below.
func DefaultProgramImportLayerSettings() *ProgramImportLayerSettings {
	return &ProgramImportLayerSettings{PackedMaxByteCount: 2 << 30, EntryMaxCount: 2_000_000, UnpackedMaxByteCount: 32 << 30, WindowMaxByteCount: 64 << 20}
}

// What the disk says of a file beyond fs.FileInfo.
type programImportLayerStat struct {
	uid, gid int
	// Whether the file only hides the image's file of its name.
	whiteout bool
	// The file's identity where more than one name holds it, zero otherwise.
	device, inode uint64
}

// Where a record of an extended attribute stands in a tar, as GNU tar and star write it.
const programImportLayerXattrPrefix = "SCHILY.xattr."

// Counts and refuses what passes the bound.
type programImportLayerWriter struct {
	out   io.Writer
	count int64
	limit int64
}

func (self *programImportLayerWriter) Write(p []byte) (int, error) {
	if self.limit-self.count < int64(len(p)) {
		return 0, ErrProgramImportSnapshotSize
	}
	n, err := self.out.Write(p)
	self.count += int64(n)
	return n, err
}

// Writes what a snapshot is read to and knows its digest.
type programImportDigest struct {
	programImportLayerWriter
	hash hash.Hash
}

func newProgramImportDigest(out io.Writer, limit int64) *programImportDigest {
	digest := &programImportDigest{hash: sha256.New()}
	digest.programImportLayerWriter = programImportLayerWriter{out: io.MultiWriter(out, digest.hash), limit: limit}
	return digest
}

func (self *programImportDigest) sum() ProgramSha256 { return ProgramSha256(self.hash.Sum(nil)) }

// Packs layer to out and answers the archive's SHA-256 and size. Of the folders in transient only the folder is packed.
func packProgramImportLayer(ctx context.Context, layer *os.Root, transient []string, settings *ProgramImportLayerSettings, out io.Writer) (ProgramSha256, int64, error) {
	packed := newProgramImportDigest(out, settings.PackedMaxByteCount)
	encoder, err := zstd.NewWriter(packed)
	if err != nil {
		return ProgramSha256{}, 0, err
	}
	archive := tar.NewWriter(encoder)
	entries := 0
	linked := map[[2]uint64]string{}
	err = fs.WalkDir(layer.FS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entries++; settings.EntryMaxCount < entries {
			return ErrProgramImportSnapshotSize
		}
		info, err := layer.Lstat(name)
		if err != nil {
			return err
		}
		if slices.Contains(transient, path.Dir(name)) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		return packProgramImportEntry(layer, archive, name, info, linked)
	})
	if err != nil {
		encoder.Close()
		return ProgramSha256{}, 0, err
	}
	if err := errors.Join(archive.Close(), encoder.Close()); err != nil {
		return ProgramSha256{}, 0, err
	}
	return packed.sum(), packed.count, ctx.Err()
}

// Writes one file of the layer. linked has the first name of each file that has several.
func packProgramImportEntry(layer *os.Root, archive *tar.Writer, name string, info fs.FileInfo, linked map[[2]uint64]string) error {
	stat, err := programImportLayerStatOf(info)
	if err != nil {
		return err
	}
	mode := info.Mode()
	header := &tar.Header{
		Name: name, Mode: int64(mode.Perm()), Uid: stat.uid, Gid: stat.gid, ModTime: info.ModTime().Truncate(time.Second), Format: tar.FormatPAX,
	}
	for bit, value := range map[fs.FileMode]int64{fs.ModeSetuid: 0o4000, fs.ModeSetgid: 0o2000, fs.ModeSticky: 0o1000} {
		if mode&bit != 0 {
			header.Mode |= value
		}
	}
	switch {
	case stat.whiteout:
		header.Typeflag = tar.TypeChar
		return archive.WriteHeader(header)
	case mode.IsDir():
		header.Typeflag, header.Name = tar.TypeDir, name+"/"
		if header.PAXRecords, err = programImportLayerXattrs(layer, name); err != nil {
			return err
		}
		return archive.WriteHeader(header)
	case mode&fs.ModeSymlink != 0:
		header.Typeflag = tar.TypeSymlink
		if header.Linkname, err = layer.Readlink(name); err != nil {
			return err
		}
		return archive.WriteHeader(header)
	case !mode.IsRegular():
		return nil
	}
	if stat.inode != 0 {
		key := [2]uint64{stat.device, stat.inode}
		if first := linked[key]; first != "" {
			header.Typeflag, header.Linkname = tar.TypeLink, first
			return archive.WriteHeader(header)
		}
		linked[key] = name
	}
	header.Typeflag, header.Size = tar.TypeReg, info.Size()
	if header.PAXRecords, err = programImportLayerXattrs(layer, name); err != nil {
		return err
	}
	file, err := layer.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := archive.WriteHeader(header); err != nil {
		return err
	}
	_, err = io.CopyN(archive, file, info.Size())
	return err
}

// Unpacks an archive packProgramImportLayer made into an empty layer.
func unpackProgramImportLayer(ctx context.Context, in io.Reader, settings *ProgramImportLayerSettings, layer *os.Root) error {
	decoder, err := zstd.NewReader(in, zstd.WithDecoderMaxWindow(settings.WindowMaxByteCount))
	if err != nil {
		return err
	}
	defer decoder.Close()
	archive := tar.NewReader(decoder)
	entries, left := 0, settings.UnpackedMaxByteCount
	// A folder's times and mode are set once everything in it is there.
	folders := []*tar.Header{}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return ErrProgramImportSnapshot
		}
		if entries++; settings.EntryMaxCount < entries || header.Size < 0 || left < header.Size {
			return ErrProgramImportSnapshotSize
		}
		left -= header.Size
		name := path.Clean(header.Name)
		if !fs.ValidPath(name) {
			return ErrProgramImportSnapshot
		}
		if header.Typeflag == tar.TypeDir {
			if name != "." {
				if err := layer.Mkdir(name, 0o700); err != nil {
					return err
				}
			}
			folders = append(folders, header)
			continue
		}
		if err := unpackProgramImportEntry(layer, archive, name, header); err != nil {
			return err
		}
	}
	for i := len(folders) - 1; 0 <= i; i-- {
		if err := settleProgramImportEntry(layer, path.Clean(folders[i].Name), folders[i]); err != nil {
			return err
		}
	}
	return nil
}

// Makes one entry that is no folder.
func unpackProgramImportEntry(layer *os.Root, archive *tar.Reader, name string, header *tar.Header) error {
	switch header.Typeflag {
	case tar.TypeReg:
		file, err := layer.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(file, archive)
		if err := errors.Join(err, file.Close()); err != nil {
			return err
		}
		return settleProgramImportEntry(layer, name, header)
	case tar.TypeSymlink:
		if err := layer.Symlink(header.Linkname, name); err != nil {
			return err
		}
		return programImportLayerChown(layer, name, header.Uid, header.Gid)
	case tar.TypeLink:
		// an earlier file of the same archive
		return layer.Link(path.Clean(header.Linkname), name)
	case tar.TypeChar:
		if header.Devmajor != 0 || header.Devminor != 0 {
			return ErrProgramImportSnapshot
		}
		return programImportLayerWhiteout(layer, name)
	}
	return ErrProgramImportSnapshot
}

// Gives a file or folder its owner, attributes, mode and time, in that order, since each may clear the next.
func settleProgramImportEntry(layer *os.Root, name string, header *tar.Header) error {
	if err := programImportLayerChown(layer, name, header.Uid, header.Gid); err != nil {
		return err
	}
	for record, value := range header.PAXRecords {
		if attribute, ok := strings.CutPrefix(record, programImportLayerXattrPrefix); ok {
			if err := programImportLayerSetXattr(layer, name, attribute, value); err != nil {
				return err
			}
		}
	}
	mode := fs.FileMode(header.Mode & 0o777)
	for bit, value := range map[fs.FileMode]int64{fs.ModeSetuid: 0o4000, fs.ModeSetgid: 0o2000, fs.ModeSticky: 0o1000} {
		if header.Mode&value != 0 {
			mode |= bit
		}
	}
	if err := layer.Chmod(name, mode); err != nil {
		return err
	}
	return layer.Chtimes(name, header.ModTime, header.ModTime)
}
