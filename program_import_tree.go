//go:build !ios_extension && !sidecar_http

// One bounded, data-only tree reader for preview, sharing and enclave setup (§43.5).
// Checkout names, archive order, timestamps and compression do not identify a pack.

package sidecar

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// Reader failures do not echo paths or bytes chosen by the source.
var ErrProgramImportTree = errors.New("invalid import tree")

// A regular file. The reader never extracts names into the device's file system.
type importFile struct {
	executable bool
	data       []byte
}

// An owned archive, with no directory entries in its digest.
type importTree map[string]importFile

// The canonical, sorted leaf format (QD-1950).
type importLeaf struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Sha256 string `json:"sha256"`
}

// Computes exactly the same digest on the sender, receiver and setup enclave.
func (self importTree) digest() (ProgramSha256, error) {
	if len(self) == 0 {
		return ProgramSha256{}, ErrProgramImportTree
	}
	leaves := make([]importLeaf, 0, len(self))
	for _, name := range slices.Sorted(maps.Keys(self)) {
		entry := self[name]
		hash := sha256.Sum256(entry.data)
		mode := "100644"
		if entry.executable {
			mode = "100755"
		}
		leaves = append(leaves, importLeaf{Path: name, Mode: mode, Sha256: hex.EncodeToString(hash[:])})
	}
	canonical, err := programCanonicalJson(leaves)
	if err != nil {
		return ProgramSha256{}, ErrProgramImportTree
	}
	return sha256.Sum256(canonical), nil
}

// Paths implicitly created by descendants participate in alias checks too.
type importPath struct {
	name      string
	directory bool
	explicit  bool
}

// Per-archive state. A git host's checkout wrapper is removed only when the caller
// supplies the wrapper explicitly, never inferred from an archive's first member.
type importTreeReader struct {
	settings  *ProgramSettings
	root      string
	tree      importTree
	seen      map[string]importPath
	remaining int64
	entries   int
}

// Refuses a different spelling, a file as an ancestor, and collision on a case-folding volume.
func (self *importTreeReader) add(name string, directory, executable bool, size int64, reader io.Reader) error {
	self.entries++
	if self.entries > self.settings.EntryMaxCount || size < 0 || size > self.remaining || directory && size != 0 || len(name) > self.settings.NameMaxByteCount {
		return ErrProgramImportTree
	}
	if directory {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "." || !fs.ValidPath(name) || !utf8.ValidString(name) || !norm.NFC.IsNormalString(name) || strings.ContainsAny(name, "\\:") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return ErrProgramImportTree
	}
	if self.root != "" && !(directory && name == self.root) && !strings.HasPrefix(name, self.root+"/") {
		return ErrProgramImportTree
	}
	folded := cases.Fold()
	prefix := ""
	for part := range strings.SplitSeq(name, "/") {
		if part != strings.TrimRight(part, ". ") || strings.EqualFold(part, ".git") {
			return ErrProgramImportTree
		}
		if prefix != "" {
			prefix += "/"
		}
		prefix += part
		key := folded.String(prefix)
		node := importPath{name: prefix, directory: directory || prefix != name, explicit: prefix == name}
		if old, ok := self.seen[key]; ok {
			if old.name != node.name || old.directory != node.directory || old.explicit && node.explicit {
				return ErrProgramImportTree
			}
			node.explicit = node.explicit || old.explicit
		}
		self.seen[key] = node
	}
	if directory {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(reader, size+1))
	if err != nil || int64(len(data)) != size {
		return ErrProgramImportTree
	}
	self.remaining -= size
	if self.root != "" {
		name = strings.TrimPrefix(name, self.root+"/")
	}
	self.tree[name] = importFile{executable: executable, data: data}
	return nil
}

// Applies the same compressed, inflated, member and path bounds as an ordinary program file.
func (self *ProgramSettings) readImportTree(data []byte, root string) (importTree, error) {
	if int64(len(data)) > self.CompressedMaxByteCount || root != "" && (!fs.ValidPath(root) || root == "." || strings.Contains(root, "/")) {
		return nil, ErrProgramImportTree
	}
	reader := &importTreeReader{settings: self, root: root, tree: importTree{}, seen: map[string]importPath{}, remaining: self.ExpandedMaxByteCount}
	var err error
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		err = reader.readZip(data)
	} else {
		err = reader.readTar(data)
	}
	if err != nil || len(reader.tree) == 0 {
		return nil, ErrProgramImportTree
	}
	return reader.tree, nil
}

// Only regular members with known, bounded sizes and a verified stream are admitted.
func (self *importTreeReader) readZip(data []byte) error {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil || len(archive.File) > self.settings.EntryMaxCount {
		return ErrProgramImportTree
	}
	for _, entry := range archive.File {
		mode := entry.Mode()
		if entry.NonUTF8 || !mode.IsRegular() && mode.Type() != fs.ModeDir || mode.IsDir() != strings.HasSuffix(entry.Name, "/") || entry.UncompressedSize64 > uint64(self.remaining) {
			return ErrProgramImportTree
		}
		reader, err := entry.Open()
		if err != nil {
			return ErrProgramImportTree
		}
		err = self.add(entry.Name, mode.IsDir(), mode&0111 != 0, int64(entry.UncompressedSize64), reader)
		if reader.Close() != nil || err != nil {
			return ErrProgramImportTree
		}
	}
	return nil
}

// Whether header is the one git archive writes ahead of the files, which every git host's tarball starts with: a
// comment naming the commit. A global record of any other kind would rename or resize what follows for some readers.
func importGitHeader(header *tar.Header) bool {
	comment, ok := header.PAXRecords["comment"]
	return ok && len(header.PAXRecords) == 1 && importCommit(comment)
}

// Uses the program archive's POSIX type, sparse-file, checksum and trailing-byte checks.
func (self *importTreeReader) readTar(data []byte) error {
	inflated, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return ErrProgramImportTree
	}
	defer inflated.Close()
	stream := &agentxTarStream{limit: &agentxByteLimit{reader: inflated, remaining: self.settings.ExpandedMaxByteCount, refusal: "expanded archive bytes"}}
	reader := tar.NewReader(stream)
	var padding int64
	noted := false
	for {
		header, err := stream.next(reader, padding)
		if err == io.EOF {
			return stream.finish()
		}
		if err == nil && header.Typeflag == tar.TypeXGlobalHeader && importGitHeader(header) && len(self.seen) == 0 && !noted {
			// its own padding is skipped with it, so nothing is owed before the next header
			noted, padding = true, 0
			continue
		}
		if err != nil || agentxCheckHeader(header) != nil {
			return ErrProgramImportTree
		}
		if err := self.add(header.Name, header.Typeflag == tar.TypeDir, header.Mode&0111 != 0, header.Size, reader); err != nil {
			return err
		}
		padding = (agentxTarBlockSize - header.Size%agentxTarBlockSize) % agentxTarBlockSize
	}
}
