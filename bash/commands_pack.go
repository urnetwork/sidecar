package bash

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"unicode/utf8"
)

// Commands for packed files: gzip and its kin, tar, zip and unzip.
var packCommands = map[string]Command{
	"gzip":   gzipFiles,
	"gunzip": gunzipFiles,
	"zcat":   zcatFiles,
	"tar":    tarFiles,
	"zip":    zipFiles,
	"unzip":  unzipFiles,
}

func validUtf8(text []byte) bool {
	// the last character may be cut
	for back := 1; back < utf8.UTFMax && back <= len(text); back++ {
		if last := text[len(text)-back:]; utf8.RuneStart(last[0]) {
			if !utf8.FullRune(last) {
				text = text[:len(text)-back]
			}
			break
		}
	}
	return utf8.Valid(text)
}

// Holds what a packed file may become: a small one can hold a very large one.
type unpackLimit struct {
	reader io.Reader
	left   int64
}

func (self *unpackLimit) Read(data []byte) (int, error) {
	count, err := self.reader.Read(data)
	if self.left -= int64(count); self.left < 0 {
		return 0, errHoldLimit
	}
	return count, err
}

func (self *Call) unpacked(reader io.Reader) io.Reader {
	return &unpackLimit{reader: reader, left: self.Settings.UnpackByteCount}
}

// Makes the folders that an unpacked file is in, below a folder. None of them may be one of the links that the archive
// had, so that these lead nothing elsewhere.
func (self *Call) unpackTo(ctx context.Context, folder string, name string, links []*unzipLink) error {
	place := folder
	for part := range strings.SplitSeq(path.Dir(name), "/") {
		if part == "." {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		place = path.Join(place, part)
		if slices.ContainsFunc(links, func(link *unzipLink) bool { return self.Path(link.place) == place }) {
			return ErrNotDirectory
		}
		info, err := self.Files.Stat(ctx, place)
		if errors.Is(err, fs.ErrNotExist) {
			err = self.makeFolder(ctx, place)
		} else if err == nil && !info.IsDir() {
			err = pathError("open", place, ErrNotDirectory)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
