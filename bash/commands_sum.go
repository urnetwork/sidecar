package bash

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Commands for the bytes of a file: sums, encodings and dumps.
var sumCommands = map[string]Command{
	"md5sum":    sums("md5"),
	"sha1sum":   sums("sha1"),
	"sha224sum": sums("sha224"),
	"sha256sum": sums("sha256"),
	"sha384sum": sums("sha384"),
	"sha512sum": sums("sha512"),
	"b2sum":     sums("blake2b"),
	"shasum":    shasum,
	"cksum":     cksum,
	"sum":       blockSum,
	"base64":    encodes("base64"),
	"base32":    encodes("base32"),
	"basenc":    encodes(""),
	"od":        octalDump,
	"xxd":       xxd,
	"hexdump":   hexdump,
	"hd":        hexdump,
	"strings":   visibleStrings,
	"file":      fileKinds,
}

func visibleStrings(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "an:t:fwo", number: "n", long: map[string]string{"all": "a", "bytes=": "n", "radix=": "t", "print-file-name": "f"}})
	if parsed == nil {
		return status
	}
	least, err := strconv.Atoi(parsed.value("n", "4"))
	if err != nil || least < 1 {
		return call.Fail("invalid minimum string length %s", parsed.value("n", ""))
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	return call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
		content, err := call.hold(reader)
		if err != nil {
			return err
		}
		from := 0
		for at := 0; at <= len(content); at++ {
			if at < len(content) && (content[at] == '\t' || 0x20 <= content[at] && content[at] < 0x7f) {
				continue
			}
			if least <= at-from {
				if parsed.has("f") {
					fmt.Fprintf(out, "%s: ", name)
				}
				if radix := parsed.value("t", ""); radix != "" {
					fmt.Fprintf(out, map[string]string{"d": "%7d ", "o": "%7o ", "x": "%7x "}[radix], from)
				}
				out.Write(content[from:at])
				out.WriteByte('\n')
			}
			from = at + 1
		}
		return nil
	})
}

func fileKinds(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "biLhNs", long: map[string]string{"brief": "b", "mime": "i", "mime-type": "type", "dereference": "L"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	width := 0
	for _, name := range parsed.operands {
		width = max(width, len(name))
	}
	for _, name := range parsed.operands {
		kind, mime := call.fileKind(ctx, name, parsed.has("L"))
		if parsed.has("i", "type") {
			kind = mime
			if parsed.has("type") {
				kind, _, _ = strings.Cut(mime, ";")
			}
		}
		if parsed.has("b") {
			call.print("%s\n", kind)
		} else {
			call.print("%-*s %s\n", width+1, name+":", kind)
		}
	}
	return 0
}

// What a file is, by its first bytes.
func (self *Call) fileKind(ctx context.Context, name string, follow bool) (kind string, mime string) {
	ask := self.Files.Lstat
	if follow {
		ask = self.Files.Stat
	}
	info, err := ask(ctx, self.Path(name))
	switch {
	case err != nil:
		text := fmt.Sprintf("cannot open `%s' (%s)", name, errorText(err))
		return text, text
	case info.IsDir():
		return "directory", "inode/directory; charset=binary"
	case !info.Mode().IsRegular() && info.Mode().Type() != 0:
		if target, err := self.Files.Readlink(ctx, self.Path(name)); err == nil {
			return "symbolic link to " + target, "inode/symlink; charset=binary"
		}
		return "character special", "inode/chardevice; charset=binary"
	case info.Size() == 0:
		return "empty", "inode/x-empty; charset=binary"
	}
	reader, err := self.openInput(ctx, name)
	if err != nil {
		return "cannot open", "cannot open"
	}
	defer reader.Close()
	head := make([]byte, self.Settings.CopyByteCount)
	count, _ := io.ReadFull(reader, head)
	head = head[:count]
	for _, one := range []struct{ mark, kind, mime string }{
		{"\x89PNG\r\n\x1a\n", "PNG image data", "image/png"}, {"\xff\xd8\xff", "JPEG image data", "image/jpeg"}, {"GIF8", "GIF image data", "image/gif"}, {"%PDF-", "PDF document", "application/pdf"},
		{"PK\x03\x04", "Zip archive data", "application/zip"}, {"\x1f\x8b", "gzip compressed data", "application/gzip"}, {"\x7fELF", "ELF", "application/x-executable"}, {"BZh", "bzip2 compressed data", "application/x-bzip2"},
		{"\xfd7zXZ\x00", "XZ compressed data", "application/x-xz"}, {"\x28\xb5\x2f\xfd", "Zstandard compressed data", "application/zstd"}, {"SQLite format 3\x00", "SQLite 3.x database", "application/vnd.sqlite3"},
		{"\x00asm", "WebAssembly (wasm) binary module", "application/wasm"}, {"\xcf\xfa\xed\xfe", "Mach-O 64-bit", "application/x-mach-binary"}, {"RIFF", "RIFF (little-endian) data", "application/octet-stream"},
	} {
		if bytes.HasPrefix(head, []byte(one.mark)) {
			return one.kind, one.mime + "; charset=binary"
		}
	}
	if 262 < len(head) && string(head[257:262]) == "ustar" {
		return "POSIX tar archive", "application/x-tar; charset=binary"
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return "data", "application/octet-stream; charset=binary"
	}
	charset, words := "us-ascii", "ASCII text"
	if bytes.ContainsFunc(head, func(c rune) bool { return 0x7f < c }) {
		charset, words = "utf-8", "Unicode text, UTF-8 text"
		if !validUtf8(head) {
			charset, words = "iso-8859-1", "ISO-8859 text"
		}
	}
	text, mime := string(head), "text/plain"
	first, _, _ := strings.Cut(text, "\n")
	switch {
	case strings.HasPrefix(first, "#!"):
		program := strings.Fields(strings.TrimPrefix(first, "#!") + " sh")
		words = baseName(program[0]) + " script, " + words + " executable"
		if strings.HasSuffix(program[0], "sh") {
			mime = "text/x-shellscript"
		}
	case strings.HasPrefix(strings.TrimSpace(text), "{") || strings.HasPrefix(strings.TrimSpace(text), "["):
		if count < len(head) || validJson(head) {
			words, mime = "JSON text data", "application/json"
		}
	case strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), "<!doctype html") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), "<html"):
		words, mime = "HTML document, "+words, "text/html"
	}
	if strings.Contains(text, "\r\n") {
		words += ", with CRLF line terminators"
	} else if !strings.Contains(text, "\n") && words != "JSON text data" {
		words += ", with no line terminators"
	}
	return words, mime + "; charset=" + charset
}
