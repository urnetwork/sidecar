//go:build !ios_extension

// What a file in a message is, for the person who may save or open it (DESIGN-UI.md B12): its name made safe to save
// under, what its first bytes say it is, whether that disagrees with its name, and whether opening it can run code.
// Plain functions over values: a stranger chose the name, the type and the bytes, so each is taken for what it is
// worth, and nothing here opens anything.

package sidecar

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"strings"
	"unicode"
)

const (
	// The first bytes of a file its content is judged by: a zip's first names are in them.
	mailFileHeadByteCount = 4 * 1024
	// The longest name a file is saved under: a file system takes 255 bytes, and an app adds a number to a name taken.
	mailFileNameMaxByteCount = 200
	// The longest ending that counts as one: ".searchconnector-ms" is the longest known here.
	mailFileEndingMaxByteCount = 20
)

// The families of file a name and a content are compared by.
type mailFileFamily int

const (
	mailFileUnknown mailFileFamily = iota
	mailFileText
	mailFilePdf
	mailFileImage
	mailFileMedia
	mailFileOffice
	mailFileArchive
	// a page's own scripts run as it opens
	mailFilePage
	mailFileProgram
)

// The family each ending claims. An ending not here claims nothing.
var mailFileEndingFamily = func() map[string]mailFileFamily {
	endingFamily := map[string]mailFileFamily{}
	for family, endings := range map[mailFileFamily]string{
		mailFileText:    "txt text log md csv tsv json yaml yml ics ical vcf eml rtf tex srt xml",
		mailFilePdf:     "pdf",
		mailFileImage:   "png jpg jpeg jpe gif webp bmp tif tiff heic heif avif ico",
		mailFileMedia:   "mp3 m4a aac wav ogg oga opus flac mid midi mp4 m4v mov avi mkv webm mpg mpeg 3gp",
		mailFileOffice:  "doc docx dot dotx xls xlsx xlt xltx ppt pptx pps ppsx pot potx odt ods odp odg epub pages numbers key msg",
		mailFileArchive: "zip gz tgz tar rar 7z bz2 xz zst cab",
		mailFilePage:    "htm html xhtml xht shtml mht mhtml svg svgz hta",
		// programs, installers, scripts, shortcuts, disk images and documents with macros: what a system runs, or mounts and
		// then runs from
		mailFileProgram: "exe com scr pif cpl msi msix msp mst appx appxbundle bat cmd ps1 psm1 vbs vbe js jse mjs ws wsf wsc wsh " +
			"reg lnk url inf scf chm dll sys ocx jar jnlp apk apks xapk aab ipa app dmg pkg mpkg command tool workflow action " +
			"webloc terminal scpt applescript osx deb rpm run bin sh bash zsh csh fish py pyc pyw rb pl php desktop appimage " +
			"flatpak flatpakref snap iso img vhd vhdx wim docm dotm xlsm xltm xlam xll pptm potm ppsm ppam sldm mobileconfig " +
			// what Windows opens as a console, a connection, a folder of another computer or a query, each of which runs or fetches more
			"msc one onepkg rdp library-ms search-ms searchconnector-ms settingcontent-ms diagcab diagcfg diagpkg application appref-ms " +
			"theme themepack deskthemepack iqy slk vb ps1xml psd1 gadget xbap",
	} {
		for ending := range strings.FieldsSeq(endings) {
			endingFamily[ending] = family
		}
	}
	return endingFamily
}()

// The ending an unnamed file of a type is given.
var mailFileTypeEnding = map[string]string{
	"application/pdf": ".pdf", "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/webp": ".webp",
	"text/plain": ".txt", "text/html": ".html", "text/calendar": ".ics", "text/csv": ".csv", "message/rfc822": ".eml",
	"application/zip": ".zip",
}

// The type a file with each ending is sent as where its bytes do not say one (mailDraftFileType). A table of our own, so
// a file goes out alike from every device: a system's table differs from one computer to the next. An ending not here has
// no type of its own.
var mailFileEndingType = func() map[string]string {
	endingType := map[string]string{
		"txt": "text/plain", "text": "text/plain", "log": "text/plain", "md": "text/markdown", "csv": "text/csv", "tsv": "text/tab-separated-values",
		"json": "application/json", "yaml": "application/yaml", "yml": "application/yaml", "xml": "application/xml", "ics": "text/calendar",
		"ical": "text/calendar", "vcf": "text/vcard", "css": "text/css", "js": "text/javascript", "mjs": "text/javascript",
		"htm": "text/html", "html": "text/html", "xhtml": "application/xhtml+xml", "svg": "image/svg+xml",
		"rtf": "application/rtf", "pdf": "application/pdf", "epub": "application/epub+zip",
		"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "gif": "image/gif", "webp": "image/webp", "bmp": "image/bmp",
		"tif": "image/tiff", "tiff": "image/tiff", "heic": "image/heic", "heif": "image/heif", "avif": "image/avif",
		"mp3": "audio/mpeg", "m4a": "audio/mp4", "aac": "audio/aac", "wav": "audio/wav", "ogg": "audio/ogg", "oga": "audio/ogg",
		"opus": "audio/ogg", "flac": "audio/flac", "mid": "audio/midi", "midi": "audio/midi", "mp4": "video/mp4", "m4v": "video/mp4",
		"mov": "video/quicktime", "webm": "video/webm", "mpg": "video/mpeg", "mpeg": "video/mpeg", "3gp": "video/3gpp",
		"doc": "application/msword", "dot": "application/msword", "xls": "application/vnd.ms-excel", "ppt": "application/vnd.ms-powerpoint",
		"zip": "application/zip", "gz": "application/gzip", "tgz": "application/gzip", "tar": "application/x-tar", "7z": "application/x-7z-compressed",
		// a message in a message is no type a file's part may have
		"eml": "application/octet-stream", "msg": "application/vnd.ms-outlook",
	}
	for ending, kind := range map[string]string{
		"docx": "wordprocessingml.document", "dotx": "wordprocessingml.template", "xlsx": "spreadsheetml.sheet", "xltx": "spreadsheetml.template",
		"pptx": "presentationml.presentation", "ppsx": "presentationml.slideshow", "potx": "presentationml.template",
	} {
		endingType[ending] = "application/vnd.openxmlformats-officedocument." + kind
	}
	for ending, kind := range map[string]string{"odt": "text", "ods": "spreadsheet", "odp": "presentation", "odg": "graphics"} {
		endingType[ending] = "application/vnd.oasis.opendocument." + kind
	}
	return endingType
}()

// The names Windows keeps for devices, whatever ending follows.
var mailFileDeviceNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// name as a file may be saved under on any system: no folder, no character that is not seen or turns the direction of
// what follows, none a file system refuses, no leading or trailing dot, its ending kept where it is cut. mediaType names
// the ending of a file with no name.
func mailFileNameOf(name string, mediaType string) string {
	name = strings.ToValidUTF8(name, "")
	name = name[strings.LastIndexAny(name, `/\`)+1:]
	var builder strings.Builder
	space := false
	for _, character := range name {
		switch {
		case unicode.IsSpace(character):
			space = true
			continue
		case !unicode.IsPrint(character):
			// controls, and format characters: a mark that turns text around hides a name's real ending
			continue
		case strings.ContainsRune(`<>:"|?*`, character):
			character = '_'
		}
		if space && builder.Len() != 0 {
			builder.WriteByte(' ')
		}
		space = false
		builder.WriteRune(character)
	}
	name = strings.Trim(builder.String(), " .")
	if name == "" {
		return "file" + mailFileTypeEnding[mediaType]
	}
	stem, ending := name, ""
	if at := strings.LastIndexByte(name, '.'); 0 < at && len(name)-at <= mailFileEndingMaxByteCount {
		stem, ending = name[:at], name[at:]
	}
	if first, _, _ := strings.Cut(stem, "."); mailFileDeviceNames[strings.ToLower(strings.TrimSpace(first))] {
		stem = "_" + stem
	}
	// last, so that a name made safe is again itself
	if mailFileNameMaxByteCount < len(stem)+len(ending) {
		stem = strings.TrimRight(mailCutUtf8(stem, mailFileNameMaxByteCount-len(ending)), " .")
	}
	return stem + ending
}

// name's ending as the tables here have it, "" for none.
func mailFileEndingOf(name string) string {
	at := strings.LastIndexByte(name, '.')
	if at < 0 {
		return ""
	}
	return strings.ToLower(name[at+1:])
}

// The family name's ending claims.
func mailFileNameFamily(name string) mailFileFamily {
	return mailFileEndingFamily[mailFileEndingOf(name)]
}

// What head, a file's first bytes, says the file is: a media type, "" where the bytes say nothing sure.
func mailFileContentType(head []byte) string {
	starts := func(mark string) bool { return bytes.HasPrefix(head, []byte(mark)) }
	switch {
	case len(head) == 0:
		return ""
	case starts("MZ"):
		return "application/vnd.microsoft.portable-executable"
	case starts("\x7fELF"):
		return "application/x-executable"
	case starts("#!"):
		return "text/x-shellscript"
	case starts("dex\n"):
		return "application/vnd.android.dex"
	case starts("L\x00\x00\x00\x01\x14\x02\x00"):
		return "application/x-ms-shortcut"
	case starts("!<arch>\ndebian"):
		return "application/vnd.debian.binary-package"
	case starts("\xed\xab\xee\xdb"):
		return "application/x-rpm"
	case starts("xar!"):
		return "application/x-xar"
	case starts("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
		return "application/x-ole-storage"
	case starts("{\\rtf"):
		return "application/rtf"
	case starts("7z\xbc\xaf\x27\x1c"):
		return "application/x-7z-compressed"
	case starts("PK\x03\x04"):
		return mailFileZipType(head)
	}
	if 4 <= len(head) {
		switch binary.BigEndian.Uint32(head) {
		case 0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe:
			// a Mac's program, or a Java class
			return "application/x-mach-binary"
		}
	}
	if 12 <= len(head) && bytes.Equal(head[4:8], []byte("ftyp")) {
		switch string(head[8:12]) {
		case "heic", "heix", "hevc", "mif1", "msf1":
			return "image/heic"
		case "avif", "avis":
			return "image/avif"
		}
	}
	mediaType, _, _ := strings.Cut(http.DetectContentType(head), ";")
	switch mediaType {
	case "application/octet-stream":
		return ""
	case "text/xml", "text/plain":
		// a page that does not begin as one: after a comment or an XML declaration, or in letters of two bytes
		if letters := bytes.ToLower(bytes.ReplaceAll(head, []byte{0}, nil)); bytes.Contains(letters, []byte("<html")) || bytes.Contains(letters, []byte("<!doctype html")) {
			return "text/html"
		} else if bytes.Contains(letters, []byte("<svg")) {
			return "image/svg+xml"
		}
	}
	return mediaType
}

// What the first names in a zip's head say it is. A zip is a program where one of its first files is a program's own.
func mailFileZipType(head []byte) string {
	const headerByteCount = 30
	names := []string{}
	for at := 0; ; {
		found := bytes.Index(head[at:], []byte("PK\x03\x04"))
		if found < 0 || len(head) < at+found+headerByteCount {
			break
		}
		at += found
		nameByteCount := int(binary.LittleEndian.Uint16(head[at+26:]))
		at += headerByteCount
		if len(head) < at+nameByteCount {
			break
		}
		name := string(head[at : at+nameByteCount])
		at += nameByteCount
		names = append(names, name)
		if len(names) == 1 && name == "mimetype" {
			// an open document's or a book's own type stands right after its name, uncompressed
			end := at
			for end < len(head) && 0x20 < head[end] && head[end] < 0x7f {
				end += 1
			}
			kind := string(head[at:end])
			kind, _, _ = strings.Cut(kind, "PK")
			if strings.HasPrefix(kind, "application/vnd.oasis.opendocument") || kind == "application/epub+zip" {
				return kind
			}
		}
	}
	office := false
	for _, name := range names {
		switch {
		case name == "AndroidManifest.xml" || name == "classes.dex" || strings.HasPrefix(name, "META-INF/"):
			return "application/java-archive"
		case strings.HasSuffix(name, "vbaProject.bin"):
			return "application/vnd.ms-office.macro"
		case name == "[Content_Types].xml" || strings.HasPrefix(name, "word/") || strings.HasPrefix(name, "xl/") || strings.HasPrefix(name, "ppt/"):
			office = true
		}
	}
	if office {
		return "application/vnd.openxmlformats-officedocument"
	}
	return "application/zip"
}

// The family of a content's media type.
func mailFileContentFamily(contentType string) mailFileFamily {
	switch contentType {
	case "":
		return mailFileUnknown
	case "application/pdf":
		return mailFilePdf
	case "text/html", "image/svg+xml":
		return mailFilePage
	case "application/rtf":
		return mailFileText
	case "application/x-ole-storage", "application/vnd.openxmlformats-officedocument", "application/epub+zip":
		return mailFileOffice
	case "application/zip", "application/x-gzip", "application/x-rar-compressed", "application/x-7z-compressed":
		return mailFileArchive
	case "application/vnd.microsoft.portable-executable", "application/x-executable", "text/x-shellscript", "application/vnd.android.dex",
		"application/x-ms-shortcut", "application/vnd.debian.binary-package", "application/x-rpm", "application/x-xar",
		"application/x-mach-binary", "application/java-archive", "application/vnd.ms-office.macro":
		return mailFileProgram
	}
	switch {
	case strings.HasPrefix(contentType, "application/vnd.oasis.opendocument"):
		return mailFileOffice
	case strings.HasPrefix(contentType, "image/"):
		return mailFileImage
	case strings.HasPrefix(contentType, "audio/"), strings.HasPrefix(contentType, "video/"), contentType == "application/ogg":
		return mailFileMedia
	case strings.HasPrefix(contentType, "text/"):
		return mailFileText
	}
	return mailFileUnknown
}

// Whether a file whose name claims named can hold content of that family without saying something untrue.
func mailFileAgrees(named mailFileFamily, content mailFileFamily) bool {
	if named == mailFileUnknown || content == mailFileUnknown || named == content {
		return true
	}
	switch named {
	case mailFileProgram:
		// the name says the worst already: a script is text, and an app a zip
		return true
	case mailFilePage:
		return content == mailFileText
	case mailFileText:
		// a page's source under a text's name opens as text
		return content == mailFilePage
	case mailFileOffice:
		// a document this device's look into the zip did not place, and an old one saved as text or a page
		return content == mailFileArchive || content == mailFileText || content == mailFilePage
	case mailFileArchive:
		return content == mailFileOffice
	}
	return false
}

// Whether opening a file of that name and that content can run code. A page does wherever its name does not say it is
// text: a system opens a file whose name tells it nothing by its content.
func mailFileRuns(named mailFileFamily, content mailFileFamily) bool {
	return named == mailFileProgram || named == mailFilePage || content == mailFileProgram || content == mailFilePage && named != mailFileText
}

// What a file is, by its safe name and its first bytes: the type its content says, whether that is another than its name
// claims, and whether opening it can run code.
func mailFileJudge(name string, head []byte) (contentType string, disagrees bool, runs bool) {
	contentType = mailFileContentType(head)
	named, content := mailFileNameFamily(name), mailFileContentFamily(contentType)
	return contentType, !mailFileAgrees(named, content), mailFileRuns(named, content)
}

// Keeps the first mailFileHeadByteCount bytes written.
type mailFileHead struct {
	data []byte
}

// See io.Writer.
func (self *mailFileHead) Write(p []byte) (int, error) {
	if left := mailFileHeadByteCount - len(self.data); 0 < left {
		self.data = append(self.data, p[:min(left, len(p))]...)
	}
	return len(p), nil
}

// Counts what is written to out, and keeps its error apart from the reader's.
type mailFileWriter struct {
	out       io.Writer
	byteCount int64
	err       error
}

// See io.Writer.
func (self *mailFileWriter) Write(p []byte) (int, error) {
	n, err := self.out.Write(p)
	self.byteCount += int64(n)
	self.err = err
	return n, err
}
