//go:build !ios_extension

// What a file in a message is, for the person who may save or open it (DESIGN-UI.md B12): its name made safe to save
// under, what its first bytes say it is, whether that disagrees with its name, and whether opening it can run code.
// Plain functions over values: a stranger chose the name, the type and the bytes, so each is taken for what it is
// worth, and nothing here opens anything.

package sidecar

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"strings"
	"unicode"
)

const (
	// The first bytes of a file its content is judged by: a zip's first names are in them.
	mailFileHeadByteCount = 4 * 1024
	// The longest name a file is saved under: a file system takes 255 bytes, and an app adds a number to a name taken.
	mailFileNameMaxByteCount = 200
	// The longest ending that counts as one.
	mailFileEndingMaxByteCount = 16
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
			"flatpak flatpakref snap iso img vhd vhdx docm dotm xlsm xltm xlam xll pptm potm ppsm ppam sldm mobileconfig",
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
	if mailFileNameMaxByteCount < len(stem)+len(ending) {
		stem = strings.TrimRight(mailCutUtf8(stem, mailFileNameMaxByteCount-len(ending)), " .")
	}
	if first, _, _ := strings.Cut(stem, "."); mailFileDeviceNames[strings.ToLower(strings.TrimSpace(first))] {
		stem = "_" + stem
	}
	return stem + ending
}

// The family name's ending claims.
func mailFileNameFamily(name string) mailFileFamily {
	at := strings.LastIndexByte(name, '.')
	if at < 0 {
		return mailFileUnknown
	}
	return mailFileEndingFamily[strings.ToLower(name[at+1:])]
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
		if bytes.Contains(bytes.ToLower(head), []byte("<svg")) {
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

// What a file is, by its safe name and its first bytes: the type its content says, whether that is another than its name
// claims, and whether opening it can run code.
func mailFileJudge(name string, head []byte) (contentType string, disagrees bool, runs bool) {
	contentType = mailFileContentType(head)
	named, content := mailFileNameFamily(name), mailFileContentFamily(contentType)
	disagrees = !mailFileAgrees(named, content)
	runs = named == mailFileProgram || named == mailFilePage || content == mailFileProgram || (disagrees && content == mailFilePage)
	return contentType, disagrees, runs
}
