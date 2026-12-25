//go:build !ios_extension

package sidecar

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// The bytes of a zip whose files have these names.
func testMailFileZip(t testing.TB, names ...string) string {
	t.Helper()
	out := &bytes.Buffer{}
	writer := zip.NewWriter(out)
	for _, name := range names {
		name, content, _ := strings.Cut(name, "=")
		file, err := writer.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		file.Write([]byte(content))
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// A name a stranger chose is safe to save under on every system, and says its real ending.
func TestMailFileName(t *testing.T) {
	long := strings.Repeat("ж", 300)
	for _, c := range []struct{ name, mediaType, want string }{
		{name: "lease.pdf", mediaType: "application/pdf", want: "lease.pdf"},
		{name: "../../etc/passwd", mediaType: "", want: "passwd"},
		{name: `C:\Windows\System32\calc.exe`, mediaType: "", want: "calc.exe"},
		// a mark that turns the text around would show this as photoexe.jpg
		{name: "photo\u202egpj.exe", mediaType: "", want: "photogpj.exe"},
		{name: "invoice.pdf                                       .exe", mediaType: "", want: "invoice.pdf .exe"},
		{name: "a\x00b\r\nc.txt", mediaType: "", want: "ab c.txt"},
		{name: "what? \"now\"<1>.txt", mediaType: "", want: "what_ _now__1_.txt"},
		{name: ".bashrc", mediaType: "", want: "bashrc"},
		{name: "name. . .", mediaType: "", want: "name"},
		{name: "CON.txt", mediaType: "", want: "_CON.txt"},
		{name: "lpt1", mediaType: "", want: "_lpt1"},
		{name: "", mediaType: "application/pdf", want: "file.pdf"},
		{name: "..", mediaType: "text/plain", want: "file.txt"},
		{name: "\u200b\u2066", mediaType: "image/x-unknown", want: "file"},
		{name: "فاتورة.pdf", mediaType: "", want: "فاتورة.pdf"},
		{name: long + ".pdf", mediaType: "", want: strings.Repeat("ж", 98) + ".pdf"},
		{name: "\xff\xfe.pdf", mediaType: "", want: "pdf"},
	} {
		if got := mailFileNameOf(c.name, c.mediaType); got != c.want {
			t.Errorf("%q: %q, not %q", c.name, got, c.want)
		}
	}
}

// What a file is follows its bytes, and a name that says another kind is told, and so is a file that can run code.
func TestMailFileJudge(t *testing.T) {
	const exe, png, pdf = "MZ\x90\x00\x03\x00\x00\x00", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "%PDF-1.7\n%\xe2\xe3"
	const page = "<!DOCTYPE html><html><script>x()</script>"
	docx := testMailFileZip(t, "[Content_Types].xml=<a/>", "word/document.xml=<a/>")
	apk := testMailFileZip(t, "AndroidManifest.xml=a", "classes.dex=b")
	odt := testMailFileZip(t, "mimetype=application/vnd.oasis.opendocument.text", "content.xml=<a/>")
	macro := testMailFileZip(t, "[Content_Types].xml=<a/>", "word/vbaProject.bin=a")
	for _, c := range []struct {
		name, head, content string
		disagrees, runs     bool
	}{
		{name: "lease.pdf", head: pdf, content: "application/pdf", disagrees: false, runs: false},
		{name: "photo.PNG", head: png, content: "image/png", disagrees: false, runs: false},
		// another picture's format is still a picture
		{name: "photo.jpg", head: png, content: "image/png", disagrees: false, runs: false},
		{name: "lease.pdf", head: exe, content: "application/vnd.microsoft.portable-executable", disagrees: true, runs: true},
		{name: "photo.png", head: page, content: "text/html", disagrees: true, runs: true},
		{name: "lease.pdf", head: "hello", content: "text/plain", disagrees: true, runs: false},
		{name: "notes.txt", head: "hello", content: "text/plain", disagrees: false, runs: false},
		{name: "notes.txt", head: page, content: "text/html", disagrees: false, runs: false},
		{name: "page.html", head: page, content: "text/html", disagrees: false, runs: true},
		{name: "page.html", head: "hello", content: "text/plain", disagrees: false, runs: true},
		{name: "logo.svg", head: "<?xml version=\"1.0\"?><svg onload='x()'>", content: "image/svg+xml", disagrees: false, runs: true},
		{name: "logo.png", head: "<svg onload='x()'>", content: "image/svg+xml", disagrees: true, runs: true},
		{name: "setup.exe", head: exe, content: "application/vnd.microsoft.portable-executable", disagrees: false, runs: true},
		{name: "setup.exe", head: "", content: "", disagrees: false, runs: true},
		{name: "run.sh", head: "#!/bin/sh\n", content: "text/x-shellscript", disagrees: false, runs: true},
		{name: "run.txt", head: "#!/bin/sh\n", content: "text/x-shellscript", disagrees: true, runs: true},
		{name: "letter.docx", head: docx, content: "application/vnd.openxmlformats-officedocument", disagrees: false, runs: false},
		{name: "letter.zip", head: docx, content: "application/vnd.openxmlformats-officedocument", disagrees: false, runs: false},
		{name: "letter.docx", head: testMailFileZip(t, "a.txt=a"), content: "application/zip", disagrees: false, runs: false},
		{name: "letter.docx", head: macro, content: "application/vnd.ms-office.macro", disagrees: true, runs: true},
		{name: "letter.docm", head: macro, content: "application/vnd.ms-office.macro", disagrees: false, runs: true},
		{name: "letter.odt", head: odt, content: "application/vnd.oasis.opendocument.text", disagrees: false, runs: false},
		{name: "photo.jpg", head: odt, content: "application/vnd.oasis.opendocument.text", disagrees: true, runs: false},
		{name: "game.apk", head: apk, content: "application/java-archive", disagrees: false, runs: true},
		{name: "photos.zip", head: apk, content: "application/java-archive", disagrees: true, runs: true},
		{name: "old.doc", head: "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", content: "application/x-ole-storage", disagrees: false, runs: false},
		// a table program opens a page as its own, with all it asks for
		{name: "old.xls", head: page, content: "text/html", disagrees: false, runs: true},
		// a name that says nothing, whose content a system goes by
		{name: "invoice", head: page, content: "text/html", disagrees: false, runs: true},
		{name: "invoice.x1", head: page, content: "text/html", disagrees: false, runs: true},
		{name: "invoice", head: "<svg onload='x()'>", content: "image/svg+xml", disagrees: false, runs: true},
		{name: "invoice", head: "<?xml version=\"1.0\"?>\n<html xmlns=\"http://xhtml.example/1999\"><script>x()</script>", content: "text/html", disagrees: false, runs: true},
		{name: "invoice", head: "\xff\xfe<\x00h\x00t\x00m\x00l\x00>\x00", content: "text/html", disagrees: false, runs: true},
		{name: "invoice", head: "hello", content: "text/plain", disagrees: false, runs: false},
		{name: "notes.md", head: "about <html> and <svg>", content: "text/html", disagrees: false, runs: false},
		{name: "data", head: "\x01\x02\x03\x04", content: "", disagrees: false, runs: false},
		{name: "lease.pdf", head: "\x01\x02\x03\x04", content: "", disagrees: false, runs: false},
		{name: "empty.pdf", head: "", content: "", disagrees: false, runs: false},
		{name: "mac", head: "\xcf\xfa\xed\xfe\x07\x00\x00\x01", content: "application/x-mach-binary", disagrees: false, runs: true},
	} {
		content, disagrees, runs := mailFileJudge(c.name, []byte(c.head))
		if content != c.content || disagrees != c.disagrees || runs != c.runs {
			t.Errorf("%s of %.12q: %q, disagrees %t, runs %t", c.name, c.head, content, disagrees, runs)
		}
	}
}

// What a system opens as a program, a console, a connection or a folder elsewhere is offered to be saved, never opened,
// whatever is in it.
func TestMailFileEndingsThatRun(t *testing.T) {
	for ending := range strings.FieldsSeq("exe msc one onepkg rdp library-ms search-ms searchconnector-ms settingcontent-ms diagcab diagcfg application " +
		"appref-ms theme themepack iqy slk vb ps1xml gadget wim lnk url hta docm iso HTML SVG") {
		name := mailFileNameOf("invoice."+ending, "")
		if _, _, runs := mailFileJudge(name, []byte("hello")); !runs || name != "invoice."+ending {
			t.Errorf("%s is no program", name)
		}
	}
	for ending := range strings.FieldsSeq("pdf docx xlsx txt csv jpg zip ics") {
		if _, _, runs := mailFileJudge("invoice."+ending, []byte("hello")); runs {
			t.Errorf("%s is a program", ending)
		}
	}
}

// A file goes out as the type its bytes say, or its ending's where they say no more than its family.
func TestMailDraftFileType(t *testing.T) {
	const ole = "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
	docx := testMailFileZip(t, "[Content_Types].xml=<a/>", "word/document.xml=<a/>")
	for _, c := range []struct{ name, head, want string }{
		{name: "lease.pdf", head: "%PDF-1.7", want: "application/pdf"},
		{name: "photo.jpg", head: "\x89PNG\r\n\x1a\n", want: "image/png"},
		{name: "notes.txt", head: "hello", want: "text/plain"},
		{name: "table.CSV", head: "a,b", want: "text/csv"},
		{name: "notes", head: "hello", want: "text/plain"},
		{name: "notes.txt", head: "<html><b>hi", want: "text/plain"},
		{name: "notes.tex", head: "about <html>", want: "text/plain"},
		{name: "page.html", head: "<html><b>hi", want: "text/html"},
		{name: "feed.xml", head: "<?xml version='1.0'?><a/>", want: "application/xml"},
		{name: "letter.docx", head: docx, want: "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		{name: "letter", head: docx, want: "application/octet-stream"},
		{name: "old.doc", head: ole, want: "application/msword"},
		{name: "photo.jpg", head: ole, want: "application/octet-stream"},
		{name: "lease.pdf", head: "hello", want: "text/plain"},
		{name: "photos.zip", head: testMailFileZip(t, "a=a"), want: "application/zip"},
		{name: "empty.pdf", head: "", want: "application/pdf"},
		{name: "data.x1", head: "\x01\x02", want: "application/octet-stream"},
		{name: "mail.eml", head: "From: Ada <ada@sender.example>\r\n\r\nhi", want: "application/octet-stream"},
	} {
		if got := mailDraftFileType(c.name, []byte(c.head)); got != c.want {
			t.Errorf("%s of %.12q goes out as %q, not %q", c.name, c.head, got, c.want)
		}
	}
	for ending, mediaType := range mailFileEndingType {
		if !mailDraftFileTypeValid(mediaType) {
			t.Errorf("%s goes out as %q", ending, mediaType)
		}
	}
}

// Whatever a stranger sends, a name can be saved under and a judgment ends, and whatever a person attaches has a name and
// a type a draft takes.
func FuzzMailFile(f *testing.F) {
	f.Add("lease.pdf", "application/pdf", []byte("%PDF-1.7"))
	f.Add("a\u202e.exe", "", []byte(testMailFileZip(f, "mimetype=application/epub+zip", "a=b")))
	f.Add("CON", "text/html", []byte("PK\x03\x04"))
	f.Add("con."+strings.Repeat("a", 180)+".eml", "", []byte("hello"))
	f.Add("aux"+strings.Repeat(".", 250)+"x.searchconnector-ms", "message/rfc822", []byte("<?xml"))
	f.Fuzz(func(t *testing.T, name string, mediaType string, head []byte) {
		safe := mailFileNameOf(name, mediaType)
		if safe == "" || mailFileNameMaxByteCount < len(safe) || !utf8.ValidString(safe) || strings.ContainsAny(safe, `/\<>:"|?*`) ||
			strings.HasPrefix(safe, ".") || strings.HasSuffix(safe, ".") || strings.HasSuffix(safe, " ") ||
			strings.ContainsFunc(safe, func(character rune) bool { return !unicode.IsPrint(character) }) {
			t.Fatalf("%q is saved as %q", name, safe)
		}
		if again := mailFileNameOf(safe, mediaType); again != safe {
			t.Fatalf("%q is saved as %q, then as %q", name, safe, again)
		}
		head = head[:min(len(head), mailFileHeadByteCount)]
		mailFileJudge(safe, head)
		attached := &MailDraftFile{Id: NewId(), Type: mailDraftFileType(name, head), Sha256: make([]byte, sha256.Size)}
		attached.Name = mailFileNameOf(name, attached.Type)
		if !DefaultMailDraftSettings().filesValid(NewId(), []*MailDraftFile{attached}) {
			t.Fatalf("%q is attached as %q of %q, which no draft takes", name, attached.Name, attached.Type)
		}
	})
}
