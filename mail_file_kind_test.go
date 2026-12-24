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
		{"lease.pdf", "application/pdf", "lease.pdf"},
		{"../../etc/passwd", "", "passwd"},
		{`C:\Windows\System32\calc.exe`, "", "calc.exe"},
		// a mark that turns the text around would show this as photoexe.jpg
		{"photo\u202egpj.exe", "", "photogpj.exe"},
		{"invoice.pdf                                       .exe", "", "invoice.pdf .exe"},
		{"a\x00b\r\nc.txt", "", "ab c.txt"},
		{"what? \"now\"<1>.txt", "", "what_ _now__1_.txt"},
		{".bashrc", "", "bashrc"},
		{"name. . .", "", "name"},
		{"CON.txt", "", "_CON.txt"},
		{"lpt1", "", "_lpt1"},
		{"", "application/pdf", "file.pdf"},
		{"..", "text/plain", "file.txt"},
		{"\u200b\u2066", "image/x-unknown", "file"},
		{"فاتورة.pdf", "", "فاتورة.pdf"},
		{long + ".pdf", "", strings.Repeat("ж", 98) + ".pdf"},
		{"\xff\xfe.pdf", "", "pdf"},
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
		{"lease.pdf", pdf, "application/pdf", false, false},
		{"photo.PNG", png, "image/png", false, false},
		// another picture's format is still a picture
		{"photo.jpg", png, "image/png", false, false},
		{"lease.pdf", exe, "application/vnd.microsoft.portable-executable", true, true},
		{"photo.png", page, "text/html", true, true},
		{"lease.pdf", "hello", "text/plain", true, false},
		{"notes.txt", "hello", "text/plain", false, false},
		{"notes.txt", page, "text/html", false, false},
		{"page.html", page, "text/html", false, true},
		{"page.html", "hello", "text/plain", false, true},
		{"logo.svg", "<?xml version=\"1.0\"?><svg onload='x()'>", "image/svg+xml", false, true},
		{"logo.png", "<svg onload='x()'>", "image/svg+xml", true, true},
		{"setup.exe", exe, "application/vnd.microsoft.portable-executable", false, true},
		{"setup.exe", "", "", false, true},
		{"run.sh", "#!/bin/sh\n", "text/x-shellscript", false, true},
		{"run.txt", "#!/bin/sh\n", "text/x-shellscript", true, true},
		{"letter.docx", docx, "application/vnd.openxmlformats-officedocument", false, false},
		{"letter.zip", docx, "application/vnd.openxmlformats-officedocument", false, false},
		{"letter.docx", testMailFileZip(t, "a.txt=a"), "application/zip", false, false},
		{"letter.docx", macro, "application/vnd.ms-office.macro", true, true},
		{"letter.docm", macro, "application/vnd.ms-office.macro", false, true},
		{"letter.odt", odt, "application/vnd.oasis.opendocument.text", false, false},
		{"photo.jpg", odt, "application/vnd.oasis.opendocument.text", true, false},
		{"game.apk", apk, "application/java-archive", false, true},
		{"photos.zip", apk, "application/java-archive", true, true},
		{"old.doc", "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage", false, false},
		// a table program opens a page as its own, with all it asks for
		{"old.xls", page, "text/html", false, true},
		// a name that says nothing, whose content a system goes by
		{"invoice", page, "text/html", false, true},
		{"invoice.x1", page, "text/html", false, true},
		{"invoice", "<svg onload='x()'>", "image/svg+xml", false, true},
		{"invoice", "<?xml version=\"1.0\"?>\n<html xmlns=\"http://www.w3.org/1999/xhtml\"><script>x()</script>", "text/html", false, true},
		{"invoice", "\xff\xfe<\x00h\x00t\x00m\x00l\x00>\x00", "text/html", false, true},
		{"invoice", "hello", "text/plain", false, false},
		{"notes.md", "about <html> and <svg>", "text/html", false, false},
		{"data", "\x01\x02\x03\x04", "", false, false},
		{"lease.pdf", "\x01\x02\x03\x04", "", false, false},
		{"empty.pdf", "", "", false, false},
		{"mac", "\xcf\xfa\xed\xfe\x07\x00\x00\x01", "application/x-mach-binary", false, true},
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
		{"lease.pdf", "%PDF-1.7", "application/pdf"},
		{"photo.jpg", "\x89PNG\r\n\x1a\n", "image/png"},
		{"notes.txt", "hello", "text/plain"},
		{"table.CSV", "a,b", "text/csv"},
		{"notes", "hello", "text/plain"},
		{"notes.txt", "<html><b>hi", "text/plain"},
		{"notes.tex", "about <html>", "text/plain"},
		{"page.html", "<html><b>hi", "text/html"},
		{"feed.xml", "<?xml version='1.0'?><a/>", "application/xml"},
		{"letter.docx", docx, "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		{"letter", docx, "application/octet-stream"},
		{"old.doc", ole, "application/msword"},
		{"photo.jpg", ole, "application/octet-stream"},
		{"lease.pdf", "hello", "text/plain"},
		{"photos.zip", testMailFileZip(t, "a=a"), "application/zip"},
		{"empty.pdf", "", "application/pdf"},
		{"data.x1", "\x01\x02", "application/octet-stream"},
		{"mail.eml", "From: Ada <ada@sender.example>\r\n\r\nhi", "application/octet-stream"},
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
