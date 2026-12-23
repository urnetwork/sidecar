//go:build !ios_extension

package sidecar

import (
	"archive/zip"
	"bytes"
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
		{"old.xls", page, "text/html", false, false},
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

// Whatever a stranger sends, a name can be saved under and a judgment ends.
func FuzzMailFile(f *testing.F) {
	f.Add("lease.pdf", "application/pdf", []byte("%PDF-1.7"))
	f.Add("a\u202e.exe", "", []byte(testMailFileZip(f, "mimetype=application/epub+zip", "a=b")))
	f.Add("CON", "text/html", []byte("PK\x03\x04"))
	f.Fuzz(func(t *testing.T, name string, mediaType string, head []byte) {
		safe := mailFileNameOf(name, mediaType)
		if safe == "" || mailFileNameMaxByteCount+1 < len(safe) || !utf8.ValidString(safe) || strings.ContainsAny(safe, `/\<>:"|?*`) ||
			strings.HasPrefix(safe, ".") || strings.HasSuffix(safe, ".") || strings.HasSuffix(safe, " ") ||
			strings.ContainsFunc(safe, func(character rune) bool { return !unicode.IsPrint(character) }) {
			t.Fatalf("%q is saved as %q", name, safe)
		}
		if again := mailFileNameOf(safe, mediaType); again != safe {
			t.Fatalf("%q is saved as %q, then as %q", name, safe, again)
		}
		mailFileJudge(safe, head[:min(len(head), mailFileHeadByteCount)])
	})
}
