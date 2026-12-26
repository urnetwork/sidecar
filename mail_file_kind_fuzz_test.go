//go:build !js && !ios_extension

package sidecar

import (
	"crypto/sha256"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Whatever a stranger sends, a name can be saved under and a judgment ends, and whatever a person attaches has a name and
// a type a draft takes. Off the js leg, whose Worker has no file system for go test's corpus reader.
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
