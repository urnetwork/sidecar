//go:build !ios_extension

package sidecar

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// Texts as an answer of ours has them, with a place for a value at %s and none that is secret without it.
var testSecretTexts = []struct{ name, text string }{
	{name: "a line", text: "changed /evs/shed/list.md: 1 line changed\n  2 + \"rope %s oars\"\n  3   \"paint\""},
	{name: "a quoted line of JSON", text: "changed /evs/shed/config.json: 1 line changed\n  2 - \"  \\\"color\\\": \\\"red\\\",\"\n  2 + \"  \\\"color\\\": \\\"%s\\\",\"\nit is version 3 now"},
	{name: "a call with a regular expression", text: "To add it: grep -qxF -e '- oil %s' /evs/shed/a.md || sed -i '/^# Shed \\[\\(old\\)*\\]\\.$/a\\- oil' /evs/shed/a.md\nThen look"},
	{name: "a Windows path", text: "it isn't there: C:\\users\\new\\table %s and D:\\temp\\x64"},
	{name: "an open mark", text: "sed: the last \\ is missing in 's/a\\/b' %s \\"},
	{name: "other letters", text: "Größe \\u00fc: \"%s\", then 日本 and \\x41"},
}

// Every way to write value that a reader undoes, and how many readers it takes.
func testSecretForms(value string) map[string]string {
	inJson := func(text string) string {
		quoted, _ := json.Marshal(text)
		return string(quoted[1 : len(quoted)-1])
	}
	each := ""
	for _, one := range value {
		each += fmt.Sprintf("\\u%04x", one)
	}
	half := len(value) / 2
	return map[string]string{
		"plain":               value,
		"its first letter":    fmt.Sprintf("\\u%04X", value[0]) + value[1:],
		"each letter":         each,
		"with \\x":            value[:half] + fmt.Sprintf("\\x%02x", value[half]) + value[half+1:],
		"in JSON in JSON":     inJson(inJson(each)),
		"behind a mark":       "\\\"" + value + "\\\"",
		"over two lines":      value[:half] + "\n" + value[half:],
		"over quoted lines":   value[:half] + "\"\n  3 + \"" + value[half:],
		"over a shell's":      value[:half] + "\\\n    " + value[half:],
		"over JSON's lines":   value[:half] + "\\n" + value[half:],
		"put together":        value[:half] + "\" +\n\t\"" + value[half:],
		"over a file's lines": value[:half] + "\"\n  /evs/shed/x.md:4  \"" + value[half:],
	}
}

// SHL-23. An edit of a settings file was answered with "saved F, version 2" and nothing more: its lines have quotation marks,
// so a quoted one has backslashes, and the check for secrets took the answer for broken JSON. Such a text goes through whole
// now. With a secret in it, however that is written, the secret alone is taken out and the reader is told.
func TestATextWithBackslashesIsShownWithoutItsSecrets(t *testing.T) {
	credential, signed := "a key of the daemon's own, forty letters", "Yb7/kq0+Vt3+Zw9+uE5+Rm8xLs2/Dh4="
	matcher := NewSecretMatcher([][]byte{[]byte(credential), []byte(signed)}, nil)
	secrets := map[string]string{
		"our token":        "ur_sk_" + "synthetic0value",
		"GitHub's token":   "ghp_" + "0a1B2c3D4e5F6g7H8i9J0kLmNoPqRsTuVwXy",
		"the credential":   credential,
		"it in base64":     base64.StdEncoding.EncodeToString([]byte(credential)),
		"it in hex digits": fmt.Sprintf("%x", credential),
		"a key with signs": signed,
	}
	for _, one := range testSecretTexts {
		plain := strings.Replace(one.text, "%s", "blue", 1)
		if shown, note := matcher.TextWithout(plain); shown != plain || note != "" {
			t.Errorf("%s with nothing secret in it: %q, %q", one.name, shown, note)
		}
		for what, secret := range secrets {
			for form, written := range testSecretForms(secret) {
				before, after, _ := strings.Cut(one.text, "%s")
				shown, note := matcher.TextWithout(before + written + after)
				for _, part := range []string{written, secret, secret[:len(secret)/2], secret[len(secret)/2:]} {
					if strings.Contains(shown, part) {
						t.Errorf("%s with %s, %s, is shown with it: %q", one.name, what, form, shown)
						break
					}
				}
				if !strings.HasPrefix(shown, before) || !strings.HasSuffix(shown, after) || note != "1 secret was"+secretTextTakenOut {
					t.Errorf("%s with %s, %s, lost more than that, or doesn't say so: %q, %q", one.name, what, form, shown, note)
				}
			}
		}
	}
}

// A password has no form of its own, and is known by its name: as a file says it, in a quoted line and in JSON in JSON.
func TestAPasswordInAQuotedLineIsTakenOut(t *testing.T) {
	const password = "q7W8e9R0t1Y2-w3Est"
	for _, text := range []string{
		"  2 + \"password = %s\"",
		"password: \"%s\" \\d",
		"  \"password\": \"%s\",\n  \\",
		"  2 + " + strconv.Quote(`  "password": "%s",`) + "\nmore",
		"  2 + " + strconv.Quote(strconv.Quote(`{"db_password": "%s"}`)) + "\nmore",
		strconv.Quote(strconv.Quote(strconv.Quote(`{"api_key": "%s"}`))),
		"postgres://boat:%s@db.shed.lan/oars \\d+",
	} {
		before, after, _ := strings.Cut(text, "%s")
		shown, note := (*SecretMatcher)(nil).TextWithout(before + password + after)
		if strings.Contains(shown, password[:8]) || !strings.HasPrefix(shown, before) || !strings.HasSuffix(shown, after) || note != "1 secret was"+secretTextTakenOut {
			t.Errorf("%q is shown as %q, %q", text, shown, note)
		}
	}
	// a line that says itself that it goes on
	for _, seam := range []string{"\\\n", "\" +\n  \"", "\n"} {
		shown, note := (*SecretMatcher)(nil).TextWithout("password: \"" + password[:9] + seam + password[9:] + "\"\nhost: shed")
		if strings.Contains(shown, password[:9]) || strings.Contains(shown, password[9:]) || !strings.HasSuffix(shown, "\nhost: shed") || note == "" {
			t.Errorf("a password over %q is shown as %q, %q", seam, shown, note)
		}
	}
}

// What stands beside a secret stays: the next line's first word, and an id, a path or a word that is none.
func TestOnlyTheSecretIsTakenOut(t *testing.T) {
	token := "ur_sk_" + "synthetic0value"
	shown, note := (*SecretMatcher)(nil).TextWithout("a\\b " + token + "\nboat and " + token + "\n  Oars, 2026-03-02, /evs/shed/a.md")
	if strings.Contains(shown, "synthetic") || !strings.HasPrefix(shown, "a\\b [REDACTED:") || !strings.Contains(shown, "]\nboat and [REDACTED:") || !strings.HasSuffix(shown, "]\n  Oars, 2026-03-02, /evs/shed/a.md") || note != "2 secrets were"+secretTextTakenOut {
		t.Errorf("two of them: %q, %q", shown, note)
	}
	// one that can't be read to its end isn't shown, and says so
	deep := token
	for range secretTextEscapeCount + 2 {
		quoted, _ := json.Marshal("\\" + deep)
		deep = string(quoted)
	}
	if shown, note := (*SecretMatcher)(nil).TextWithout(deep); shown != "" || note != secretTextUnread {
		t.Errorf("one with too many escapes: %q, %q", shown, note)
	}
}

// The work for a text has a bound, whatever is in it, so that no answer waits for it: a long log with escapes in every line, one
// with a secret in every line, and one that a credential has to be looked for in. One that would need more isn't shown.
func TestTheWorkForATextHasABound(t *testing.T) {
	credential := "a key of the daemon's own, forty letters"
	matcher := NewSecretMatcher([][]byte{[]byte(credential)}, nil)
	line := "2026-03-02 pump \\\"on\\\" at C:\\\\shed\\\\new \\u0041\\n\n"
	for _, one := range []struct {
		name, text string
		isShown    bool
	}{
		{name: "a log of a megabyte", text: strings.Repeat(line, 1<<20/len(line))},
		{name: "a log as long as is read", text: strings.Repeat(line, secretTextByteCount/len(line))},
		{name: "a log of an answer's size", text: strings.Repeat(line, 16<<10/len(line)), isShown: true},
		{name: "a secret in each line", text: strings.Repeat("oars ur_sk_"+"synthetic0value\\n and\n", 200), isShown: true},
		{name: "secrets in one another", text: strings.Repeat(line+credential+"\n", 4<<10/len(line)), isShown: true},
	} {
		read := 0
		reader := &secretTextReader{
			matches: func(data []byte) bool {
				read += len(data)
				return matcher.Matches(data) || matcher.MatchesDecoded(data)
			},
			isCredential: func(text []byte) bool { read += len(text); return matcher.MatchesCredential(text) },
		}
		shown, note := reader.without(one.text)
		if secretTextReadByteCount < read || secretTextReadByteCount < reader.byteCount || reader.byteCount < read {
			t.Errorf("%s: %d bytes were read, %d counted, and %d is the bound", one.name, read, reader.byteCount, secretTextReadByteCount)
		}
		if (shown != "") != one.isShown || !one.isShown && note != secretTextUnread || strings.Contains(shown, credential) || strings.Contains(shown, "synthetic0") {
			t.Errorf("%s of %d bytes, with %d read: %d are shown, %q", one.name, len(one.text), reader.byteCount, len(shown), note)
		}
	}
}
