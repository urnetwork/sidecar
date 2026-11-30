package sidecartest

import (
	"bytes"
	"encoding/json"
)

const (
	privacyMailForwardCodeHook   = "mail_forward_code"
	privacyNeedleMailForwardCode = "mail forwarding code"
	privacyMailCodeFieldBound    = 128
	mailForwardCodeSentence      = "Enter this code to forward mail to this address: "
)

// ExpectMailForwardCode tells this scenario to scan the six-digit forwarding confirmation code in its
// delivery text and in a JSON field that could carry it. The ordinary minimum still applies to keys.
func (self *PrivacyCapture) ExpectMailForwardCode() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mailForwardCode = true
}

func (self *PrivacyCapture) addMailForwardCode(kind string, value []byte) bool {
	if kind != privacyMailForwardCodeHook || len(value) != 6 {
		return false
	}
	for _, digit := range value {
		if digit < '0' || '9' < digit {
			return false
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.mailForwardCode {
		return false
	}
	self.needles = append(self.needles,
		&privacyNeedle{label: kind, kind: privacyNeedleMailForwardCode, body: bytes.Clone(value)},
		&privacyNeedle{label: kind, kind: privacyNeedleSecret, body: append([]byte(mailForwardCodeSentence), value...)},
		&privacyNeedle{label: kind, kind: privacyNeedleSecret, body: append([]byte(privacyMailForwardCodeHook+"="), value...)},
	)
	return true
}

var privacyMailCodeFields = []string{`"code"`, `"forward_code"`, `"mail_forward_code"`}

func scanMailForwardCodeFields(view []byte, from, to int, needle *privacyNeedle, emit func(*privacyPattern, int)) {
	for _, field := range privacyMailCodeFields {
		prefix := []byte(field)
		for start := from; start < to; {
			next := bytes.Index(view[start:], prefix)
			if next < 0 || to <= start+next {
				break
			}
			at := start + next
			pair := bytes.TrimLeft(view[at+len(prefix):min(len(view), at+privacyMailCodeFieldBound)], " \t\r\n")
			if len(pair) != 0 && pair[0] == ':' && mailForwardCodeValue(pair[1:], string(needle.body)) {
				emit(&privacyPattern{needle: needle, form: "JSON field " + field}, at)
			}
			start = at + len(prefix)
		}
	}
}

func mailForwardCodeValue(data []byte, expected string) bool {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return false
	}
	tail := bytes.TrimLeft(data[decoder.InputOffset():], " \t\r\n")
	if len(tail) != 0 && tail[0] != ',' && tail[0] != '}' {
		return false
	}
	switch value := value.(type) {
	case string:
		return value == expected
	case json.Number:
		return value.String() == expected
	default:
		return false
	}
}
