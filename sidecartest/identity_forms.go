// IdentityForms: how an id could stand in text that must not name it (OVR-7's "hashed or not"): itself, with its dashes
// or without, in either case; its bytes in base64; and the unkeyed hashes a developer reaches for, each by its first
// characters, so one cut short is found too. MetricsScrape.CheckNone and FakeSlack.CheckNone take them.
//
// A keyed hash cannot be found this way. What shows there is none is a closed list of what may stand there instead,
// such as MetricsScrape.CheckLabels with the values each label takes.

package sidecartest

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/urnetwork/sidecar"
)

// How much of a hash's hex and base64 a form keeps: 48 and 60 bits, which no other text holds by chance.
const (
	identityFormHexLength    = 12
	identityFormBase64Length = 10
)

func IdentityForms(ids ...sidecar.Id) []string {
	forms := []string{}
	for _, id := range ids {
		text, digits, body := id.String(), hex.EncodeToString(id.Bytes()), id.Bytes()
		forms = append(forms, text, strings.ToUpper(text), digits, strings.ToUpper(digits),
			base64.RawStdEncoding.EncodeToString(body), base64.RawURLEncoding.EncodeToString(body))
		for _, spelling := range [][]byte{[]byte(text), []byte(digits), body} {
			long, middle, short := sha256.Sum256(spelling), sha1.Sum(spelling), md5.Sum(spelling)
			for _, sum := range [][]byte{long[:], middle[:], short[:]} {
				start := hex.EncodeToString(sum)[:identityFormHexLength]
				forms = append(forms, start, strings.ToUpper(start),
					base64.RawStdEncoding.EncodeToString(sum)[:identityFormBase64Length],
					base64.RawURLEncoding.EncodeToString(sum)[:identityFormBase64Length])
			}
		}
	}
	return forms
}
