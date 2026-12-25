//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"net/url"
	"strings"
	"testing"
)

// A credential the daemon holds reaches no model however an API writes it into a link: percent-encoded once or twice,
// beside its raw form, or beside a % that encodes nothing. A string that holds none stands as written.
func TestServiceMaskPercentEncodedCredential(t *testing.T) {
	const credential = "1//0a-credential-the-daemon-holds+0123456789"
	mask := newServiceMask(nil, NewSecretMatcher([][]byte{[]byte(credential)}, nil), nil, DefaultOauthSettings())
	encoded := url.QueryEscape(credential)
	if encoded == credential {
		t.Fatal("the credential reads alike encoded")
	}
	for name, text := range map[string]string{
		"encoded":                 "https://x.example/?t=" + encoded,
		"encoded in lower case":   "https://x.example/?t=" + strings.ReplaceAll(encoded, "%2F", "%2f"),
		"encoded twice":           "https://x.example/?next=" + url.QueryEscape("https://y.example/?t="+encoded),
		"encoded in part":         "t=" + strings.Replace(credential, "/", "%2F", 1),
		"beside its raw form":     "t=" + credential + " and t=" + encoded,
		"beside a % of its own":   "100% sure: t=" + encoded,
		"beside a % at the end":   "t=" + encoded + " 100%",
		"beside a half-written %": "%zz %2 t=" + encoded,
	} {
		if masked := mask.text(text); masked != ServiceCredentialRemoved {
			t.Errorf("%s: %q", name, masked)
		}
	}
	if masked := mask.text("raw " + credential + ", 100%"); masked != "raw "+ServiceCredentialRemoved+", 100%" {
		t.Errorf("the raw form: %q", masked)
	}
	for _, text := range []string{"100% sure", "https://x.example/?q=a%20b%2Fc", "%", "%2", "%%25", "a%2525b"} {
		if masked := mask.text(text); masked != text {
			t.Errorf("%q reads %q", text, masked)
		}
	}
	if decoded := string(servicePercentDecoded([]byte("%2561%2 %41%%34%31"))); decoded != "a%2 AA" {
		t.Errorf("decoded %q", decoded)
	}
}
