//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"errors"
	"testing"
)

// A network whose results are held against secrets as the daemon holds them, with one credential of its own.
type testMatchedNetwork struct {
	*testHarnessNamedNetwork
	matcher *SecretMatcher
	// What reading the credentials fails with, nil for nothing.
	unread error
}

func newTestMatchedNetwork(names ...string) *testMatchedNetwork {
	return &testMatchedNetwork{testHarnessNamedNetwork: newTestHarnessNamedNetwork(names...),
		matcher: NewSecretMatcher([][]byte{[]byte("a key of the daemon's own, forty letters")}, nil)}
}

func (self *testMatchedNetwork) ResultMatcher() (func(data []byte, encoded ...[]byte) bool, error) {
	return func(data []byte, encoded ...[]byte) bool {
		return self.matcher.Matches(data) || self.matcher.MatchesDecoded(data, encoded...)
	}, self.unread
}

func (self *testMatchedNetwork) CredentialMatcher() (func(text []byte) bool, error) {
	return self.matcher.MatchesCredential, self.unread
}

// SHL-23. A refusal with a line that has quotation marks, or with a call that has a backslash, lost all of it and said only
// what kind it is, as if it held a secret. It says all of it. A secret in it is taken out alone, and the reader is told, as
// they are where the check can't be made.
func TestARefusalWithAQuotedLineIsWhole(t *testing.T) {
	credential, kind := "a key of the daemon's own, forty letters", errors.New("not so")
	network := newTestMatchedNetwork("shed")
	if text, note := harnessTextWithoutSecrets(network, `a \"`+credential+`\"`); text != `a \"[REDACTED:credential]\"` || note != "1 secret was"+secretTextTakenOut {
		t.Errorf("a credential in a line: %q, %q", text, note)
	}

	for _, one := range []struct{ text, want string }{
		{text: `line 2 has "\"color\"", so: sed -i 's/\(red\)/blue/' /evs/shed/a.md`, want: `line 2 has "\"color\"", so: sed -i 's/\(red\)/blue/' /evs/shed/a.md`},
		{text: `line 2 has "\"` + credential + `\"", so look`, want: `line 2 has "\"[REDACTED:credential]\"", so look (1 secret was` + secretTextTakenOut + `)`},
	} {
		said := harnessDesignCheckedError(network, refusalSaying(kind, one.text))
		if said.Error() != one.want || !errors.Is(said, kind) {
			t.Errorf("a refusal with %q says %q", one.text, said)
		}
	}

	network.unread = errors.New("locked")
	if said := harnessDesignCheckedError(network, refusalSaying(kind, "line 2 is red")); said.Error() != "not so ("+secretTextUnread+")" || !errors.Is(said, kind) {
		t.Errorf("a refusal that can't be checked says %q", said)
	}
	if text, note := harnessTextWithoutSecrets(network, "changed"); text != "" || note != secretTextUnread {
		t.Errorf("a text that can't be checked: %q, %q", text, note)
	}
}
