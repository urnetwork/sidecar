//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Synthetic PTY output. This test never starts a real terminal or client.
package sidecar

import (
	"net/url"
	"strings"
	"testing"
)

// Refuse alternate origins, secret-bearing replies and command injection.
func TestGooglePlanPrivatePty(t *testing.T) {
	const address = testGooglePlanSignIn + "?state=synthetic"
	got := googlePlanReadAddress(strings.NewReader("Sign in at "+address+"\r\nThen type the code: "), 2048)
	if got != address {
		t.Fatal("lost the challenge")
	}
	withUser, err := url.Parse(testGooglePlanSignIn)
	if err != nil {
		t.Fatal(err)
	}
	withUser.User = url.User("name")
	for _, text := range []string{"https://" + googlePlanSignInHost + ".attacker.example/fixture", address + "&code=answer",
		address + "&access_token=sample", withUser.String(), address + "#fragment", "\u001b" + address} {
		if googlePlanReadAddress(strings.NewReader(text+"\n"), 2048) != "" {
			t.Fatal("a forbidden presentation left the terminal")
		}
	}
	if googlePlanCode("x\nother") || googlePlanCode("x\x1b") || !googlePlanCode("short-answer") {
		t.Fatal("unbounded terminal input")
	}
}
