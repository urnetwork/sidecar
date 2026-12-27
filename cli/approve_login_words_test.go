package cli

import (
	"encoding/json"
	"strings"
	"testing"
)

// The two commands that most people allow say what they let in, and only as ur sends them.
func TestUrCommandLetsIn(t *testing.T) {
	const device, signIn = "lets one computer in", "sign in as you"
	for _, test := range []struct {
		method string
		path   string
		body   string
		says   string
	}{
		{"POST", "/network/auth-keys", `{"duration_seconds":300,"max_uses":1}`, device},
		{"POST", "/network/auth-keys", `{"duration_seconds":300,"max_uses":2}`, ""},
		{"POST", "/network/auth-keys", `{"duration_seconds":86400,"max_uses":1}`, ""},
		{"POST", "/network/auth-keys", `{"duration_seconds":300,"max_uses":1,"tags":["tag:server"]}`, ""},
		{"POST", "/network/auth-keys", `null`, ""},
		{"POST", "/auth/terminal-sign-in", `{"minutes":15}`, signIn},
		{"GET", "/auth/terminal-sign-in", `{"minutes":15}`, ""},
		{"POST", "/auth/terminal-sign-in", `{"minutes":"15"}`, ""},
		{"POST", "/auth/terminal-sign-in", `{"minutes":0}`, ""},
		{"POST", "/auth/terminal-sign-in", `{"minutes":61}`, ""},
		{"POST", "/auth/terminal-sign-in", `{"minutes":15,"for":"somebody"}`, ""},
		{"POST", "/network/member-invite", `{"minutes":15}`, ""},
	} {
		body := map[string]json.RawMessage{}
		if err := json.Unmarshal([]byte(test.body), &body); err != nil {
			t.Fatal(err)
		}
		if words := urCommandLetsIn(test.method, test.path, body); (words == "") != (test.says == "") || !strings.Contains(words, test.says) {
			t.Errorf("%s %s %s: %q, want %q", test.method, test.path, test.body, words, test.says)
		}
	}
}

// ur asks for its own sign-in in the form that both say in words.
func TestUrTerminalSignInIsSaidInWords(t *testing.T) {
	command, err := urTerminalSignInCommand()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]json.RawMessage{}
	if err := json.Unmarshal(command.Body, &body); err != nil {
		t.Fatal(err)
	}
	words := urCommandLetsIn(command.Method, command.Path, body)
	for _, want := range []string{"no longer than 15 minutes", "even the whole account", "What it changes or makes stays"} {
		if !strings.Contains(words, want) {
			t.Errorf("%q doesn't say %q", words, want)
		}
	}
}
