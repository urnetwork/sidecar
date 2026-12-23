//go:build !js && !ios && !android && !sdk_mobile_bind

// SKILL-M11-01 (QD-1433): a rule over every repo of a kind shows in the team tools' rows as the policy names it,
// evs:kind:agent, never as the * a target of no kind reads as.

package mcp

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

func TestMcpAclTargetTextNamesARepoKind(t *testing.T) {
	if text := mcpAclTargetText(&protocol.AclTarget{RepoKind: protocol.RepoKind_REPO_KIND_AGENT}); text != "evs:kind:agent" {
		t.Fatalf("the agent kind's target reads %q", text)
	}
}

// A grant's socket target is its name's token path in hex, whose every character may differ, and an answer that lists it
// passes the check that refuses a result with a token.
func TestAclGrantsListASocketTargetTheResultCheckPasses(t *testing.T) {
	first, second := []byte("\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"), []byte("\x10\x32\x54\x76\x98\xba\xdc\xfe\x0f\x1e\x2d\x3c\x4b\x5a\x69\x78")
	path := "sock-path:0123456789abcdeffedcba9876543210/1032547698badcfe0f1e2d3c4b5a6978"
	for want, target := range map[string]*protocol.AclTarget{
		path:        {SocketTokens: [][]byte{first, second}},
		path + "/*": {SocketTokens: [][]byte{first, second}, SocketPrefix: true},
	} {
		text := mcpAclTargetText(target)
		if text != want {
			t.Errorf("a socket target reads %q, want %q", text, want)
		}
		data, err := json.Marshal(&mcpAclGrantsOut{Grants: []*mcpAclGrantOut{{GrantId: "0123456789abcdeffedcba9876543210", Actions: []string{"dial"}, Targets: []string{text}}}})
		if err != nil {
			t.Fatal(err)
		}
		// nil matches the redactor's token forms alone
		var matcher *sidecar.SecretMatcher
		if match := matcher.Match(data); match != nil {
			t.Errorf("the answer %s is refused by the rule %s", data, match.Class)
		}
		// the check does read a name that says token before the same whole path as a secret
		if named := strings.Replace(string(data), "sock-path:", "sock-token:", 1); !target.GetSocketPrefix() && matcher.Match([]byte(named)) == nil {
			t.Errorf("nothing refuses %s, so this holds nothing", named)
		}
	}
}
