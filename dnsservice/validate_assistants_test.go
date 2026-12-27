package dnsservice

import (
	"errors"
	"testing"

	"github.com/miekg/dns"

	"github.com/urnetwork/sidecar"
)

// A host that starts with assistant- is a person's computer that serves their assistants (DESIGN-MCP.md §51.9; owner decision
// 1597), well formed or not, so no member's record and no Team scope takes one.
func TestMemberRecordAtAnAssistantsAddressIsRefused(t *testing.T) {
	vectors := readTestUserRecordVectors(t)
	context := vectors.context()
	ttl := vectors.TtlRange[0]
	host := sidecar.AssistantLabel(sidecar.NewId(), sidecar.NewId())
	for _, owner := range []string{host, "api." + host, "_acme-challenge." + host, "assistant-x"} {
		set := testUserRecordSet(vectors.Apex, owner, dns.TypeTXT, ttl, `"x"`)
		if err := ValidateUserRecordSet(context, set); !errors.Is(err, ErrDnsUserRecordRefused) {
			t.Errorf("%s: %v", owner, err)
		}
	}
	for _, owner := range []string{"assistant", "assistants-of-ours", "my-assistant-x"} {
		if err := ValidateUserRecordSet(context, testUserRecordSet(vectors.Apex, owner, dns.TypeTXT, ttl, `"x"`)); err != nil {
			t.Errorf("%s is no such address: %v", owner, err)
		}
	}
	for _, label := range []string{host, "assistant-x"} {
		if err := ValidateDnsScopeLabel(label, &DnsScopeLabelContext{}); !errors.Is(err, ErrDnsScopeLabelRefused) {
			t.Errorf("a Team scope named %s: %v", label, err)
		}
	}
}
