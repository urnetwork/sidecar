package dnsservice

import (
	"errors"
	"testing"

	"github.com/miekg/dns"
)

// AGENT-27 step 1 (DESIGN-MCP.md §51.9; Q-AG-18, D-AG-15): mcp is the network's MCP enclave's name alone, so a
// member's record at mcp.<label>.<root> or below it and a Team scope named mcp are refused, while a record at a host
// that only begins or ends with mcp passes.
func TestMemberRecordAtTheMcpEnclavesNameIsRefused(t *testing.T) {
	vectors := readTestUserRecordVectors(t)
	context := vectors.context()
	ttl := vectors.TtlRange[0]
	refused := []*DnsRecordSet{
		testUserRecordSet(vectors.Apex, "mcp", dns.TypeA, ttl, "192.0.2.10"),
		testUserRecordSet(vectors.Apex, "mcp", dns.TypeAAAA, ttl, "2001:db8::10"),
		testUserRecordSet(vectors.Apex, "mcp", dns.TypeTXT, ttl, `"x"`),
		testUserRecordSet(vectors.Apex, "api.mcp", dns.TypeA, ttl, "192.0.2.10"),
		testUserRecordSet(vectors.Apex, "_note.mcp", dns.TypeTXT, ttl, `"x"`),
	}
	for _, set := range refused {
		if err := ValidateUserRecordSet(context, set); !errors.Is(err, ErrDnsUserRecordRefused) {
			t.Errorf("%s %s: %v", set.Owner, dnsTypeText(set.Type), err)
		}
	}
	// documentation addresses are no public unicast, so the hosts beside it pass with a TXT
	for _, host := range []string{"mcps", "mcp-docs", "my-mcp"} {
		set := testUserRecordSet(vectors.Apex, host, dns.TypeTXT, ttl, `"x"`)
		if err := ValidateUserRecordSet(context, set); err != nil {
			t.Errorf("%s is not the MCP enclave's name: %v", host, err)
		}
	}
	if err := ValidateDnsScopeLabel("mcp", &DnsScopeLabelContext{}); !errors.Is(err, ErrDnsScopeLabelRefused) {
		t.Errorf("a Team scope named mcp: %v", err)
	}
}
