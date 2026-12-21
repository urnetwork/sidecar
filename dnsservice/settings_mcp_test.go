package dnsservice

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// mcp_enclave (DESIGN-MCP.md §51.10, §51.22): with no config list no record is published, G-ECH-enclave closed; with
// one, the HTTPS record carries it and the alpn and parses; a list that is no base64 refuses the settings.
func TestMcpEnclaveHttpsRecordSettings(t *testing.T) {
	settings := DefaultDnsSettings()
	if settings.McpEnclave.HttpsRdata() != "" || settings.McpEnclave.Validate() != nil {
		t.Fatalf("the default publishes %q", settings.McpEnclave.HttpsRdata())
	}
	settings.McpEnclave.EchConfigList = "AEX+DQBBAQAgACDY"
	rdata := settings.McpEnclave.HttpsRdata()
	if err := settings.McpEnclave.Validate(); err != nil {
		t.Fatal(err)
	}
	record, err := dns.NewRR("mcp.otter.ur.example. 60 IN HTTPS " + rdata)
	if err != nil {
		t.Fatal(err)
	}
	if text := record.String(); !strings.Contains(text, `alpn="h2,http/1.1"`) || !strings.Contains(text, `ech="AEX+DQBBAQAgACDY"`) {
		t.Fatalf("the record reads %s", text)
	}
	settings.McpEnclave.EchConfigList = "not base64!"
	if err := settings.McpEnclave.Validate(); err == nil {
		t.Fatal("a list that is no base64 passed")
	}
}
