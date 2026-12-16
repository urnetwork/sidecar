//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"reflect"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// D-MCP-37 and D-MCP-39 leave storage administration, pairing and the person's own cloud to the person.
// Review additions by name, even when the design and registration change together. A tool called move or
// a method called Join could expose one of these acts without spelling out storage or cloud.
func TestMcpCatalogHasNoStorageOrCloudTool(t *testing.T) {
	reviewedNames := []string{
		"evs_repos", "evs_list", "evs_history", "evs_read", "evs_drop_preview", "evs_write", "evs_delete",
		"mail_list", "mail_read", "mail_send", "mail_aliases", "mail_alias_create", "mail_alias_delete",
		"socket_list", "socket_status", "socket_listen", "socket_unlisten",
		"tls_publish", "tls_unpublish",
		"bridge_list", "bridge_forward", "bridge_expose", "bridge_close",
		"dns_records", "dns_set", "dns_delete",
		"team_members", "team_agents", "acl_grants", "acl_check",
		"record_query", "run_coverage", "approval_status", "record_append",
		"directory_list", "directory_requests", "directory_request",
		"run_restore", "search", "search_agents", "search_status",
		"compute_balance", "compute_spend",
		"enclave_list", "enclave_status", "enclave_create", "enclave_stop", "enclave_start", "enclave_delete", "enclave_exec",
		"agent_register", "agent_summary", "agent_list", "agent_find", "agent_send", "agent_broadcast", "agent_inbox", "agent_close",
		"web_search", "listeners_list",
		"calendar_list", "calendar_add", "calendar_update", "calendar_delete",
		"connections_list", "service_call",
		"support_send", "support_list", "support_read",
	}

	designed := false
	for _, row := range mcpCatalogDesign {
		if !slices.Contains(reviewedNames, row.name) {
			t.Errorf("design tool %q needs D-MCP-37 and D-MCP-39 review", row.name)
		}
		if row.name == "evs_repos" {
			designed = true
			if row.tier != McpTierRead || row.mayAct || row.multiUse {
				t.Error("evs_repos must be a read-only design row")
			}
		}
	}

	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	catalog := NewDaemonMcpCatalog(server, nil)
	registered := false
	for _, entry := range catalog.sorted() {
		if !slices.Contains(reviewedNames, entry.tool.Name) {
			t.Errorf("registered tool %q needs D-MCP-37 and D-MCP-39 review", entry.tool.Name)
		}
		if entry.tool.Name == "evs_repos" {
			registered = true
			hints := entry.tool.Annotations
			if entry.tier != McpTierRead || entry.mayAct || entry.multiUse || hints == nil ||
				!hints.ReadOnlyHint || hints.OpenWorldHint == nil || *hints.OpenWorldHint {
				t.Error("the registered evs_repos and its hints must be read-only")
			}
		}
	}
	if !designed || !registered {
		t.Errorf("evs_repos missing from the catalog (designed %t, registered %t)", designed, registered)
	}

	// Include the methods inherited from McpNetwork. LocalStore opens the daemon's sealed local state.
	reviewedMethodNames := []string{
		"Status", "Runs", "Spool", "LocalStore",
		"Identity", "PolicyInstalled", "Allow", "RepoKind", "SecretMatcher",
	}
	networkType := reflect.TypeFor[McpToolNetwork]()
	for i := range networkType.NumMethod() {
		name := networkType.Method(i).Name
		if !slices.Contains(reviewedMethodNames, name) {
			t.Errorf("McpToolNetwork.%s needs D-MCP-37 and D-MCP-39 review", name)
		}
	}
}
