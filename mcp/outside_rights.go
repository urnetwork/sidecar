//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What an assistant outside URnetwork may do with each tool (DESIGN-MCP.md §51.9; owner decisions 1593, 1596 and 1597): the
// areas the person's yes has to hold for it, or why no such assistant gets it. A tool without a line here is refused, so a
// new one reaches nobody outside before somebody decided it (outside_rights_test.go holds the catalog to this table).
//
//	reads    an R tool, where every area it names was allowed
//	changes  a W tool, where the person also allowed changes
//	asks     an O tool, and what a W tool sends out: allowed as a change, and the person is asked each time. No standing
//	         grant, rule or classifier answers for them (sidecar.WithOutsideAssistant)
//	never    what opens a port of this computer, spends money, uses the person's sign-ins elsewhere, belongs to a session
//	         on this computer, or is a person's own act
//
// Files are the ordinary repos'. The vault, the record, the mailboxes and the agents' own repos are reached through their
// tools alone, whatever was allowed (McpTarget.Outside).

package mcp

import (
	"slices"

	"github.com/urnetwork/sidecar"
)

// One tool's line: its areas, or the refusal of a tool that no outside assistant gets.
type mcpOutsideRight struct {
	areas []sidecar.AssistantArea
	never *McpError
}

// The refusals, each constant.
var (
	errMcpOutsidePort = NewMcpError(McpCodeRefused,
		"this opens a port of the person's computer, which no assistant outside URnetwork may do: the person does it in the URnetwork app or with ur", false)
	errMcpOutsideMoney = NewMcpError(McpCodeRefused,
		"this spends the person's money, which no assistant outside URnetwork may do: the person does it in the URnetwork app or with ur", false)
	errMcpOutsideSignIn = NewMcpError(McpCodeRefused,
		"this uses the person's sign-in to another service, which no assistant outside URnetwork may do: the person can connect that service to you directly", false)
	errMcpOutsideHere = NewMcpError(McpCodeRefused,
		"this belongs to a session on the person's own computer, so an assistant outside URnetwork can't use it", false)
	errMcpOutsidePerson = NewMcpError(McpCodeRefused,
		"only the person answers this, on a device of theirs: ask them to open Approvals in the URnetwork app", false)
	errMcpOutsidePublic = NewMcpError(McpCodeRefused,
		"URnetwork's public MCP server at https://mcp.bringyour.com has this tool", false)

	errMcpOutsideUnknown = NewMcpError(McpCodeRefused, "no assistant outside URnetwork gets this tool", false)
	errMcpOutsideArea    = NewMcpError(McpCodeRefused,
		"the person didn't allow you this part of their network. They can remove you in the URnetwork app under Settings, Agents, Assistants, connect you again and allow more", false)
	errMcpOutsideChange = NewMcpError(McpCodeRefused,
		"the person allowed you to read, not to change anything. They can remove you in the URnetwork app under Settings, Agents, Assistants, connect you again and allow more", false)
	errMcpOutsideNetwork = NewMcpError(McpCodeRefused, "the person allowed you one network, and this names another: leave network out", false)
	errMcpOutsideEnded   = NewMcpError(McpCodeRefused, "the person's permission for you is over, so nothing is given", false)
	errMcpOutsideUnsure  = NewMcpError(McpCodeUnavailable, "this computer can't check now whether the person still allows this, so nothing is given", true)
	errMcpOutsideRepo    = NewMcpError(McpCodeRefused, "an assistant outside URnetwork reaches the files of ordinary repos only", false)
	errMcpOutsideTeam    = NewMcpError(McpCodeRefused,
		"model_refused: the person's team gives its data only to models in a TEE or on their device, so not to an assistant outside URnetwork", false)
	errMcpOutsideTier = NewMcpError(McpCodeRefused,
		"model_refused: Not private is off in the person's settings, so nothing is given to an assistant outside URnetwork. They can turn it on in the URnetwork app under Models", false)
)

func mcpOutsideIn(areas ...sidecar.AssistantArea) *mcpOutsideRight {
	return &mcpOutsideRight{areas: areas}
}

func mcpOutsideNever(refusal *McpError) *mcpOutsideRight {
	return &mcpOutsideRight{never: refusal}
}

var mcpOutsideRights = func() map[string]*mcpOutsideRight {
	files, mail := mcpOutsideIn(sidecar.AssistantAreaFiles), mcpOutsideIn(sidecar.AssistantAreaMail)
	sessions, network := mcpOutsideIn(sidecar.AssistantAreaSessions), mcpOutsideIn(sidecar.AssistantAreaNetwork)
	everything := mcpOutsideIn(sidecar.AssistantAreaFiles, sidecar.AssistantAreaMail, sidecar.AssistantAreaSessions)
	port, money := mcpOutsideNever(errMcpOutsidePort), mcpOutsideNever(errMcpOutsideMoney)
	signIn, here := mcpOutsideNever(errMcpOutsideSignIn), mcpOutsideNever(errMcpOutsideHere)
	person, public := mcpOutsideNever(errMcpOutsidePerson), mcpOutsideNever(errMcpOutsidePublic)
	return map[string]*mcpOutsideRight{
		// the release's own text
		"skill_read": mcpOutsideIn(),
		// the person's own skills are theirs, and this computer's
		"skill_find": here,

		"evs_delete": files, "evs_drop_preview": files, "evs_find": files, "evs_history": files, "evs_list": files,
		"evs_read": files, "evs_repos": files, "evs_rg": files, "evs_write": files,
		// they find in all three, and name them
		"search": everything, "search_status": everything,

		"mail_alias_create": mail, "mail_alias_delete": mail, "mail_aliases": mail, "mail_list": mail, "mail_read": mail,
		"mail_send": mail, "calendar_add": mail, "calendar_delete": mail, "calendar_list": mail, "calendar_update": mail,

		"agent_broadcast": sessions, "agent_close": sessions, "agent_find": sessions, "agent_inbox": sessions,
		"agent_list": sessions, "agent_register": sessions, "agent_send": sessions, "agent_summary": sessions,
		"approval_status": sessions, "directory_list": sessions, "directory_request": sessions, "directory_requests": sessions,
		"record_append": sessions, "record_query": sessions, "run_coverage": sessions, "search_agents": sessions,
		"support_list": sessions, "support_read": sessions, "support_send": sessions,

		"acl_check": network, "acl_grants": network, "bridge_close": network, "bridge_list": network,
		"compute_balance": network, "compute_spend": network, "dns_delete": network, "dns_records": network, "dns_set": network,
		"listeners_list": network, "providerLocations": network, "socket_list": network, "socket_status": network,
		"socket_unlisten": network, "team_agents": network, "team_members": network, "tls_unpublish": network, "usage": network,

		"bridge_expose": port, "bridge_forward": port, "socket_listen": port, "tls_publish": port,

		"buy": money, "harness_run": money, "harness_run_steer": money, "web_search": money,

		"connections_list": signIn, "service_call": signIn,

		"enclave_create": here, "enclave_delete": here, "enclave_exec": here, "enclave_list": here, "enclave_start": here,
		"enclave_status": here, "enclave_stop": here, "go_build": here, "go_run": here, "harness_models": here, "harness_run_stop": here, "harness_run_wait": here,
		"run_restore": here, "thread_file": here, "threads_list": here, "ur": here,

		"approval_answer": person, "disclosure_ack": person,

		// their answer holds a credential
		"proxy_create": public, "proxy_release": public,
	}
}()

// Why an assistant let in as use doesn't get the tool, nil where it does.
func mcpOutsideRefusal(name string, tier McpTier, use *sidecar.AssistantUse) *McpError {
	right := mcpOutsideRights[name]
	switch {
	case right == nil || use == nil:
		return errMcpOutsideUnknown
	case right.never != nil:
		return right.never
	}
	if !mcpOutsideHasAreas(use, right.areas) {
		return errMcpOutsideArea
	}
	if tier != McpTierRead && !use.Change {
		return errMcpOutsideChange
	}
	return nil
}

func mcpOutsideHasAreas(use *sidecar.AssistantUse, areas []sidecar.AssistantArea) bool {
	return !slices.ContainsFunc(areas, func(area sidecar.AssistantArea) bool { return !slices.Contains(use.Areas, area) })
}

// The area of each resource family, by how its URIs start. A family without one is given to nobody outside.
var mcpOutsideResources = []struct {
	prefix string
	area   sidecar.AssistantArea
}{
	{mcpEvsUriPrefix, sidecar.AssistantAreaFiles},
	{mcpMailUriPrefix, sidecar.AssistantAreaMail},
	{"ur://record/", sidecar.AssistantAreaSessions},
	{"ur://approval/", sidecar.AssistantAreaSessions},
	{mcpSupportResourceUri, sidecar.AssistantAreaSessions},
	{McpAclGrantsUri, sidecar.AssistantAreaNetwork},
}

// The same for a resource, by its URI or its template.
func mcpOutsideResourceRefusal(uri string, use *sidecar.AssistantUse) *McpError {
	for _, family := range mcpOutsideResources {
		if len(family.prefix) <= len(uri) && uri[:len(family.prefix)] == family.prefix {
			if use == nil || !slices.Contains(use.Areas, family.area) {
				return errMcpOutsideArea
			}
			return nil
		}
	}
	return errMcpOutsideUnknown
}
