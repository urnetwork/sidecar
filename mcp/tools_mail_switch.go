//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The person's mcp_mail switch over MCP (QD-1658, S-REACH-4; DESIGN-COMPUTE §16.4's models key and §23.5 as CA-156
// amends them, superseding QD-1527's per-harness answer): one person-level switch in the models key, on by default,
// that only the person's own act writes (ur models set --mcp-mail, an app's Models().SetSettings; never a tool or MCP,
// DESIGN §16.6), and that the daemon holds every MCP session to, whatever its harness, since the daemon is the one place
// that sees every path an MCP session reads mail and calendars by:
//
//	refused  while it is off: mail_list, mail_read and calendar_list, and both ur://mail families, an address's
//	         (ur://mail/{alias}) and a message's (ur://mail/{repo}/{month}/{message}), each read and each subscription,
//	         are refused before anything is read, so nothing of a mailbox or a calendar is opened and no run is tainted
//	         by it; an address's lease sends no update while it is off (resources_mail.go)
//	enclave  the hosted incarnation uses the native Harness for mail and calendars (MAILCAL-M14-01). The MCP
//	         socket mounted into the agents' container cannot reach the sponsor's data through these calls.
//	         Nor do the evs tools and ur://evs read any other path of the mailbox there (mcpContainerMailbox)
//	import   but a dedicated import's harness is an outside one and has no other way to them, so its reads are served,
//	         each only once its person approved the crossing where its enclave reaches out (§43.8; tool.go)
//	search   while it is off, the search tools leave out every hit in a mailbox's or a group inbox's mail families, as
//	         their guard leaves out a hit it refuses (tools_search.go): the owner's answer to
//	         mail-withheld-daemon-refusal-search-hits (QD-1696), the switch keeping mail from every MCP harness
//	closed   the switch reads off where the person's models key does not read, the closed reading the models gate
//	         takes, and the call is refused where the key cannot be read now (no verified state, no evs client, a vault
//	         read that failed) or the network reads no models key
//	served   mail_send, mail_aliases and the alias tools, which read no message, and the Harness's own mail tools, which
//	         are no MCP session's, are not the switch's
//
// Each check reads the key as the vault holds it now (Sidecar.ModelsKey), so a change the person makes holds from the
// next call in every session. Errors are constant text.

package mcp

import (
	"context"
	"errors"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The switch's refusals, each constant.
var (
	errMcpMailOff = NewMcpError(McpCodeRefused,
		"the person keeps mail and calendars from every MCP session (mcp_mail is off in their models key), so nothing was read; only they turn it on, with ur models set in their own terminal", false)
	errMcpMailSwitchUnreadable = NewMcpError(McpCodeRefused,
		"the person's models key does not read, so mail and calendars are kept from every MCP session until they set it again in their own terminal", false)
	errMcpMailSwitchUnavailable = NewMcpError(McpCodeUnavailable,
		"whether the person lets MCP sessions read mail and calendars cannot be read now, so nothing was read: run ur status in your own terminal", true)
	errMcpMailCalendarEnclave = NewMcpError(McpCodeRefused,
		"private_container: use the enclave's native Harness for mail and calendars", false)
)

// A network that reads the person's mcp_mail switch (§16.4's models key): the hosted Sidecar.
type mcpMailSwitchNetwork interface {
	// nil while the person's switch is on now; else the refusal: off, a key that does not read, or one that cannot be
	// read now.
	McpMailSwitch(ctx context.Context) error
}

// The hosted Sidecar's switch: its models key as the vault holds it now.
func (self *mcpSidecarNetwork) McpMailSwitch(ctx context.Context) error {
	if err := mcpMailCalendarHostCheck(self.Sidecar); err != nil {
		return err
	}
	return mcpMailSwitchOfKey(self.Sidecar.ModelsKey(ctx))
}

// The enclave's mounted socket relays MCP. The daemon keeps its sponsor's mail and calendars on the native Harness
// path even if the person's settings allow MCP on their other devices.
func mcpMailCalendarHostCheck(hosted *sidecar.Sidecar) error {
	if hosted == nil {
		return errMcpMailSwitchUnavailable
	}
	identity := hosted.Identity()
	follower := hosted.ConfigFollower()
	if identity == nil || follower == nil {
		return errMcpMailSwitchUnavailable
	}
	client := follower.Client()
	if client == nil {
		return errMcpMailSwitchUnavailable
	}
	state := client.State()
	if state == nil {
		return errMcpMailSwitchUnavailable
	}
	return mcpMailCalendarAdmissionCheck(state.SidecarRow(identity.SidecarId), hosted.ProgramImportWrites() != nil)
}

// The refusal of a mailbox's repo on an enclave's MCP socket that is no import's, whatever path the call names; nil on
// every other host, whose guard and grants decide.
func (self *mcpSidecarNetwork) McpContainerMailbox() error {
	if err := mcpMailCalendarHostCheck(self.Sidecar); errors.Is(err, errMcpMailCalendarEnclave) {
		return err
	}
	return nil
}

// A network whose MCP socket may serve the agents' container of an enclave: the hosted Sidecar.
type mcpContainerNetwork interface {
	McpContainerMailbox() error
}

// Refuses a call that reaches a mailbox from an agents' container no import's review asks for, since a run there holds
// the container and so none of its person's mail (DESIGN-COMPUTE §7.8, Q-HARN-11).
func mcpContainerMailbox(network McpToolNetwork, accesses ...McpAccess) error {
	container, ok := network.(mcpContainerNetwork)
	if !ok {
		return nil
	}
	for _, access := range accesses {
		if access.Resource.Kind == sidecar.AclResourceRepo && network.RepoKind(access.Resource.RepoId) == protocol.RepoKind_REPO_KIND_MAILBOX {
			return container.McpContainerMailbox()
		}
	}
	return nil
}

// Refuses an unknown admission or one whose daemon's MCP socket serves an enclave that is no import's.
func mcpMailCalendarAdmissionCheck(row *bridge.SidecarRow, imported bool) error {
	if row == nil || row.GetRevokedAt() != 0 {
		return errMcpMailSwitchUnavailable
	}
	if admission, enclave := sidecar.ConfigRowEnclaveAdmission(row); enclave && !(imported && admission.Agents) {
		return errMcpMailCalendarEnclave
	}
	return nil
}

// The switch a read of the models key gives, as the file header's closed row reads it: an unreadable key holds the
// defaults, which would read on, so it is refused before its value is looked at.
func mcpMailSwitchOfKey(read *sidecar.HarnessModelsKeyRead, err error) error {
	switch {
	case err != nil || read == nil || read.Key == nil:
		return errMcpMailSwitchUnavailable
	case read.Unreadable:
		return errMcpMailSwitchUnreadable
	case !read.Key.McpMailOn():
		return errMcpMailOff
	}
	return nil
}

// nil where network's person lets MCP sessions read mail and calendars now, else the refusal; a network that reads no
// models key is refused.
func mcpMailSwitchOf(ctx context.Context, network any) error {
	reader, ok := network.(mcpMailSwitchNetwork)
	if !ok {
		return errMcpMailSwitchUnavailable
	}
	err := reader.McpMailSwitch(ctx)
	if err == nil {
		return nil
	}
	// the switch's own refusals pass as they are; any other error reads unavailable, so no cause reaches the session
	var mcpError *McpError
	if errors.As(err, &mcpError) {
		return mcpError
	}
	return errMcpMailSwitchUnavailable
}

// nil where call's network's person lets MCP sessions read mail and calendars now, else the refusal: what mail_list,
// mail_read, calendar_list and ur://mail's reads ask first, before anything is read.
func mcpMailSwitchCheck(ctx context.Context, call *McpCall) error {
	if call == nil {
		return errMcpNoCall
	}
	if outside := mcpOutsideOf(call); outside != nil && !mcpOutsideHasAreas(outside.access.Use, []sidecar.AssistantArea{sidecar.AssistantAreaMail}) {
		return errMcpOutsideArea
	}
	return mcpMailSwitchOf(ctx, call.Network)
}
