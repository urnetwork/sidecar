//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// A directory's stubs in the forms that every tool answers (DESIGN-COMPUTE §31.5's table; CO-253).

package mcp

import "github.com/urnetwork/sidecar"

// One announcement. See sidecar.DirectoryStub.
type mcpDirectoryAnnouncementOut struct {
	AnnouncementId string `json:"announcement_id"`
	Kind           string `json:"kind"`
	Version        uint64 `json:"version"`
	Display        string `json:"display"`
	SidecarId      string `json:"sidecar_id"`
	MemberId       string `json:"member_id,omitempty"`
	Tainted        bool   `json:"tainted"`
	RenewedTime    string `json:"renewed_time,omitempty"`
	// When it ends.
	Expires string `json:"expires,omitempty"`
	RunId   string `json:"run_id,omitempty"`
	// As evs_repos has it, or id:<id> of one that this sidecar can't read.
	Repo              string                         `json:"repo,omitempty"`
	Requests          string                         `json:"requests,omitempty"`
	IdentifierTrust   string                         `json:"identifier_trust"`
	Identifiers       map[string]string              `json:"identifiers,omitempty"`
	Services          []sidecar.DirectoryStubService `json:"services,omitempty"`
	Matches           []string                       `json:"matches,omitempty"`
	UntrustedWithheld int                            `json:"untrusted_withheld"`
	Untrusted         map[string]string              `json:"untrusted,omitempty"`
}

func mcpDirectoryAnnouncement(call *McpCall, stub *sidecar.DirectoryStub) *mcpDirectoryAnnouncementOut {
	return &mcpDirectoryAnnouncementOut{
		AnnouncementId: sidecar.ToolIdTextOf(stub.AnnouncementId), Kind: stub.Kind, Version: stub.Version, Display: stub.Display,
		SidecarId: sidecar.ToolIdTextOf(stub.SidecarId), MemberId: sidecar.ToolIdTextOf(stub.MemberId), Tainted: stub.Tainted,
		RenewedTime: call.timeZone().MillisText(stub.RenewedMillis), Expires: call.timeZone().MillisText(stub.ExpiresMillis),
		RunId: sidecar.ToolIdTextOf(stub.RunId), Repo: mcpDirectoryRepo(call, stub.RepoId), Requests: stub.Requests, IdentifierTrust: stub.IdentifierTrust,
		Identifiers: stub.Identifiers, Services: stub.Services, Matches: stub.Matches, UntrustedWithheld: stub.UntrustedWithheld, Untrusted: stub.Untrusted,
	}
}

func mcpDirectoryRepo(call *McpCall, text string) string {
	repoId, err := sidecar.ParseId(text)
	if err != nil {
		return text
	}
	return call.evsPlaces().Repo(repoId)
}

// One decision on a request. See sidecar.DirectoryDecisionStub.
type mcpDirectoryDecisionOut struct {
	DeciderSidecarId string `json:"decider_sidecar_id"`
	Outcome          string `json:"outcome"`
	Eligible         bool   `json:"eligible"`
	Subject          string `json:"subject,omitempty"`
	// When the grant ends.
	Expires           string            `json:"expires,omitempty"`
	StatementPosition uint64            `json:"statement_position,omitempty"`
	UntrustedWithheld int               `json:"untrusted_withheld"`
	Untrusted         map[string]string `json:"untrusted,omitempty"`
}

// One request. See sidecar.DirectoryRequestStub.
type mcpDirectoryAskedOut struct {
	RequestId          string `json:"request_id"`
	RequesterSidecarId string `json:"requester_sidecar_id"`
	State              string `json:"state"`
	// repo, worker or socket, and the target as directory_request takes it after that word.
	TargetKind      string   `json:"target_kind"`
	Target          string   `json:"target"`
	TcpPorts        []uint32 `json:"tcp_ports,omitempty"`
	Subject         string   `json:"subject"`
	SubjectIsMember bool     `json:"subject_is_member"`
	Access          string   `json:"access"`
	// When the grant ends.
	Expires string `json:"expires,omitempty"`
	// When the request lapses.
	NotAfter          string                     `json:"not_after,omitempty"`
	FiledBy           string                     `json:"filed_by"`
	Endorsement       string                     `json:"endorsement,omitempty"`
	Tainted           bool                       `json:"tainted"`
	Mine              bool                       `json:"mine"`
	Decidable         bool                       `json:"decidable"`
	Decisions         []*mcpDirectoryDecisionOut `json:"decisions,omitempty"`
	UntrustedWithheld int                        `json:"untrusted_withheld"`
	Untrusted         map[string]string          `json:"untrusted,omitempty"`
}

func mcpDirectoryAsked(call *McpCall, stub *sidecar.DirectoryRequestStub) *mcpDirectoryAskedOut {
	out := &mcpDirectoryAskedOut{
		RequestId: sidecar.ToolIdTextOf(stub.RequestId), RequesterSidecarId: sidecar.ToolIdTextOf(stub.RequesterSidecarId), State: stub.State,
		TargetKind: stub.TargetKind, Target: sidecar.ToolIdTextOf(stub.Target), TcpPorts: stub.TcpPorts, Subject: sidecar.ToolIdTextOf(stub.Subject),
		SubjectIsMember: stub.SubjectIsMember, Access: stub.Access, Expires: call.timeZone().MillisText(stub.GrantExpiresMillis),
		NotAfter: call.timeZone().MillisText(stub.NotAfterMillis), FiledBy: stub.FiledBy, Endorsement: stub.Endorsement, Tainted: stub.Tainted, Mine: stub.Mine,
		Decidable: stub.Decidable, UntrustedWithheld: stub.UntrustedWithheld, Untrusted: stub.Untrusted,
	}
	if stub.TargetKind == "repo" {
		out.Target = mcpDirectoryRepo(call, stub.Target)
	}
	for _, decision := range stub.Decisions {
		out.Decisions = append(out.Decisions, &mcpDirectoryDecisionOut{
			DeciderSidecarId: sidecar.ToolIdTextOf(decision.DeciderSidecarId), Outcome: decision.Outcome, Eligible: decision.Eligible,
			Subject: sidecar.ToolIdTextOf(decision.Subject), Expires: call.timeZone().MillisText(decision.GrantExpiresMillis),
			StatementPosition: decision.StatementPosition, UntrustedWithheld: decision.UntrustedWithheld, Untrusted: decision.Untrusted,
		})
	}
	return out
}
