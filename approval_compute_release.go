//go:build !ios_extension

// A release (kind 24) names exact refs, never text supplied by an agent.
// The approving sponsor must independently read and display each whole
// version for the same request, including its writer and taint.
package sidecar

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Field 45 selects this form of kind 24 and its own effect lookup.
const harnessReleaseTool = "enclave_release"

// One independent read by this approving device. It is used only for the
// local display, never placed in a public status or the signed request.
type approvalReleaseVersion struct {
	RepoId   Id
	PushId   Id
	Path     string
	Version  uint64
	WriterId Id
	AgentId  Id
	RunId    Id
	Tainted  bool
	Text     string
}

// Only a device that can verify the exact requested push can render this form.
type approvalReleaseReader interface {
	approvalReleaseVersions(request *StoredApprovalRequest) ([]*approvalReleaseVersion, error)
}

// Check the whole group before displaying any of it. A substituted,
// unverified or incomplete read cannot leave a partly approvable card.
func (self *approvalComputeRenderer) release(request *StoredApprovalRequest, lines ApprovalComputeDisclosureLines) {
	reader, ok := lines.(approvalReleaseReader)
	refs := self.action.GetSend().GetRefs()
	if !ok || self.action.GetTool() != harnessReleaseTool || len(refs) == 0 || len(refs) > self.settings.ListMaxCount {
		self.withhold(ApprovalNoteRequestUnread, "a release's versions are shown with their writer, taint and whole text only where this device reads them")
		return
	}
	versions, err := reader.approvalReleaseVersions(request)
	if err != nil || len(versions) != len(refs) {
		self.withhold(ApprovalNoteRequestUnread, "the sponsor's device could not verify every held version")
		return
	}
	seen := map[approvalReleaseKey]bool{}
	for index, version := range versions {
		ref := refs[index]
		if version == nil || version.Version == 0 || version.PushId == (Id{}) || version.RepoId == (Id{}) || version.WriterId == (Id{}) ||
			version.RunId == (Id{}) || version.AgentId == (Id{}) || !version.Tainted ||
			!bytes.Equal(version.RepoId.Bytes(), ref.GetRepoId()) || version.Path != ref.GetPath() || version.Version != ref.GetVersion() ||
			!bytes.Equal(version.RunId.Bytes(), request.Request.GetRunId()) || !bytes.Equal(version.AgentId.Bytes(), request.Request.GetAgentId()) ||
			index > 0 && version.WriterId != versions[0].WriterId || !utf8.ValidString(version.Text) ||
			strings.IndexByte(version.Text, 0) >= 0 || len(version.Text) > self.settings.TextMaxByteCount {
			self.withhold(ApprovalNoteRequestMismatch, "a held version or its complete text does not match this release")
			return
		}
		key := approvalReleaseKey{repo: version.RepoId, path: version.Path, version: version.Version}
		if seen[key] {
			self.withhold(ApprovalNoteRequestMismatch, "a held version is named more than once")
			return
		}
		seen[key] = true
	}
	for index, version := range versions {
		prefix := fmt.Sprintf("release[%d]", index)
		if 1 < len(versions) {
			self.entry = index + 1
		}
		self.fieldSaying(ApprovalLineDevice, prefix+".writer", version.WriterId.String(),
			&ApprovalNoteValue{Id: ApprovalLineDevice, Kind: ApprovalValueDevice, Text: version.WriterId.String()})
		self.fieldSaying(ApprovalLineTainted, prefix+".tainted", "true", &ApprovalNoteValue{Id: ApprovalWordYes, Kind: ApprovalValueWord, Text: "true"})
		self.section(prefix+".text", "Held version, untrusted text", version.Text)
		self.sectionLine(ApprovalLineFileText)
	}
	self.entry = 0
}

// A path version within the repository named by field 46.
type approvalReleaseKey struct {
	repo    Id
	path    string
	version uint64
}
