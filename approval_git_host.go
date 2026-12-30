//go:build !ios_extension

// The person's word for their agents' work with outside git hosts (DESIGN-THIRD-PASS.md entry 6, §57; CO-191, owner
// decision 1146), two kinds of version 5's device action (QD-1675):
//
//	33  git_repository_use  a repository an agent asks for: one that isn't on the person's list yet, one that isn't
//	                        allowed on their cloud computers, another one of the list in a session that has read
//	                        something untrusted, one they didn't choose for a scheduled program (git_host_open.go), or one
//	                        that a cloud computer can't open while no device of theirs answers it (git_host_cloud.go)
//	34  git_push            one push, whole: the repository, each ref's old and new commit, and what that changes
//	                        (approval_git_host_push.go)
//
// Both are the person's alone. The answer comes from an approval-capable device or by their presence, for one use: never
// from the safety classifier, a harness's own prompt, a schedule's standing approval or a rule. The body is the record
// itself in canonical JSON; the title, target and lines follow from it, so every device derives the card anew and
// withholds one that says anything else.

package sidecar

import (
	"crypto/sha256"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	gitRepositoryUseTool = "git_repository_use"
	gitPushTool          = "git_push"
)

// Whether the person alone decides on a kind, by their own act on a device or by presence.
func approvalPersonAlone(kind SidecarActionKind) bool {
	return kind == SidecarActionDeliveryReview || kind == SidecarActionGitRepositoryUse || kind == SidecarActionGitPush ||
		kind == SidecarActionAssistantUse || kind == SidecarActionGivenFolderChange || kind == SidecarActionRepositoryCreate
}

// Whether a decision is one the person made themselves, for one use.
func approvalPersonDecision(decision *StoredApprovalDecision) bool {
	return deliveryReviewPerson(decision)
}

// The device action of a record: its body, and the words derived from it.
func gitHostDeviceAction(tool string, title string, repository string, lines []string, record any) (*protocol.DeviceActionFields, error) {
	body, err := programActionCanonical(record)
	if err != nil {
		return nil, ErrCanonicalActionInvalid
	}
	digest := sha256.Sum256(body)
	return &protocol.DeviceActionFields{Tool: tool, Target: repository, Title: title, Lines: lines, Body: body, BodySha256: digest[:]}, nil
}

// An agent's use of a repository, as the person is asked about it.
type GitRepositoryUse struct {
	// The repository, by its name (GitHostAddress.Name).
	Repository string `json:"repository"`
	// The path as its host is sent it, where that isn't the name's own and the host may have a repository at each.
	Path   string           `json:"path,omitempty"`
	Reason GitHostAskReason `json:"reason"`
	// The other outside repositories the session has read, in order.
	AlsoRead []string `json:"also_read,omitempty"`
}

// Whether the record holds.
func (self *GitRepositoryUse) check(settings *GitHostSettings) error {
	if self == nil || !gitHostNameHolds(self.Repository, settings) || !gitHostAlsoReadHolds(self.AlsoRead, self.Repository, settings) {
		return ErrCanonicalActionInvalid
	}
	if self.Path != "" {
		address := gitHostNameAddress(self.Repository, settings)
		named := address.Path
		if address.Path = self.Path; self.Reason != GitHostAskFirst || self.Path == named || !address.valid(settings) || address.Name() != self.Repository {
			return ErrCanonicalActionInvalid
		}
	}
	switch self.Reason {
	case GitHostAskFirst, GitHostAskCloud, GitHostAskAgain, GitHostAskScheduled, GitHostAskAway:
		return nil
	}
	return ErrCanonicalActionInvalid
}

// The card's lines, the same on the device that asks and the one that answers.
func (self *GitRepositoryUse) Lines() []string {
	lines := []string{"Repository " + self.Repository}
	if self.Path != "" {
		lines = append(lines, "Path "+self.Path)
	}
	switch self.Reason {
	case GitHostAskFirst:
		lines = append(lines, "Your agents can read it from now on, until you remove it from your list", "Each push still asks you")
	case GitHostAskCloud:
		lines = append(lines, "Agents on your cloud computers can read it from now on", "What they read there can reach the internet")
	case GitHostAskAgain:
		lines = append(lines, "It's on your list, but this session has read text from outside, which can mislead an agent", "Allows it for this session")
	case GitHostAskScheduled:
		lines = append(lines, "It's on your list, but you didn't choose it for this scheduled program", "Allows it for this run. To allow it for every run, change the program's schedule")
	case GitHostAskAway:
		lines = append(lines, "Your cloud computers may use it, and one of them needs it now", "Your SSH key stays on your devices, and none of them answered. Keep the app open after you approve")
	}
	return append(lines, gitHostAlsoReadLines(self.AlsoRead)...)
}

// The action a device is asked to approve: letting agents use a repository.
func (self *GitRepositoryUse) deviceAction() (*protocol.DeviceActionFields, error) {
	if err := self.check(DefaultGitHostSettings()); err != nil {
		return nil, err
	}
	title := "Let agents use a git repository"
	switch self.Reason {
	case GitHostAskAgain:
		title = "Let this session use another git repository"
	case GitHostAskScheduled:
		title = "Let this run use another git repository"
	case GitHostAskAway:
		title = "Let a cloud computer use your SSH key for this repository"
	}
	return gitHostDeviceAction(gitRepositoryUseTool, title, self.Repository, self.Lines(), self)
}

// The action a person's yes to a repository is given for.
func NewGitRepositoryUseAction(use *GitRepositoryUse) (*StoredCanonicalAction, error) {
	device, err := use.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionGitRepositoryUse), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Reads a repository's use back, refusing one whose words don't follow from its body.
func parseGitRepositoryUse(action *protocol.DeviceActionFields) (*GitRepositoryUse, error) {
	use := &GitRepositoryUse{}
	if action == nil || programActionDecode(action.GetBody(), use) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	if expected, err := use.deviceAction(); err != nil || !proto.Equal(action, expected) {
		return nil, ErrCanonicalActionInvalid
	}
	return use, nil
}

// What the push's card is titled: the one thing no line below may soften.
func (self *GitHostPush) title() string {
	deletes := func(update GitHostRefUpdate) bool { return update.New == "" }
	replaces := func(update GitHostRefUpdate) bool { return 0 < update.ReplacedCount }
	switch {
	case slices.ContainsFunc(self.Updates, deletes):
		return "Delete on a git host"
	case slices.ContainsFunc(self.Updates, replaces):
		return "Push and replace commits"
	}
	return "Push to a git host"
}

// The action a device is asked to approve: a push to a git host.
func (self *GitHostPush) deviceAction() (*protocol.DeviceActionFields, error) {
	if err := self.check(DefaultGitHostSettings()); err != nil {
		return nil, ErrCanonicalActionInvalid
	}
	return gitHostDeviceAction(gitPushTool, self.title(), self.Repository, self.Lines(), self)
}

// The action a person's yes to a push is given for.
func NewGitPushAction(push *GitHostPush) (*StoredCanonicalAction, error) {
	device, err := push.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionGitPush), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Reads a push back, refusing one whose words don't follow from its body.
func parseGitPush(action *protocol.DeviceActionFields) (*GitHostPush, error) {
	push := &GitHostPush{}
	if action == nil || programActionDecode(action.GetBody(), push) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	if expected, err := push.deviceAction(); err != nil || !proto.Equal(action, expected) {
		return nil, ErrCanonicalActionInvalid
	}
	return push, nil
}
