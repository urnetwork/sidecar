//go:build !ios_extension

// The person's word for a new repository that an agent asks for (DESIGN-COMPUTE.md §16.3; CO-276; harness_tool_repository.go),
// a kind of version 5's device action (QD-1675):
//
//	37  repository_create  an agent asks for a new, empty repository under a name
//
// A press makes it, as if the person had made it themselves (git_repositories.go), and nothing else does: no classifier,
// no standing approval and no rule. The body holds the name and what the repository is for, which is all that an agent can
// ask. Who else sees it is for the person to say, who can also make it in their own way instead of saying yes, under
// another name if they like (Sidecar.MakeAskedRepository). The title, target and lines follow from the body, and a device
// withholds a card that says anything else.

package sidecar

import (
	"fmt"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	repositoryCreateTool = "repository_create"
	// how often a session may ask for a repository of one same name
	repositoryCreateAttemptCount = 16
)

// A new repository, as the person is asked about it.
type RepositoryCreate struct {
	Name string `json:"name"`
	// Whether it is for Git. Otherwise it holds files, each saved as it is written.
	Git bool `json:"git,omitempty"`
	// How often the session had this same answer before.
	Attempt int `json:"attempt,omitempty"`
}

// Whether the record holds.
func (self *RepositoryCreate) check() error {
	if self == nil || !givenFolderText(self.Name, DefaultGitHostSettings().RepositoryNameByteCount) || strings.ContainsAny(self.Name, `/\<>`) ||
		self.Name == "." || self.Name == ".." || strings.EqualFold(self.Name, ".git") || self.Attempt < 0 || repositoryCreateAttemptCount <= self.Attempt {
		return ErrCanonicalActionInvalid
	}
	return nil
}

// What the repository is for, in words.
func (self *RepositoryCreate) kindText() string {
	if self.Git {
		return "for Git, with commits and branches"
	}
	return "for files, each saved as it is written"
}

// The card's lines, the same on the device that asks and the one that answers.
func (self *RepositoryCreate) Lines() []string {
	lines := []string{"Name " + self.Name, "It is " + self.kindText(), "It is empty, and only you and your agents can open it"}
	if 0 < self.Attempt {
		lines = append(lines, "This session asked for one of this name before")
	}
	return lines
}

// The page's lines, in the place of the card's English ones. What approving does is said by its meanings
// (approval_meaning.go).
func (self *RepositoryCreate) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineRepository, "repository.name", self.Name).Outside = true
	if 0 < self.Attempt {
		said.support("repository.attempt", fmt.Sprint(self.Attempt))
	}
	return said.lines
}

// The action a device is asked to approve.
func (self *RepositoryCreate) deviceAction() (*protocol.DeviceActionFields, error) {
	if err := self.check(); err != nil {
		return nil, err
	}
	return gitHostDeviceAction(repositoryCreateTool, "Make a new repository", self.Name, self.Lines(), self)
}

// The action a person's yes to the repository is given for.
func NewRepositoryCreateAction(create *RepositoryCreate) (*StoredCanonicalAction, error) {
	device, err := create.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionRepositoryCreate), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Reads a request back, refusing one whose words don't follow from its body.
func parseRepositoryCreate(action *protocol.DeviceActionFields) (*RepositoryCreate, error) {
	create := &RepositoryCreate{}
	if action == nil || programActionDecode(action.GetBody(), create) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	if expected, err := create.deviceAction(); err != nil || !proto.Equal(action, expected) {
		return nil, ErrCanonicalActionInvalid
	}
	return create, nil
}
