//go:build !ios_extension

// The person's word for a new repository that an agent asks for (DESIGN-COMPUTE.md §16.3; CO-276; harness_tool_repository.go),
// a kind of version 5's device action (QD-1675):
//
//	37  repository_create  an agent asks for a new, empty repository under a name
//
// A press makes it, as if the person had made it themselves (git_repositories.go), and nothing else does: no classifier,
// no standing approval and no rule. The body holds the name and what the repository is for, which is all that an agent can
// ask. Who else sees it is for the person to say, who can also make it in their own way instead of saying yes, under
// another name if they like (Sidecar.MakeAskedRepository). Where the session had read from outside before it asked, the body
// says what, since the wish may come from there. The title, target and lines follow from the body, and a device
// withholds a card that says anything else.

package sidecar

import (
	"fmt"
	"slices"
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
	// Why the session counted as one that had read from outside, as it asked. Sorted, each once, and none for one that hadn't.
	Reasons []RunTaintReason `json:"reasons,omitempty"`
}

// What a session had read, by the reason that marks it, where the card says it in English.
var repositoryCreateReasonTexts = map[RunTaintReason]string{
	RunTaintUntrustedData: "text that others wrote, as in a mail or a shared file",
	RunTaintWebTool:       "the web",
	RunTaintInherited:     "what another session of the same program read",
	RunTaintFileMissing:   "something that is no longer on record",
}

// The reasons as a request holds them. One that no card has words for counts as reading what others wrote.
func repositoryCreateReasons(reasons []RunTaintReason) []RunTaintReason {
	held := []RunTaintReason{}
	for _, reason := range reasons {
		if approvalLineReasons[string(reason)] == "" {
			reason = RunTaintUntrustedData
		}
		held = append(held, reason)
	}
	slices.Sort(held)
	return slices.Compact(held)
}

// Whether the record holds.
func (self *RepositoryCreate) check() error {
	if self == nil || !givenFolderText(self.Name, DefaultGitHostSettings().RepositoryNameByteCount) || strings.ContainsAny(self.Name, `/\<>`) ||
		self.Name == "." || self.Name == ".." || strings.EqualFold(self.Name, ".git") || self.Attempt < 0 || repositoryCreateAttemptCount <= self.Attempt {
		return ErrCanonicalActionInvalid
	}
	if !slices.Equal(self.Reasons, repositoryCreateReasons(self.Reasons)) {
		return ErrCanonicalActionInvalid
	}
	return nil
}

// What the session had read before it asked, in English; "" for nothing from outside.
func (self *RepositoryCreate) readText() string {
	texts := []string{}
	for _, reason := range self.Reasons {
		text, ok := repositoryCreateReasonTexts[reason]
		if !ok {
			text = "something that nobody checked"
		}
		if !slices.Contains(texts, text) {
			texts = append(texts, text)
		}
	}
	return strings.Join(texts, ", and ")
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
	if read := self.readText(); read != "" {
		lines = append(lines, "The wish may not be the agent's own. Before it asked, it had read "+read)
	}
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
	if 0 < len(self.Reasons) {
		words := []*ApprovalNoteValue{}
		for _, reason := range self.Reasons {
			words = append(words, &ApprovalNoteValue{Id: approvalLineReasons[string(reason)], Kind: ApprovalValueWord, Text: string(reason)})
		}
		said.add(ApprovalLineWhy, "repository.reasons", words...)
	}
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
