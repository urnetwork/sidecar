//go:build !ios_extension

// The person's word for a change in a folder of their phone that they gave to their agents (DESIGN-COMPUTE.md §16.3;
// harness_given_folder.go), a kind of version 5's device action (QD-1675):
//
//	36  given_folder_change  an agent replaces or deletes a file there that its own session didn't make
//
// It is the person's alone, for one use: the answer comes from an approval-capable device or by their presence, never
// from the safety classifier, a harness's own prompt, a schedule's standing approval or a rule. The body names the exact
// contents that are taken away and that come, so a file that changed since the question is not touched. The title, target
// and lines follow from the body, and a device withholds a card that says anything else.

package sidecar

import (
	"encoding/hex"
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An agent's change of a file in a folder that the person gave (§16.3).
const SidecarActionGivenFolderChange SidecarActionKind = 36

const (
	givenFolderChangeTool = "given_folder_change"

	// what a card shows whole
	givenFolderNameByteCount = 255
	givenFolderPathByteCount = 1024
	// how often a session may ask for one same change
	givenFolderChangeAttemptCount = 16
)

// One file that is replaced or deleted, as the person is asked about it.
type GivenFolderChange struct {
	// The folder, by its id on the device that has it, and by the names the person knows it by.
	FolderId Id     `json:"folder_id"`
	Folder   string `json:"folder"`
	Place    string `json:"place,omitempty"`
	// The file, by its path in the folder.
	Path string `json:"path"`
	// What is there now.
	OldByteCount int64  `json:"old_byte_count"`
	OldSha256    string `json:"old_sha256"`
	// What takes its place, nothing where the file is deleted.
	Deletes      bool   `json:"deletes,omitempty"`
	NewByteCount int64  `json:"new_byte_count,omitempty"`
	NewSha256    string `json:"new_sha256,omitempty"`
	// How often the session was allowed this same change before.
	Attempt int `json:"attempt,omitempty"`
}

// Whether text can stand on a card as one name: it is short, and nothing in it hides or breaks a line.
func givenFolderText(text string, limit int) bool {
	return text != "" && len(text) <= limit && utf8.ValidString(text) && strings.TrimSpace(text) == text &&
		!strings.ContainsFunc(text, func(r rune) bool {
			return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'
		})
}

// Whether name is the one form of a file's path in a given folder: below it, with no component that leads elsewhere.
func givenFolderPathHolds(name string) bool {
	return givenFolderText(name, givenFolderPathByteCount) && name != "." && path.Clean(name) == name && !strings.ContainsAny(name, `\`) &&
		!strings.HasPrefix(name, "/") && name != ".." && !strings.HasPrefix(name, "../")
}

// Whether text is a SHA-256 in lower case.
func givenFolderHashHolds(text string) bool {
	hash, err := hex.DecodeString(text)
	return err == nil && len(hash) == 32 && strings.ToLower(text) == text
}

// Whether the record holds.
func (self *GivenFolderChange) check() error {
	switch {
	case self == nil, self.FolderId == (Id{}), !givenFolderText(self.Folder, givenFolderNameByteCount), !givenFolderPathHolds(self.Path),
		self.Place != "" && !givenFolderText(self.Place, givenFolderNameByteCount),
		self.OldByteCount < 0, !givenFolderHashHolds(self.OldSha256), self.Attempt < 0, givenFolderChangeAttemptCount <= self.Attempt:
		return ErrCanonicalActionInvalid
	case self.Deletes:
		if self.NewByteCount != 0 || self.NewSha256 != "" {
			return ErrCanonicalActionInvalid
		}
	case self.NewByteCount < 0, !givenFolderHashHolds(self.NewSha256), self.NewSha256 == self.OldSha256:
		return ErrCanonicalActionInvalid
	}
	return nil
}

// The folder as the person knows it.
func (self *GivenFolderChange) folderText() string {
	if self.Place == "" {
		return self.Folder
	}
	return self.Folder + " (" + self.Place + ")"
}

func (self *GivenFolderChange) title() string {
	if self.Deletes {
		return "Delete a file on this phone"
	}
	return "Replace a file on this phone"
}

// The card's lines, the same on the device that asks and the one that answers.
func (self *GivenFolderChange) Lines() []string {
	lines := []string{"Folder " + self.folderText(), "File " + self.Path, fmt.Sprintf("It has %d bytes now", self.OldByteCount)}
	if self.Deletes {
		lines = append(lines, "The file is deleted, and Sidecar keeps no copy")
	} else {
		lines = append(lines, fmt.Sprintf("Its new contents have %d bytes, and Sidecar keeps no copy of the old ones", self.NewByteCount))
	}
	if 0 < self.Attempt {
		lines = append(lines, "You allowed this session the same change before")
	}
	return lines
}

// The page's lines, in the place of the card's English ones. What approving does is said by its meanings
// (approval_meaning.go).
func (self *GivenFolderChange) pageLines() []*ApprovalLine {
	said := &approvalBodyLines{}
	said.text(ApprovalLineFolder, "folder.name", self.folderText())
	said.text(ApprovalLineFile, "file.path", self.Path).Outside = true
	size := func(byteCount int64) *ApprovalNoteValue {
		return &ApprovalNoteValue{Id: ApprovalLineFileSize, Kind: ApprovalValueSize, Number: byteCount}
	}
	if self.Deletes {
		said.add(ApprovalLineFileSize, "file.size", size(self.OldByteCount))
	} else {
		said.add(ApprovalLineFileSize, "file.size", size(self.NewByteCount))
		said.add(ApprovalLineWas, "was.file.size", size(self.OldByteCount))
		said.support("file.new_sha256", self.NewSha256)
	}
	said.support("file.old_sha256", self.OldSha256)
	said.support("folder.id", self.FolderId.String())
	if 0 < self.Attempt {
		said.support("file.attempt", fmt.Sprint(self.Attempt))
	}
	return said.lines
}

// The action a device is asked to approve.
func (self *GivenFolderChange) deviceAction() (*protocol.DeviceActionFields, error) {
	if err := self.check(); err != nil {
		return nil, err
	}
	return gitHostDeviceAction(givenFolderChangeTool, self.title(), self.folderText(), self.Lines(), self)
}

// The action a person's yes to the change is given for.
func NewGivenFolderChangeAction(change *GivenFolderChange) (*StoredCanonicalAction, error) {
	device, err := change.deviceAction()
	if err != nil {
		return nil, err
	}
	return NewCanonicalAction(&protocol.CanonicalAction{Kind: uint32(SidecarActionGivenFolderChange), Version: canonicalActionVersionCompute, DeviceAction: device})
}

// Reads a change back, refusing one whose words don't follow from its body.
func parseGivenFolderChange(action *protocol.DeviceActionFields) (*GivenFolderChange, error) {
	change := &GivenFolderChange{}
	if action == nil || programActionDecode(action.GetBody(), change) != nil {
		return nil, ErrCanonicalActionInvalid
	}
	if expected, err := change.deviceAction(); err != nil || !proto.Equal(action, expected) {
		return nil, ErrCanonicalActionInvalid
	}
	return change, nil
}
