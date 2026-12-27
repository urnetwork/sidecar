package sidecar

// What an act that waits for the person's key is about to sign, for the page Worker's prompt to say it (DESIGN.md
// §18.8's sheets). A SidecarPresenceCheck gets the act's countersigned bytes alone, a hash of everything, so the act
// notes its statements by those bytes while its check runs.

import (
	"crypto/sha256"
	"strings"
	"sync"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One statement of such an act: its type's name without SIGNED_, in lower case, and whom it names, where it does.
type PresenceActSign struct {
	Type      string `json:"type"`
	SidecarId string `json:"sidecar_id,omitempty"`
	// the device's name in the config, which its owner chose; empty where this device knows none
	SidecarName string `json:"sidecar_name,omitempty"`
	MemberId    string `json:"member_id,omitempty"`
}

// What an act is said to be: its statements, and the lines of what they do (harness_save_facts.go), nil for none. The lines
// are made where they are asked for, since an app's own sheet doesn't.
type presenceAct struct {
	signs []PresenceActSign
	facts func() []*ApprovalLine
}

// The acts whose check runs now, by the SHA-256 of their countersigned bytes. The zero value is ready.
type presenceActSigns struct {
	stateLock sync.Mutex
	acts      map[[sha256.Size]byte]presenceAct
}

// Notes an act until the caller runs what it answers, once its check ended.
func (self *presenceActSigns) note(countersigned []byte, facts func() []*ApprovalLine, statements ...PresenceActSign) func() {
	key := sha256.Sum256(countersigned)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.acts == nil {
		self.acts = map[[sha256.Size]byte]presenceAct{}
	}
	self.acts[key] = presenceAct{signs: statements, facts: facts}
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.acts, key)
	}
}

// The statements of the act with these countersigned bytes, nil for bytes that no act noted.
func (self *presenceActSigns) of(countersigned []byte) []PresenceActSign {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.acts[sha256.Sum256(countersigned)].signs
}

// The lines of what the act with these countersigned bytes does, nil for bytes that no act noted.
func (self *presenceActSigns) factsOf(countersigned []byte) []*ApprovalLine {
	self.stateLock.Lock()
	facts := self.acts[sha256.Sum256(countersigned)].facts
	self.stateLock.Unlock()
	if facts == nil {
		return nil
	}
	return facts()
}

// How a statement of signedType with body under purpose is named to the person.
func presenceActSignOf(purpose string, signedType bridge.SignedType, body []byte) PresenceActSign {
	sign := PresenceActSign{Type: strings.ToLower(strings.TrimPrefix(signedType.String(), "SIGNED_"))}
	statement, err := ParseConfigStatement(purpose, signedType, body)
	if err != nil {
		// no config statement, and its type says what it is
		return sign
	}
	named := func(field protoreflect.Name) string {
		message := statement.ProtoReflect()
		descriptor := message.Descriptor().Fields().ByName(field)
		if descriptor == nil || descriptor.Kind() != protoreflect.BytesKind || descriptor.IsList() {
			return ""
		}
		id, err := IdFromBytes(message.Get(descriptor).Bytes())
		if err != nil {
			return ""
		}
		return id.String()
	}
	sign.SidecarId = named("sidecar_id")
	sign.MemberId = named("member_id")
	return sign
}
