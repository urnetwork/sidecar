//go:build !ios_extension && !sidecar_http

package sidecar

// What the key origin's sheet says of access to a repository by name that somebody gets or loses (harness_save_facts.go;
// owner decisions 1463 and 1490): whose, to which repository, what it allows and until when, from the statement's own bytes
// and this device's verified log. The repository's name is what the Team's directory shows, beside its id.

import (
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A RepoGrant's or a RepoRevoke's access. grant is nil for one that is taken back.
type repoAccessStatement struct {
	repoId  []byte
	subject []byte
	grant   *protocol.RepoGrant
}

// The access that message gives or takes back, nil for every other statement.
func repoAccessStatementOf(message proto.Message) *repoAccessStatement {
	switch message := message.(type) {
	case *protocol.RepoGrant:
		return &repoAccessStatement{repoId: message.GetRepoId(), subject: message.GetSubject(), grant: message}
	case *protocol.RepoRevoke:
		return &repoAccessStatement{repoId: message.GetRepoId(), subject: message.GetSubject()}
	}
	return nil
}

// Adds the lines of access. Nobody is asked about one whose repository, person or device this device can't name by its id.
func (self *Sidecar) addRepoAccessFacts(facts *harnessSaveFacts, view *TeamAccessView, names map[Id]string, access *repoAccessStatement) bool {
	repoId, repoErr := IdFromBytes(access.repoId)
	subject, subjectErr := IdFromBytes(access.subject)
	state, err := self.verifiedConfigState()
	if repoErr != nil || subjectErr != nil || err != nil {
		return false
	}
	if access.grant != nil {
		facts.part(HarnessSaveWordAccessGiven, "somebody gets access to a repository")
	} else {
		facts.part(HarnessSaveWordAccessTakenBack, "somebody's access to a repository ends")
	}
	facts.repository(self.directoryRepoTitle(repoId), repoId)
	memberId := subject
	if state.SidecarRow(subject) != nil {
		// one device alone, of the person whose it is, or of nobody
		facts.devices(ApprovalLineDevice, names, subject)
		memberId = state.memberIdOf(subject)
	}
	if memberId != (Id{}) {
		facts.person(view, memberId)
	}
	stands := self.standingRepoAccess(state, repoId, subject)
	if access.grant == nil {
		if stands != nil {
			facts.access(HarnessSaveFactAccess, stands.Role).until(stands.ExpiresMillis)
		}
		return true
	}
	facts.access(HarnessSaveFactAccess, access.grant.GetRole()).until(access.grant.GetExpires())
	if stands != nil {
		// one stands for each, so this takes its place
		facts.access(ApprovalLineWas, stands.Role)
	}
	return true
}

// The access by name that subject has now, as this device may read it; nil for none.
func (self *Sidecar) standingRepoAccess(state *ConfigState, repoId Id, subject Id) *RepoAccessRow {
	identity := self.Identity()
	if identity == nil {
		return nil
	}
	return state.repoAccessOf(repoId, subject, identity.SidecarId, clockOrReal(self.clock).Now())
}

// The name that the Team's directory shows for a repository, "" for none.
func (self *Sidecar) directoryRepoTitle(repoId Id) string {
	if client := self.Directory(); client != nil {
		if item, shown := client.RepoItem(repoId); shown {
			return item.Announcement.GetWhat().GetTitle()
		}
	}
	return ""
}

// Adds a repository by its id, and by the name that somebody chose for it, "" for none.
func (self *harnessSaveFacts) repository(name string, repoId Id) *harnessSaveFacts {
	return self.network(ApprovalLineRepository, name, repoId)
}

// Adds what access of role lets somebody do.
func (self *harnessSaveFacts) access(id string, role protocol.RepoGrantRole) *harnessSaveFacts {
	name := directoryStubAccess(DirectoryTargetKindRepo, uint32(role))
	self.word(id, id, harnessSaveWordAccess+name, name)
	return self
}
