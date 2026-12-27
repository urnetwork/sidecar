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
	if access.grant != nil {
		facts.access(access.grant.GetRole()).until(access.grant.GetExpires())
	} else if identity := self.Identity(); identity != nil {
		// what they have now
		if stands := state.repoAccessOf(repoId, subject, identity.SidecarId, clockOrReal(self.clock).Now()); stands != nil {
			facts.access(stands.Role).until(stands.ExpiresMillis)
		}
	}
	return true
}

// What the sheet says before a teammate's request for a repository is answered: the access as it was asked for, and what the
// person who asks wrote. Nil where this device can't say whose access to what it is.
func (self *Sidecar) accessRequestFacts(asked *protocol.DirectoryRequest) []*ApprovalLine {
	facts := &harnessSaveFacts{}
	if !self.addRepoAccessFacts(facts, self.factsView(), self.deviceNames(), &repoAccessStatement{
		repoId: asked.GetTarget().GetRepoId(), subject: asked.GetSubject(),
		grant: &protocol.RepoGrant{Role: protocol.RepoGrantRole(asked.GetRole()), Expires: asked.GetGrantExpiresMillis()},
	}) {
		return nil
	}
	if asked.GetReason() != "" {
		facts.whole(HarnessSaveFactReason, asked.GetReason())
	}
	return facts.made()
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
func (self *harnessSaveFacts) access(role protocol.RepoGrantRole) *harnessSaveFacts {
	name := directoryStubAccess(DirectoryTargetKindRepo, uint32(role))
	self.word(HarnessSaveFactAccess, HarnessSaveFactAccess, harnessSaveWordAccess+name, name)
	return self
}
