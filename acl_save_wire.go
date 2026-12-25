//go:build !sidecar_http && !ios_extension

// A policy save's preview (AclSavePreview; §8.8's Saving) in JSON, as the daemon answers ur acl push and ur admin roles
// and the sdk answers an app, so a person reads alike what they are about to sign wherever they confirm it. Ids are text,
// and the emails go no further than the person's own devices.

package sidecar

import (
	"strings"
)

// One repo's readers before and after.
type AclSaveReaderChangeAnswer struct {
	RepoId  string   `json:"repo_id"`
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
}

// One repo that cannot seat a reader.
type AclUnseatedRepoAnswer struct {
	RepoId      string   `json:"repo_id"`
	ReaderCount int      `json:"reader_count"`
	SidecarIds  []string `json:"sidecar_ids,omitempty"`
}

// One new or changed resolve row.
type AclSaveResolutionAnswer struct {
	Kind          string   `json:"kind"`
	Text          string   `json:"text"`
	Id            string   `json:"id"`
	PreviousId    string   `json:"previous_id,omitempty"`
	Role          string   `json:"role,omitempty"`
	SidecarIds    []string `json:"sidecar_ids,omitempty"`
	MemberUnknown bool     `json:"member_unknown,omitempty"`
}

// An ssh rule that lets nobody into the enclaves it names, as its check cannot be made yet.
type AclEnclaveCheckAnswer struct {
	Dst   []string `json:"dst"`
	Users []string `json:"users"`
	Check string   `json:"check"`
}

// A save's preview.
type AclSavePreviewAnswer struct {
	Readers       []*AclSaveReaderChangeAnswer `json:"readers,omitempty"`
	Unseated      []*AclUnseatedRepoAnswer     `json:"unseated,omitempty"`
	EnclaveChecks []*AclEnclaveCheckAnswer     `json:"enclave_checks,omitempty"`
	Resolutions   []*AclSaveResolutionAnswer   `json:"resolutions,omitempty"`
	RulesAdded    []string                     `json:"rules_added,omitempty"`
	RulesRemoved  []string                     `json:"rules_removed,omitempty"`
}

// Ids as text.
func aclSaveIdTexts(ids []Id) []string {
	texts := make([]string, 0, len(ids))
	for _, id := range ids {
		texts = append(texts, id.String())
	}
	return texts
}

// The preview as it is answered.
func (self *AclSavePreview) Answer() *AclSavePreviewAnswer {
	answer := &AclSavePreviewAnswer{RulesAdded: aclSaveIdTexts(self.RulesAdded), RulesRemoved: aclSaveIdTexts(self.RulesRemoved)}
	for _, change := range self.Readers {
		answer.Readers = append(answer.Readers, &AclSaveReaderChangeAnswer{RepoId: change.RepoId.String(), Added: aclSaveIdTexts(change.Added), Removed: aclSaveIdTexts(change.Removed)})
	}
	for _, unseated := range self.Unseated {
		answer.Unseated = append(answer.Unseated, &AclUnseatedRepoAnswer{RepoId: unseated.RepoId.String(), ReaderCount: unseated.ReaderCount, SidecarIds: aclSaveIdTexts(unseated.SidecarIds)})
	}
	for _, check := range self.EnclaveChecks {
		answer.EnclaveChecks = append(answer.EnclaveChecks, &AclEnclaveCheckAnswer{Dst: check.Dst, Users: check.Users, Check: check.Check.String()})
	}
	for _, resolution := range self.Resolutions {
		row := &AclSaveResolutionAnswer{Kind: resolution.Kind, Text: resolution.Text, Id: resolution.Id.String(), SidecarIds: aclSaveIdTexts(resolution.SidecarIds), MemberUnknown: resolution.MemberUnknown}
		if resolution.PreviousId != (Id{}) {
			row.PreviousId = resolution.PreviousId.String()
		}
		if resolution.Kind == "client" && resolution.Id == (Id{}) {
			row.Id = ""
		}
		if resolution.Kind == "user" && !resolution.MemberUnknown {
			row.Role = strings.ToLower(strings.TrimPrefix(resolution.Role.String(), "MEMBER_ROLE_"))
		}
		answer.Resolutions = append(answer.Resolutions, row)
	}
	return answer
}
