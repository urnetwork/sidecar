//go:build !sidecar_http && !ios_extension

// A policy save's preview (AclSavePreview; §8.8's Saving) in JSON, as the daemon answers ur acl push and the
// sdk answers an app, so a person reads alike what they are about to sign wherever they confirm it. Ids are text,
// and the emails go no further than the person's own devices.
//
// Beside it stand the bodies of the daemon's policy methods, acl.show, acl.test, acl.push.plan and acl.push (sidecar/cli's
// cmd_acl.go), which the sdk calls for an app over a daemon and answers itself over the core.

package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// A policy document as the methods carry it; acl.show takes the network alone.
type AclPolicyRequest struct {
	// The daemon's network, where it hosts several: an app names its own, as it sits in no folder whose .ur would. Empty
	// for that .ur's network, or for the only one hosted.
	Network string `json:"network,omitempty"`
	Source  string `json:"source"`
	// The members its emails are, which a plan's need_members asks for and the writer holds to the verified log.
	Members map[string]Id `json:"members,omitempty"`
	// A save's: the digest of the preview the person confirmed, hex.
	Digest string `json:"digest,omitempty"`
}

// The digest of the preview the person confirmed. ErrAclSaveUnconfirmed without one.
func (self *AclPolicyRequest) PlanDigest() ([sha256.Size]byte, error) {
	digest, err := hex.DecodeString(self.Digest)
	if err != nil || len(digest) != sha256.Size {
		return [sha256.Size]byte{}, fmt.Errorf("%w: no preview digest", ErrAclSaveUnconfirmed)
	}
	return [sha256.Size]byte(digest), nil
}

// One failing check, by index, with the activated grant whose sealed detail did not open, hex, for a check it left
// indeterminate or kept from an accept (QD-1164).
type AclPolicyTestFailureAnswer struct {
	Test    int    `json:"test"`
	List    string `json:"list"`
	Check   int    `json:"check"`
	Reason  string `json:"reason"`
	GrantId string `json:"grant_id,omitempty"`
}

// A run of a document's tests.
type AclPolicyTestAnswer struct {
	TestCount     int                           `json:"test_count"`
	CheckCount    int                           `json:"check_count"`
	Failures      []*AclPolicyTestFailureAnswer `json:"failures,omitempty"`
	DocumentAlone bool                          `json:"document_alone,omitempty"`
}

// The run as it is answered.
func (self *AclPolicyTestReport) Answer() *AclPolicyTestAnswer {
	answer := &AclPolicyTestAnswer{TestCount: self.TestCount, CheckCount: self.CheckCount, DocumentAlone: self.DocumentAlone}
	for _, failure := range self.Failures {
		row := &AclPolicyTestFailureAnswer{Test: failure.Test, List: failure.List, Check: failure.Check, Reason: failure.Reason}
		if failure.GrantId != nil {
			row.GrantId = hex.EncodeToString(failure.GrantId)
		}
		answer.Failures = append(answer.Failures, row)
	}
	return answer
}

// A save's plan, or in need_members the emails it has to be told the members of.
type AclPolicyPlanAnswer struct {
	NeedMembers []string `json:"need_members,omitempty"`
	// The device can show the preview and not save it.
	PreviewOnly bool                 `json:"preview_only,omitempty"`
	Digest      string               `json:"digest"`
	Tests       *AclPolicyTestAnswer `json:"tests"`
	AclSavePreviewAnswer
	// What the save would leave out of the current head, and what others pushed that it would publish too; empty for none.
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
	Pending []*ConfigLeftOutRecord `json:"pending,omitempty"`
	// What the save does to the addresses of the Team's devices, where it changes a role (acl_save_address_moves.go).
	AddressMoves *TeamAddressMovesAnswer `json:"address_moves,omitempty"`
	// Whom the save lets in and shuts out, as a change by edits shows it; a count of -1 where that couldn't be worked out.
	Effects     []*AclPolicyEffect  `json:"effects,omitempty"`
	EffectCount int                 `json:"effect_count,omitempty"`
	Warnings    []*AclPolicyWarning `json:"warnings,omitempty"`
}

// The plan as it is answered.
func (self *AclSavePlan) Answer() *AclPolicyPlanAnswer {
	return &AclPolicyPlanAnswer{
		Digest: hex.EncodeToString(self.Digest[:]), Tests: self.Tests.Answer(), PreviewOnly: self.PreviewOnly, AclSavePreviewAnswer: *self.Preview.Answer(),
		LeftOut: self.LeftOut, Pending: self.Pending, Effects: self.Effects, EffectCount: self.EffectCount, Warnings: self.Warnings,
		AddressMoves: self.AddressMoves.Answer(),
	}
}

// A plan's answer from what planning returned: a document whose emails need their members is an answer, not a failure.
func AclPolicyPlanAnswerOf(plan *AclSavePlan, err error) (*AclPolicyPlanAnswer, error) {
	var lookup *AclMemberLookupRequired
	if errors.As(err, &lookup) {
		return &AclPolicyPlanAnswer{NeedMembers: lookup.Emails}, nil
	}
	if err != nil {
		return nil, err
	}
	return plan.Answer(), nil
}

// The saved policy's base: its position in the log.
type AclPolicySaveAnswer struct {
	EntryVersion uint64 `json:"n"`
	// The records a save left out of the head, signed by a device that may not sign them; empty for none.
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
}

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
	// What a changed programs.share does to the programs already shared, empty for none.
	ProgramsShare string `json:"programs_share,omitempty"`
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
	answer := &AclSavePreviewAnswer{RulesAdded: aclSaveIdTexts(self.RulesAdded), RulesRemoved: aclSaveIdTexts(self.RulesRemoved), ProgramsShare: self.ProgramsShare}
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
