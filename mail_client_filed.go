//go:build !ios_extension

package sidecar

import "context"

// The mail client for one act a person confirmed. Its group writes file what they sign by the act's own poster
// (Sidecar.ConfirmedStatements), as EnableFiledBy does, since a daemon's evs client files nothing by itself: `ur id
// group-create`, `group-add` and `group-rm`. Everything else is the client's own.
type MailClientFiledBy struct {
	*MailClient
	fileStatement EvsFileStatementFunction
}

// The client whose group writes are filed by fileStatement, nil for the binding's own.
func (self *MailClient) FiledBy(fileStatement EvsFileStatementFunction) *MailClientFiledBy {
	return &MailClientFiledBy{MailClient: self, fileStatement: fileStatement}
}

// MailClient.CreateGroup, filed by the act.
func (self *MailClientFiledBy) CreateGroup(ctx context.Context, args *MailCreateGroupArgs) (*EvsRepo, error) {
	return self.createGroup(ctx, args, self.fileStatement)
}

// MailClient.AddGroupMember, filed by the act.
func (self *MailClientFiledBy) AddGroupMember(ctx context.Context, group string, memberId Id) error {
	return self.addGroupMember(ctx, group, nil, memberId, self.fileStatement)
}

// MailClient.AddGroupMemberForRepo, filed by the act.
func (self *MailClientFiledBy) AddGroupMemberForRepo(ctx context.Context, group string, expectedGroupRepoId Id, memberId Id) error {
	return self.addGroupMember(ctx, group, &expectedGroupRepoId, memberId, self.fileStatement)
}

// MailClient.RemoveGroupMember, filed by the act.
func (self *MailClientFiledBy) RemoveGroupMember(ctx context.Context, group string, memberId Id) error {
	return self.removeGroupMember(ctx, group, nil, memberId, self.fileStatement)
}

// MailClient.RemoveGroupMemberForRepo, filed by the act.
func (self *MailClientFiledBy) RemoveGroupMemberForRepo(ctx context.Context, group string, expectedGroupRepoId Id, memberId Id) error {
	return self.removeGroupMember(ctx, group, &expectedGroupRepoId, memberId, self.fileStatement)
}
