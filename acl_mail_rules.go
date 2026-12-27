// The default policies' mail rules (§15.5, §15.8; owner decisions 1151, 1152, 1224), an authorization feature
// (DESIGN-COMPUTE §16.6), mail_rules: who may make, send as and receive for a mail address, and how a device asks to
// receive a network's mail.
//
//	implicit  acl_implicit_mail.hujson, the feature's fragment, which a network with no document compiles after the
//	          frozen implicit document once a base turns the feature on. The implicit document itself never changes:
//	          every reader compiles each base's rows again and stops at a base whose rows it compiles otherwise
//	          (CheckConfigHead), so a rule added to it would stop every network whose last base an earlier release
//	          wrote
//	Team      its starting document holds the same rules in its mail_rules blocks (AclTeamStartDocumentFor). A document
//	          saved before the feature names none, and its Team adds them
//	forms     mail:autogroup:self (aclMailOwnName) and mail:autogroup:groups (aclMailGroupsName) compile only while the
//	          feature is on, so an earlier release holds at the base that turns it on and never meets a form it cannot
//	          read
//	older     a network made before the feature works as it did until an Owner or Admin turns it on: no member holds an
//	          address of their own, and a receiver asks under the implicit document's first request, a week at a time
//
// On every leg, since every reader of the log compiles these rows: root Id, no connect type.

package sidecar

import (
	_ "embed"

	"github.com/urnetwork/sidecar/protocol"
)

//go:embed acl_implicit_mail.hujson
var aclImplicitMailFragment []byte

// This build implements the mail_rules feature: every reader here compiles its fragment and the two address forms past
// the base that turns it on, and refuses the forms before it.
func init() {
	registerAuthFeature(AuthFeatureMailRules, aclImplicitMailFragment)
}

// A mail: resource's target, mail_send, which names no alias. The two forms over where an address leads need
// mail_rules (§16.6's before row).
func (self *aclCompiler) mailTargets(resource AclResource) ([]*protocol.AclTarget, error) {
	if (resource.Name == aclMailOwnName || resource.Name == aclMailGroupsName) && self.input.AuthFeatures&AuthFeatureMailRules == 0 {
		return nil, aclCompileRefusal("mail:%s while the network's mail_rules feature is off", resource.Name)
	}
	return []*protocol.AclTarget{{MailSend: true}}, nil
}
