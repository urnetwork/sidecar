//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "time"

// What allowsSponsorAttach answers where the document has no ssh rule for the enclave.
var ErrAclEnclaveNoRuleForTest = errAclEnclaveNoRule

// Whether a document's ssh rules let the sponsor's device into this incarnation of their enclave as user, for tests of
// package sidecar_test, whose networks stand in sidecartest.
func (self *AclState) AllowsSponsorAttachForTest(local *AclLocalPolicy, device Id, incarnation Id, enclaveId Id, user string, now time.Time) error {
	_, err := self.allowsSponsorAttach(local, AclSidecarSubject(device), AclSidecarSubject(incarnation), enclaveId, user, nil, now)
	return err
}
