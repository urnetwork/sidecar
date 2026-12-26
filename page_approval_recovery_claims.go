//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
)

// What the devices of pending say of themselves, and the members' addresses of the network's own policy.
func (self *PageApprovalChannel) recoveryClaims(ctx context.Context, pending []*SidecarApprovalItem) *pageRecoveryClaims {
	emails := self.sidecar.computeConfigMemberEmails()
	claims := &pageRecoveryClaims{deviceNames: map[Id]string{}, email: func(memberId Id) string {
		return sidecarClaimText(emails[memberId], sidecarAdmissionEmailCharacterCount)
	}}
	for approvalId, said := range self.sidecar.AdmissionClaims(ctx, pending) {
		claims.deviceNames[approvalId] = said.DeviceName
	}
	return claims
}
