//go:build !sidecar_http && !js && !ios_extension

package sidecar

import "context"

// One pass over groups on running. refuse answers the error with which one person's leave fails before it is signed, nil
// for one that is signed as always.
func LeaveDirectoryRolesForTest(ctx context.Context, running *Sidecar, groups *DirectoryGroups, refuse func(memberId Id) error) (*DirectoryRolesPass, error) {
	return running.leaveDirectoryRolesBy(ctx, groups, DefaultDirectoryRolesSettings(), func(ctx context.Context, role ConfigFollowRole, memberId Id) error {
		if err := refuse(memberId); err != nil {
			return err
		}
		return running.signRoleLeave(ctx, role, memberId)
	})
}
