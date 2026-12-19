//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"fmt"
)

// Exercise the real runner with an isolated EVS client's ephemeral fixture authority.
func MemberThreadFinishForTest(args *GitEvsArgs, client Id, version *ThreadVersion) ThreadFinishRunner {
	return &threadMemberFinish{settings: DefaultThreadSettings(), access: func(ctx context.Context, v *ThreadVersion) (*GitEvsArgs, Id, error) {
		if v != version {
			return nil, Id{}, ErrSidecarApprovalAuthority
		}
		return args, client, nil
	}}
}

// Round-trip one authenticated run branch and check that stale reviews and a second Restore cannot move it.
func MemberThreadDropForTest(ctx context.Context, args *GitEvsArgs, client Id, t *Thread) error {
	holder := &threadDropLocal{settings: DefaultThreadSettings(), member: func(context.Context, *Thread) (*GitEvsArgs, Id, error) { return args, client, nil }}
	s, err := holder.inspect(ctx, t)
	if err != nil {
		return fmt.Errorf("inspect: %w", err)
	}
	if len(s.Loss.Commits) != 1 || s.Loss.Tip != t.Where.Oid.String() {
		return ErrThreadInvalid
	}
	stale := *s
	stale.BranchVersion++
	if err := holder.remove(ctx, t, &stale); err == nil {
		return ErrThreadInvalid
	}
	if err := holder.remove(ctx, t, s); err != nil {
		return fmt.Errorf("remove: %w", err)
	}
	if err := holder.restorable(ctx, t, s); err != nil {
		return fmt.Errorf("restore preview: %w", err)
	}
	if _, err := holder.inspect(ctx, t); err == nil {
		return ErrThreadInvalid
	}
	if err := holder.restore(ctx, t, s); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	if err := holder.restore(ctx, t, s); err == nil {
		return ErrThreadInvalid
	}
	if err := holder.remove(ctx, t, s); err == nil {
		return ErrThreadInvalid
	}
	return nil
}
