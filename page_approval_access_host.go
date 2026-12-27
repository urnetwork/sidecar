//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
)

// See pageAccessHost, over the network's directory.
type pageDirectoryAccessHost struct {
	sidecar *Sidecar
}

// What the channel reads and decides requests by, on every leg that has a directory.
func newPageAccessHost(running *Sidecar) pageAccessHost {
	return &pageDirectoryAccessHost{sidecar: running}
}

// The teammates' requests for a repo that this device decides now, for a page to show; none where the network has no
// directory, SidecarDirectorySettings.AccessRequests is off, or the requests cannot be read.
func (self *Sidecar) PendingAccessRequests(ctx context.Context) []*PendingAccessRequest {
	client := self.Directory()
	if client == nil || !self.settings.Directory.AccessRequests {
		return nil
	}
	views, err := client.GetRequests(ctx, &DirectoryRequestFilter{Decidable: true})
	if err != nil {
		return nil
	}
	requests := pendingAccessRequestsOf(views, self.DirectoryRequestNames(ctx, views))
	for _, view := range views {
		i := slices.IndexFunc(requests, func(request *PendingAccessRequest) bool { return request.RequestId == view.RequestId })
		if 0 <= i {
			requests[i].Facts = self.accessRequestFacts(view.Request)
		}
	}
	return requests
}

// The requests for a repo that this device may decide, in the page's form; names are those of views, one for each.
func pendingAccessRequestsOf(views []*DirectoryRequestView, names []*DirectoryRequestNames) []*PendingAccessRequest {
	requests := []*PendingAccessRequest{}
	for i, view := range views {
		if !view.Decidable || view.TargetKind != DirectoryTargetKindRepo {
			continue
		}
		asked, name := view.Request, names[i]
		access := &PageApprovalAccess{
			RepoId: directoryStubId(asked.GetTarget().GetRepoId()), ProjectName: name.ProjectName,
			PersonName: name.MemberName, DeviceName: name.DeviceName,
			Subject: directoryStubId(asked.GetSubject()), OneDevice: !asked.GetSubjectIsMember(),
			Access: directoryStubAccess(view.TargetKind, asked.GetRole()), AskedUntilMillis: asked.GetGrantExpiresMillis(),
			AnswerUntilMillis: asked.GetNotAfterMillis(), FiledBy: directoryStubFiledBy(asked.GetFiledBy()),
			Tainted: asked.GetTainted(), Reason: asked.GetReason(),
		}
		if name.MemberId != (Id{}) {
			access.MemberId = name.MemberId.String()
		}
		if stands := name.Stands; stands != nil {
			access.StandsAccess = directoryStubAccess(DirectoryTargetKindRepo, uint32(stands.Role))
			access.StandsUntilMillis = stands.ExpiresMillis
		}
		requests = append(requests, &PendingAccessRequest{RequestId: view.RequestId, RequesterSidecarId: view.RequesterSidecarId, Access: access})
	}
	return requests
}

// See pageAccessHost.
func (self *pageDirectoryAccessHost) pending(ctx context.Context) []*PendingAccessRequest {
	return self.sidecar.PendingAccessRequests(ctx)
}

// See pageAccessHost.
func (self *pageDirectoryAccessHost) decide(ctx context.Context, args *DirectoryDecideArgs) error {
	client := self.sidecar.Directory()
	if client == nil {
		return ErrSidecarApprovalUnknown
	}
	_, err := client.Decide(ctx, args)
	return err
}
