//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// The review, preview and confirmed actions are private to a network's person. An attached process
// receives only the narrower thread tools and can never confirm a choice through the daemon.
package sidecar

import "context"

// Check caller ancestry before resolving the Harness. A claimed network or confirmation in JSON grants nothing.
func threadDaemonMethods(source *harnessDaemonSource) []*DaemonMethod {
	methods := []*DaemonMethod{}
	for _, name := range []string{ThreadDaemonList, ThreadDaemonWatch, ThreadDaemonPreview, ThreadDaemonApply, ThreadDaemonFolders, ThreadDaemonFolderCoverage, ThreadDaemonFolder, ThreadDaemonPolicies, ThreadDaemonRevoke, ThreadDaemonWeekly, ThreadDaemonAck} {
		confirmed := name == ThreadDaemonApply || name == ThreadDaemonFolder || name == ThreadDaemonRevoke || name == ThreadDaemonWeekly
		methods = append(methods, &DaemonMethod{Name: name, Network: true, Confirm: confirmed, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if confirmed && !call.Confirmed || source.underHarness == nil || source.underHarness(ctx, call) {
				return nil, ErrHarnessPersonOnly
			}
			p := &ThreadDaemonParams{}
			if err := harnessDaemonParams(call, p); err != nil {
				return nil, err
			}
			harness, err := source.harness(call)
			if err != nil {
				return nil, err
			}
			switch name {
			case ThreadDaemonWeekly:
				return nil, harness.SetThreadWeekly(p.Weekly, SidecarActConfirmed)
			case ThreadDaemonAck:
				return nil, harness.AcknowledgeThreadDigest(p.Notice)
			case ThreadDaemonList:
				return harness.ThreadReview(ctx)
			case ThreadDaemonWatch:
				return harness.WatchThreads(ctx, p.After)
			case ThreadDaemonPreview:
				return harness.PreviewThread(ctx, p.Choice)
			case ThreadDaemonApply:
				return nil, harness.ApplyThread(ctx, p.Choice, p.Digest, SidecarActConfirmed)
			case ThreadDaemonPolicies:
				if err := harness.SettleThreadFinishes(ctx); err != nil {
					return nil, err
				}
				return harness.ThreadFinishPolicies()
			case ThreadDaemonRevoke:
				if p.Policy == nil {
					return nil, ErrThreadInvalid
				}
				return nil, harness.RevokeThreadFinish(*p.Policy, SidecarActConfirmed)
			case ThreadDaemonFolder, ThreadDaemonFolderCoverage, ThreadDaemonFolders:
				monitor, err := harness.ThreadMonitor()
				if err != nil {
					return nil, err
				}
				if name == ThreadDaemonFolderCoverage {
					return monitor.FolderCoverage(ctx)
				}
				if name == ThreadDaemonFolders {
					return monitor.Folders(ctx)
				}
				if p.Folder == "" {
					return nil, ErrThreadFolderRefused
				}
				if p.Remove {
					return nil, monitor.RemoveFolder(ctx, p.Folder)
				}
				return nil, monitor.AddFolder(ctx, p.Folder)
			}
			return nil, ErrThreadInvalid
		}})
	}
	return methods
}
