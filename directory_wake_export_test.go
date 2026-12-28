//go:build !ios_extension && !sidecar_http && !js

package sidecar

import "context"

// What wakes a closed phone for this client's requests.
func (self *DirectoryAccessRequests) WakePathsForTest(ctx context.Context) (Id, []string, error) {
	return self.wakePaths(ctx)
}

func (self *DirectoryAccessRequests) FollowWakePathsForTest(follower func(ctx context.Context)) {
	self.followWakePaths(follower)
}

// Runs hook as the upkeep after a sync.
func (self *DirectoryClient) AddSyncHookForTest(hook func(ctx context.Context)) {
	self.addSyncHook(hook)
}
