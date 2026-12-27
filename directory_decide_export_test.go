package sidecar

import "context"

// Has the directory sync at each ask alone, as an app's host with no loop does.
func SetDirectorySyncOnAsk(client *DirectoryClient) {
	client.setSyncOnAsk(true)
}

// Has the directory go on with the decision that signed grant, as it does once another post of it was answered.
func TakeUpDirectoryGrant(ctx context.Context, client *DirectoryClient, grant []byte) error {
	return client.Requests().takeUpGrant(ctx, grant)
}

// Has the directory go on with every unfinished decision, as an app's host does at its start.
func TakeUpDirectoryDecisions(ctx context.Context, client *DirectoryClient) error {
	return client.Requests().takeUp(ctx, func(state *directoryDecideState) bool { return true })
}
