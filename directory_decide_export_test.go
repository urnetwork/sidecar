package sidecar

// Has the directory sync at each ask alone, as an app's host with no loop does.
func SetDirectorySyncOnAsk(client *DirectoryClient) {
	client.setSyncOnAsk(true)
}
