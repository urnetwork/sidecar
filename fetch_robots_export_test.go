//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"net/url"
	"testing"
)

// Waits until count fetches wait for one read of rawUrl's site's robots.txt.
func AwaitFetchRobotsReadersForTest(t *testing.T, client *FetchClient, rawUrl string, count int) {
	t.Helper()
	target, err := url.Parse(rawUrl)
	if err != nil {
		t.Fatal(err)
	}
	awaitWorkJoinCallers(t, client.robots.siteReads, fetchRobotsSiteKey(target), count)
}
