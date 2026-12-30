//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// real_host_guard_test.go's guard, held to the real hosts that this program knows.

package sidecar

import (
	"strings"
	"testing"
)

// No endpoint of a cloud that the wizard ships with is reached from a test, and each is on the record.
func TestNoTestReachesACloud(t *testing.T) {
	count := 0
	for cloud, offer := range DefaultCloudSettings().Clouds {
		for service, url := range offer.EndpointUrls {
			count += 1
			t.Logf("%s %s", cloud, service)
			testHostUnreached(t, strings.ReplaceAll(url, "{region}", "us-east-2")+"/", true)
		}
	}
	if count == 0 {
		t.Fatal("the clouds have no endpoint")
	}
}
