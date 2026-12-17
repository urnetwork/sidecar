//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// The Messages front's usage (DESIGN-SECOND-PASS.md entry 25 §50.5): its three input fields sum to all the call's
// input, as Messages' own do, a cache write counted in cache_creation_input_tokens and not as fresh input.

import (
	"testing"
)

// All the input splits into what the cache gave, what it took and the rest; counts past the input never wrap.
func TestGatewayMessagesUsageSumsToAllInput(t *testing.T) {
	member := func(usage gatewayJsonObject, key string) any {
		for _, entry := range usage {
			if entry.Key == key {
				return entry.Value
			}
		}
		return nil
	}
	for _, test := range []struct {
		usage                  *InferUsage
		fresh, written, cached uint64
	}{
		{usage: &InferUsage{InputTokens: 100, CachedTokens: 60, CacheWriteTokens: 30}, fresh: 10, written: 30, cached: 60},
		{usage: &InferUsage{InputTokens: 100, CachedTokens: 60}, fresh: 40, written: 0, cached: 60},
		{usage: &InferUsage{InputTokens: 100, CachedTokens: 90, CacheWriteTokens: 30}, fresh: 0, written: 10, cached: 90},
		{usage: &InferUsage{InputTokens: 100, CachedTokens: 120, CacheWriteTokens: 30}, fresh: 0, written: 0, cached: 100},
		{usage: nil},
	} {
		usage := gatewayMessagesUsage(test.usage)
		if member(usage, "input_tokens") != test.fresh || member(usage, "cache_creation_input_tokens") != test.written ||
			member(usage, "cache_read_input_tokens") != test.cached {
			t.Errorf("%+v: %+v", test.usage, usage)
		}
	}
}
