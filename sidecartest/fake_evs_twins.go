// The Go twins of evsservice's Redis scripts, which FakeRedis runs in their place (fake_redis_script.go). The twins are
// the root's (storage_memory_twins.go), which a Community holder's StorageMemory runs as well, each registered under
// the script's Name from host_redis.go, the constant evsservice's scripts name too, so a name cannot drift between a
// script and its twin.
//
// A twin is only as true as its author made it, so T3 runs the real Source through the same scenarios (Q-TEST-1).

package sidecartest

import (
	"github.com/urnetwork/sidecar"
)

// Registers every evs twin on redis. Call it once per fake.
func RegisterEvsTwins(redis *FakeRedis) {
	sidecar.RegisterEvsRedisTwins(redis.RegisterScript)
}
