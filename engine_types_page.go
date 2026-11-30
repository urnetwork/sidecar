//go:build js && sidecar_page && !sidecar_http && !ios_extension

// The host's names on the sidecar_page leg, ur.io's page Worker's (DESIGN §18.10, owner decision 794). That leg
// leaves the server engines' hosts out, so host_*.go carries !sidecar_page; but the root's files are not layered, and
// a few the apps' leg shares with the engines keep an engine's half beside their own, naming a host type: the ACL gate
// cache's Watch and its direct source (acl_gate.go, acl_gate_source.go), the edge gates' view and its mail gates
// (acl_gate_view.go, acl_mail.go), the revocation and placement readers (config_rev.go, evs_repo_place.go,
// evs_repo_state.go), the support topic's publisher (support_push_topic.go) and the team tier's name
// (directory_private.go). Those halves compile on this leg and nothing on it reaches them: no host, Redis, file
// cluster or push service exists in a page, and the main constructs none, so the linker leaves them out. This file
// declares the names they need for this leg alone, each exactly what host_*.go declares on every other leg, operator-
// core's types and sentinels (owner decision 251) and one tier name. QD-1499 has the review phase split those halves
// into files of their own that carry !sidecar_page beside their originals' constraints, and drop this file then; until
// it does, this leg needs no more of the hosts than these names.

package sidecar

import (
	"github.com/urnetwork/connect"
	operator "github.com/urnetwork/operator-core"
)

// host_blobs.go's: the clusters of one deployment.
type BlobStore = operator.BlobStore

// host_blobs.go's: one cluster's bucket.
type BlobCluster = operator.BlobCluster

// host_blobs.go's: the sentinels a gate source answers for an object a store does not hold, or a cluster it has no
// credentials for.
var (
	ErrBlobNotFound       = operator.ErrBlobNotFound
	ErrBlobClusterUnknown = operator.ErrBlobClusterUnknown
)

// host_redis.go's: the host's Redis.
type Redis = operator.Redis

// host_redis.go's: one keyspace event of the host's shared subscriber.
type RedisKeyEvent = operator.RedisKeyEvent

// host_abuse.go's: a network's standing and verification, and the gate of a host that set none.
type AbuseGate = operator.AbuseGate

// Loads no network, so every gate that reads it refuses.
type UnloadedAbuseGate struct{}

// Not loaded, for every network.
func (self UnloadedAbuseGate) Standing(networkId connect.Id) (AbuseStanding, bool) {
	return "", false
}

// Not loaded, for every network.
func (self UnloadedAbuseGate) Verified(networkId connect.Id) (bool, bool) {
	return false, false
}

// host_auth.go's: who a verified token names.
type Principal = operator.Principal

// host_push.go's: what changed, for every client a hint names.
type ClientHint = operator.ClientHint

// host_quota_keys.go's: the top tier, which no purchase lifts (§20.5).
const quotaTierTeam = "team"
