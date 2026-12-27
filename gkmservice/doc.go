// The gkm engine (§10.6), which server/cli/gkm hosts at gkm.<root>: a strongly consistent delivery service for a repo's
// generation keys with no state of its own (D-KEYS-5, R-KEYS-14). Its records are objects on the metadata clusters,
// ordered by conditional writes (owner decisions 2, 136, 145). A repo's group has generations, each created once at
// gen/<g>, whose key RK_g travels to every reader by a wrap to its ReaderKey, a DelegationWrap or a RecoveryWrap. gkm
// never holds an unwrapped RK_g (I-1, R-KEYS-6): it stores ciphertext and the signed statements §10.6 lists.
//
// The foundation is the engine and its guard (service.go), the token and scope checks against gkm's newest verified
// state (auth.go), §10.6's scopes block as one route table (routes.go), the object keys (objects.go), placement, repo/
// and GroupForm resolution (store.go), per-process rate counters (rate.go), GkmHint sending (hints.go) and the barriers
// schedules hold (testhook.go). The handlers are the per-sidecar and per-Delegation reader keys (readerkey.go,
// delegation_keys.go), groups and their forms (groups.go), generations, wraps, drop keys and recovery wraps
// (generations.go, wraps.go, dropkey.go, recovery.go), the ladder and a re-form's fence (reform.go, reform_fence.go), and
// a migration's two sides (migrate.go, migrate_source.go).
//
// The reconciler runs in taskworker, not in the engine: its pending hints (reconciler.go), its sweeps of retention,
// staged GC and §2.8's TTLs (retention.go), and ShredGroup, which §11.12's shred calls (shred.go).
//
// Every write goes through §11.13's write budget (budget.go): REMOVE rotations and shreds as P0, which nothing queues or
// refuses, the rest of the routes' writes as P1 per network, and the reconciler's sweeps as unfunded P2, each class read
// from gkm's newest verified state and never from what a statement says of itself.
package gkmservice
