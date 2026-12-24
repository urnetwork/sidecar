//go:build !ios_extension && !sidecar_http && !js

// A restart of the member's model config on a device with an evs queue, which no browser leg has.
package sidecar

import (
	"bytes"
	"testing"
)

// A device started again with its store away goes on with the file as its cache holds it, or that there was none, where
// every read of an agent was refused until the store came back (R-HARN-13, D-MCP-36). A file this device never read, and
// one whose writer was revoked since, stay the store's to give.
func TestHarnessConfigReadKeptOverARestartWhileStoreAway(t *testing.T) {
	member := testConfigId("member")
	for _, written := range []bool{true, false} {
		writer := newEvsQueueTestWriter(t)
		writer.commit(t, "notes/plan.md", []byte("the plan"))
		if written {
			writer.commit(t, MemberHarnessConfigPath, []byte(`{"version":1,"models":{"default":"first"}}`))
		}
		signer := Id{}
		if history, err := writer.repo.History(t.Context(), &EvsReadArgs{Path: "notes/plan.md"}); err != nil {
			t.Fatal(err)
		} else {
			signer = history.Versions[0].SignerSidecarId
		}
		authority := &testMemberConfigAuthority{members: map[Id]Id{signer: member}, consented: map[Id]bool{signer: true},
			vaults: map[Id]Id{member: writer.world.repoId}}
		storeOf := func() *MemberHarnessConfig {
			store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
				Self:      func() (Id, error) { return signer, nil },
				Authority: func() (MemberHarnessConfigAuthority, error) { return authority, nil },
				Vault:     func(Id) MemberHarnessConfigVault { return writer.repo },
			})
			if err != nil {
				t.Fatal(err)
			}
			return store
		}
		requireAway := func(what string) {
			t.Helper()
			if read, err := storeOf().ReadKept(t.Context()); err == nil || !harnessStoreAway(err) {
				t.Fatalf("%s, with the file written %t: %+v, %v", what, written, read, err)
			}
		}

		writer.holder.goAway()
		requireAway("a file this device never read")
		writer.holder.comeBack()
		// the store moves while the device runs, which reads the file again from the new one alone
		running := storeOf()
		online, err := running.ReadKept(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		writer.holder = &evsQueueTestHolder{next: writer.holder.next, holderId: writer.holder.holderId, genesis: [32]byte{2}}
		writer.hold(t)
		if _, err := running.ReadKept(t.Context()); err != nil {
			t.Fatal(err)
		}
		writer.holder.goAway()
		writer.restart(t)
		store := storeOf()
		// the second read finds the first one's file kept
		for range 2 {
			read, err := store.ReadKept(t.Context())
			if err != nil || read.Source != online.Source || read.Version != online.Version || read.WriterSidecarId != online.WriterSidecarId ||
				!bytes.Equal(read.Bytes(), online.Bytes()) || (0 < read.Version) != written {
				t.Fatalf("started again with the store away: %+v, %v, want %+v", read, err, online)
			}
		}
		if _, err := storeOf().Read(t.Context()); !harnessStoreAway(err) {
			t.Fatalf("a plain read answered with the store away: %v", err)
		}
		if written {
			authority.consented[signer] = false
			requireAway("a revoked writer's file")
		}
	}
}
