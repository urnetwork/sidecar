//go:build !ios_extension && !sidecar_http && !js

// What one read of a member's settings asks evs for, over the real reader.

package sidecar

import (
	"fmt"
	"testing"
)

// The settings of a member whose file was changed many times cost a read what those of one changed five times cost:
// its newest version is asked for, not its history.
func TestMemberSettingsReadAsksEvsAsOftenOverALongHistory(t *testing.T) {
	reads := map[int]int{}
	for _, versionCount := range []int{5, 1100} {
		world := newEvsTestWorld(t)
		for i := range versionCount {
			world.push(&evsTestChange{path: MemberHarnessConfigPath, content: []byte(fmt.Sprintf(`{"version":1,"zz":%d}`, i))})
		}
		laptop, member := world.signer.sidecarId, evsTestId("member")
		authority := &testMemberConfigAuthority{
			members:         map[Id]Id{laptop: member},
			consented:       map[Id]bool{laptop: true},
			approvalCapable: map[Id]bool{laptop: true},
			vaults:          map[Id]Id{member: world.repoId},
		}
		repo := world.reader(t, laptop).client.Repo(world.repoId)
		store, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{
			Self:      func() (Id, error) { return laptop, nil },
			Authority: func() (MemberHarnessConfigAuthority, error) { return authority, nil },
			Vault:     func(repoId Id) MemberHarnessConfigVault { return repo },
			Settings:  DefaultModelsKeySettings(),
		})
		if err != nil {
			t.Fatal(err)
		}
		// the first read of a repo also fetches what verifying it needs
		if _, err := store.Read(t.Context()); err != nil {
			t.Fatal(err)
		}
		before := world.reads
		read, err := store.Read(t.Context())
		if err != nil || read.Version != uint64(versionCount) {
			t.Fatalf("read %+v, %v", read, err)
		}
		reads[versionCount] = world.reads - before
		t.Logf("%d versions: %d reads of evs", versionCount, reads[versionCount])
	}
	if reads[5] != reads[1100] || 3 < reads[5] {
		t.Errorf("reads of evs by versions: %v", reads)
	}
}
