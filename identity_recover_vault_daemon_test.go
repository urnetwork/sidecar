//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A vault opened by the 12 words through the daemon.

package sidecar

import (
	"strings"
	"testing"
)

// The daemon's method runs only as the person's own confirmed act, answers a refusal by its word, and says nothing of
// the words in any answer.
func TestDaemonOpensAVaultByTheCodeOnceConfirmed(t *testing.T) {
	world, groups, vaultId := newRecoverTestVaultWorld(t)
	started := startTestDaemon(t, nil)
	if err := started.daemon.AddSidecar(world.net.networkId, world.sidecar); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonRecoveryVaultMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	open := func(words string, confirmed bool) (*DaemonRecoveryOpenVaultReply, error) {
		reply := &DaemonRecoveryOpenVaultReply{}
		err := client.Call(t.Context(), DaemonMethodRecoveryOpenVault, &DaemonRecoveryOpenVaultParams{Words: []byte(words)}, confirmed, reply)
		if err != nil {
			for _, word := range strings.Fields(words) {
				if strings.Contains(err.Error(), word) {
					t.Errorf("the answer repeats %q: %v", word, err)
				}
			}
		}
		return reply, err
	}
	if _, err := open(world.words, false); err == nil || len(groups.vaultIds) != 0 {
		t.Fatalf("not confirmed: %v, asked %v", err, groups.vaultIds)
	}
	if _, err := open("", true); err == nil {
		t.Error("no words were taken")
	}
	words := strings.Fields(world.words)
	swapped := append([]string{words[1], words[0]}, words[2:]...)
	for typed, refusal := range map[string]string{
		strings.Join(words[:11], " "): VaultCodeWords,
		strings.Join(swapped, " "):    VaultCodeChecksum,
		recoverTestWords(t, 0x55):     VaultCodeNotCurrent,
	} {
		if reply, err := open(typed, true); err != nil || reply.Refusal != refusal {
			t.Errorf("a code refused with %s: %+v, %v", refusal, reply, err)
		}
	}
	if len(groups.vaultIds) != 0 {
		t.Fatalf("gkm was asked for a refused code")
	}
	if reply, err := open(world.words, true); err != nil || reply.Refusal != "" || len(groups.vaultIds) != 1 || groups.vaultIds[0] != vaultId {
		t.Errorf("the person's code: %+v, %v, asked %v", reply, err, groups.vaultIds)
	}
	asked := len(groups.vaultIds)
	other := &DaemonRecoveryOpenVaultParams{ExpectedMemberId: NewId().String(), Words: []byte(world.words)}
	if err := client.Call(t.Context(), DaemonMethodRecoveryOpenVault, other, true, &DaemonRecoveryOpenVaultReply{}); err == nil || len(groups.vaultIds) != asked {
		t.Errorf("for another member than this device's: %v", err)
	}
	groups.err = ErrGkmUnavailable
	if _, err := open(world.words, true); err == nil {
		t.Error("a server that didn't answer reads as an open vault")
	}
}
