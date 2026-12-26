//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"context"
	"errors"
	"io"
	"testing"
)

// A vault whose other writers overtake the next left reads of one path, with err.
type evsTestOvertakenVault struct {
	MemberHarnessConfigVault
	path  string
	err   error
	left  int
	reads int
}

func (self *evsTestOvertakenVault) overtakes(path string) bool {
	if path != self.path {
		return false
	}
	self.reads += 1
	self.left -= 1
	return 0 <= self.left
}

func (self *evsTestOvertakenVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if self.overtakes(args.Path) {
		return nil, self.err
	}
	return self.MemberHarnessConfigVault.History(ctx, args)
}

func (self *evsTestOvertakenVault) ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error) {
	if self.overtakes(args.Path) {
		// what a read wrote before it was overtaken is none of the content
		_, err := out.Write([]byte("{"))
		return nil, errors.Join(self.err, err)
	}
	return self.MemberHarnessConfigVault.ReadHead(ctx, args, out)
}

// PROG-3. The vault's other writers overtake the read of an enclave's settings, of a cloud stack's record, of the way a
// repository's work is finished and of the member's config that a person's act changes. Nothing was refused, so each is
// read again, up to a bound that a store which fell behind this device's pin meets. Each ended the step or the act that
// asked for it at once.
func TestVaultReadsOutlastTheVaultsOtherWriters(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.seed(t)
	ctx := t.Context()
	device, vaultId := writer.world.signer.sidecarId, writer.world.repoId
	place := threadArchivePlace{Member: testConfigId("overtaken reader"), Holder: device, Vault: vaultId}
	authority := &testMemberConfigAuthority{
		members:         map[Id]Id{device: place.Member},
		consented:       map[Id]bool{device: true},
		approvalCapable: map[Id]bool{device: true},
		vaults:          map[Id]Id{place.Member: vaultId},
	}
	vault := &evsTestOvertakenVault{MemberHarnessConfigVault: writer.repo}
	deviceOf := func() (Id, error) { return device, nil }
	judged := func() (MemberHarnessConfigAuthority, error) { return authority, nil }
	vaultOf := func(Id) MemberHarnessConfigVault { return vault }

	enclaves, err := NewEnclaveSettingsStore(&EnclaveSettingsStoreArgs{Self: deviceOf, Authority: judged, Vault: vaultOf})
	if err != nil {
		t.Fatal(err)
	}
	enclave, _, _ := testEnclaveSettingsFile(t, EnclaveStepVerified)
	stacks, err := NewCloudVaultStackStore(&CloudVaultStackStoreArgs{Self: deviceOf, Authority: judged, Vault: vaultOf})
	if err != nil {
		t.Fatal(err)
	}
	config, err := NewMemberHarnessConfig(&MemberHarnessConfigArgs{Self: deviceOf, Authority: judged, Vault: vaultOf})
	if err != nil {
		t.Fatal(err)
	}
	stackId := NewId()
	practice := ThreadFinishPolicy{Repository: "example.com/app", Practice: ThreadFinishMerge}
	practices := &threadFinishPolicies{
		resolve: func() (threadArchivePlace, threadArchiveRepo, error) { return place, writer.repo, nil },
		writer:  func(threadArchivePlace, Id) bool { return true },
	}
	for _, step := range []struct {
		label    string
		path     string
		attempts int
		write    func() error
		read     func() (bool, error)
	}{
		{label: "an enclave's settings", path: EnclaveSettingsPath(enclave.EnclaveId), attempts: DefaultEnclaveSettings().SettingsReadAttemptCount, write: func() error {
			_, err := enclaves.Write(ctx, &EnclaveSettingsRead{EnclaveId: enclave.EnclaveId, vaultId: vaultId}, enclave)
			return err
		}, read: func() (bool, error) {
			read, err := enclaves.Read(ctx, enclave.EnclaveId)
			return err == nil && read.File != nil, err
		}},
		{label: "a cloud stack's record", path: CloudStackPath(stackId), attempts: DefaultCloudSettings().StackReadAttemptCount, write: func() error {
			_, err := stacks.Write(ctx, &CloudStackRead{StackId: stackId, vaultId: vaultId, memberId: place.Member, sidecarId: device}, testCloudStackRecord(stackId, device))
			return err
		}, read: func() (bool, error) {
			read, err := stacks.Read(ctx, stackId)
			return err == nil && read.Record != nil, err
		}},
		{label: "a repository's way to finish", path: threadPracticePath(practice.Repository), attempts: DefaultModelsKeySettings().ConfigReadAttemptCount, write: func() error {
			return practices.writePractice(ctx, practice)
		}, read: func() (bool, error) {
			found, _, err := practices.readPractice(ctx, place, vault, practice.Repository)
			return found == practice.Practice, err
		}},
		// what the person changes in the member's config, here nothing, is decided on that read (TOOL-4)
		{label: "a member's config as they change it", path: MemberHarnessConfigPath, attempts: DefaultModelsKeySettings().ConfigReadAttemptCount, write: func() error {
			_, err := config.Update(ctx, testMemberConfigConfirmed, func(*MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
				return []*MemberHarnessConfigEdit{{Path: []string{"record"}, Value: []byte(`{}`)}}, nil
			})
			return err
		}, read: func() (bool, error) {
			held := false
			_, err := config.Update(ctx, testMemberConfigConfirmed, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
				held = read.Source == MemberHarnessConfigSourceFile
				return nil, nil
			})
			return held, err
		}},
	} {
		writer.server.know(step.path)
		vault.path, vault.left = step.path, 0
		if err := step.write(); err != nil {
			t.Fatalf("%s: %v", step.label, err)
		}
		for _, overtakenErr := range []error{ErrEvsReadStale, errEvsReadRounds} {
			vault.err, vault.left = overtakenErr, step.attempts-1
			if held, err := step.read(); err != nil || !held {
				t.Errorf("%s, its first %d reads overtaken by %v: read %t, %v", step.label, step.attempts-1, overtakenErr, held, err)
			}
			vault.left, vault.reads = 1<<40, 0
			if held, err := step.read(); !errors.Is(err, overtakenErr) || held || vault.reads != step.attempts {
				t.Errorf("%s overtaken at each of %d reads: read %t, %v", step.label, vault.reads, held, err)
			}
		}
	}
}
