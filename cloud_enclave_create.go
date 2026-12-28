//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The wizard's create of an enclave kind in the person's own cloud (DESIGN-COMPUTE §11.7's steps there; D-ENC-19,
// D-ENC-20; STORAGE-814's T71): the engine's steps (cloud_wizard.go) with the enclave's own at four of them, each
// through the provider (cloud_enclave.go), on a wizard whose CloudWizardArgs.Enclaves is set:
//
//	invite     the enclave's id, B for its first incarnation naming the cloud and no broker, and the nonce its evidence
//	           binds (CloudEnclaveProvider.NewBootstrap), kept in the stack record before the VM is made; refused where
//	           the image's signed release could not admit it (CheckRelease)
//	create     the adapter writes B and the nonce to the VM's metadata beside the invite; an adapter that cannot delete
//	           the VM alone (CloudVmDeleter) makes no enclave, refused before anything is made
//	evidence   the evidence framed onto the VM's serial console, verified and matched to the sidecar its boot line named
//	           (Verify), any refusal deleting the VM, and its data disk only where it is the empty one this start made
//	           (D-ENC-19, cloud_enclave_refused.go); the evidence is checked against the very fields the person approved
//	           for the stack
//	admit      the verified sidecar admitted with bit 4, beside bit 3 for an agents' enclave (Admit); once the newest
//	           verified state admits it, the settings sealed to its P go over the overlay (SealSettings, SendSettings),
//	           an agents' enclave's written to the member's vault before them (cloud_enclave_settings.go), and again
//	           while the incarnation has not read its own admission yet (sendSettings);
//	           create answers pending "admission" while the admission waits for the log or for an Owner's or Admin's
//	           cosign
//	designate  the indexer enclave designated at network scope for the record's services, with store where the person
//	           chose it (DesignateIndexer); an agents' enclave is designated nothing, and marked running in the
//	           member's settings
//
// The verified pass, whether the admission was filed and the sealed settings live in the wizard's memory alone, by
// stack, until the settings are sent and the step is written: a create that waited for its admission goes on from them
// on this device, and a retry sends the same sealed bytes, the only ones the incarnation takes. A create interrupted
// after its evidence, on a wizard built again, does not resume from the record: the verifier spends each nonce once, so
// that evidence cannot pass again, and the owner chose a retry from the start (QD-1669). Create then refuses
// CLOUD_EVIDENCE before anything is admitted, and the person deletes the stack and creates again. While such a pass is
// held Sidecar.EndingLosesEnclave says so, and CloudStackStatus.Unfinished names the stack once it is lost. A later start
// of the VM is a restart, the next incarnation on the same VM and data disk (cloud_enclave_restart.go), and a newer image
// comes to it on another VM, which takes the data disk over (cloud_enclave_update.go).
//
// Creating an enclave requires both a verifier and a signed decision before the first invite.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// One enclave create's state in this wizard's memory (the file's comment).
type cloudEnclaveRun struct {
	// the nonce the pass is for, so a record whose nonce changed takes none of it
	nonce    []byte
	verified *CloudEnclaveVerified
	// whether Admit filed the admission, which goes once
	filed bool
	// the settings sealed to P, sealed once
	sealed []byte
	// whether the incarnation's running entry was made (cloud_enclave_record.go)
	recorded bool
	// the signed opening of the network's storage on its disk (enclave_store_reopen_device.go)
	opening *enclaveStoreOpening
}

// The enclave run of stackId this wizard holds, nil for none.
func (self *CloudWizard) enclaveRun(stackId Id) *cloudEnclaveRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.enclaveRuns[stackId]
}

// Keeps run as stackId's, which this process alone can finish from here (Sidecar.EndingLosesEnclave).
func (self *CloudWizard) keepEnclaveRun(stackId Id, run *cloudEnclaveRun) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.enclaveRuns[stackId] = run
	}()
	if self.args.Sidecar != nil {
		self.args.Sidecar.unfinishedEnclaves.add(stackId, self.args.Now())
	}
}

// Forgets stackId's run: the enclave is admitted and has its settings, or its stack is gone.
func (self *CloudWizard) dropEnclaveRun(stackId Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.enclaveRuns, stackId)
	}()
	if self.args.Sidecar != nil {
		self.args.Sidecar.unfinishedEnclaves.remove(stackId)
	}
}

// Whether record is an enclave this device made that can no longer be finished: past its evidence, with no pass of it in
// this process (QD-1669). It is left to be deleted.
func (self *CloudWizard) enclaveUnfinished(record *CloudStackRecord) bool {
	if !cloudEnclaveKind(record.Kind) || record.Step != CloudStepEvidence {
		return false
	}
	selfId, err := self.network.cloudWizardSidecarId()
	if err != nil || record.CreatorSidecarId != selfId {
		return false
	}
	_, err = self.verifiedEnclaveRun(record)
	return err != nil
}

// Whether record's create runs the enclave steps: an enclave kind whose B was made, on a wizard with a provider.
func (self *CloudWizard) enclaveSteps(record *CloudStackRecord) bool {
	return cloudEnclaveKind(record.Kind) && self.args.Enclaves != nil && record.EnclaveId != nil
}

// Refuses, before anything is made, an enclave kind on a cloud whose adapter cannot delete its VM alone.
func (self *CloudWizard) checkEnclaveAdapter(kind string, adapter CloudAdapter) error {
	if !cloudEnclaveKind(kind) || self.args.Enclaves == nil {
		return nil
	}
	if _, ok := adapter.(CloudVmDeleter); !ok {
		return cloudRefusal(CloudCodeNotOffered, "the cloud's adapter cannot delete an enclave's VM alone")
	}
	return nil
}

// Refuses, before anything is made, an enclave that would get the network's mail where none may, on provider's cloud: a
// member's device can't look at one there yet (ErrIndexerEnclaveMail).
// The network's search and its mirror need no more than what the wizard checks.
func (self *CloudWizard) checkEnclaveMail(kind string, provider string, services []string) error {
	if cloudEnclaveKind(kind) && slices.Contains(services, "mail") && (self.args.Sidecar == nil || !self.args.Sidecar.enclaveMailOpenAt(provider)) {
		return cloudRefusal(CloudCodeNotReleased, ErrIndexerEnclaveMail.Error())
	}
	return nil
}

// The role B names for an enclave kind.
func cloudEnclaveRole(kind string) protocol.EnclaveRole {
	if kind == CloudKindIndexerEnclave {
		return protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
	}
	return protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
}

// The enclave settings file's role word for an enclave kind (enclave_store.go).
func cloudEnclaveSettingsRole(kind string) string {
	if kind == CloudKindIndexerEnclave {
		return "indexer"
	}
	return "agents"
}

// The policy's word for the CPU type of an enclave's machine, empty for a machine type this build does not know.
func cloudEnclaveCpu(record *CloudStackRecord) string {
	switch CloudEnclaveMachine(record.Cloud, record.MachineType) {
	case "sev-snp":
		return ComputePolicyCpuSnp
	case "tdx":
		return ComputePolicyCpuTdx
	}
	return ""
}

// The invite step's enclave part: the enclave's id, B and nonce made into record, once.
func (self *cloudCreateRun) makeEnclaveBootstrap(ctx context.Context, record *CloudStackRecord) error {
	if !cloudEnclaveKind(record.Kind) || self.wizard.args.Enclaves == nil || record.EnclaveId != nil {
		return nil
	}
	provider := self.wizard.args.Enclaves
	enclaveId := NewEnclaveId()
	bootstrap, nonce, err := provider.NewBootstrap(&CloudEnclaveBootstrapArgs{
		Cloud: record.Cloud, Cpu: cloudEnclaveCpu(record), Role: cloudEnclaveRole(record.Kind), EnclaveId: enclaveId,
	})
	if err != nil {
		return cloudBootstrapRefusal(err)
	}
	if err := self.wizard.checkEnclaveRelease(ctx, record, bootstrap); err != nil {
		return err
	}
	record.EnclaveId, record.Bootstrap, record.Nonce = &enclaveId, bootstrap, nonce
	return nil
}

// Refuses, before anything is made, revoked or stopped, an incarnation of record's enclave on bootstrap whose image this
// device could not hold to its signed release (CloudEnclaveProvider.CheckRelease).
func (self *CloudWizard) checkEnclaveRelease(ctx context.Context, record *CloudStackRecord, bootstrap []byte) error {
	err := self.args.Enclaves.CheckRelease(ctx, &CloudEnclaveReleaseArgs{Bootstrap: bootstrap, MachineType: record.MachineType})
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case errors.Is(err, ErrComputePolicyNotCurrent):
		// it ended since NewBootstrap read it
		return cloudBootstrapRefusal(err)
	}
	return cloudRefusal(CloudCodeEvidence, "this device could not check the enclave's image against its signed release: nothing was made")
}

// NewBootstrap's error as the wizard's refusal.
func cloudBootstrapRefusal(err error) error {
	switch {
	case errors.Is(err, ErrComputePolicyNotCurrent):
		return cloudRefusal(CloudCodeEvidence, "this device holds no current policy, which an enclave's evidence is checked by")
	case errors.Is(err, ErrCloudEnclaveImage):
		return cloudRefusal(CloudCodeEvidence, "the verified policy no longer pins the image on this enclave's VM, so it does not start again")
	case errors.Is(err, ErrCloudEnclaveEvidence):
		return cloudRefusal(CloudCodeEvidence, "the verified policy pins no enclave image for this cloud's machine")
	case errors.Is(err, ErrCloudEnclaveInvalid):
		return cloudRefusal(CloudCodeNotOffered, "no enclave is made on this cloud")
	}
	return err
}

// A stack's VM as the provider reads and deletes it, through the stack's adapter.
type cloudEnclaveStackVm struct {
	adapter CloudAdapter
	deleter CloudVmDeleter
	wizard  *CloudWizard
	record  *CloudStackRecord
	// what DeleteVm left, one of CloudNameLeft's values
	left string
	// a VM whose disk holds the network's storage or a part of it: DeleteVm stops it and deletes nothing
	stops        bool
	maxByteCount int64
}

// See CloudEnclaveVm. A VM that booted again, for a restart or for an invite that replaced a lapsed one, answers what its
// last boot wrote: the evidence of a boot that never enrolled is no part of this one's.
func (self *cloudEnclaveStackVm) ReadConsole(ctx context.Context) ([]byte, error) {
	output, err := self.adapter.ReadConsole(ctx, self.record.Resources, self.maxByteCount)
	if err != nil {
		return nil, err
	}
	output = cloudRecordConsole(self.record, output)
	if (self.record.Prior != nil && !self.record.updating()) || 1 < self.record.InviteCount {
		output = lastCloudEnclaveEvidence(output)
	}
	return output, nil
}

// The evidence step of an enclave kind (the file's comment).
func (self *cloudCreateRun) enclaveEvidence(ctx context.Context, record *CloudStackRecord) error {
	if record.SidecarId == nil || record.Resources == nil {
		return fmt.Errorf("%w: no enrolled VM to verify", ErrCloud)
	}
	wizard := self.wizard
	switch record.Resources.Names[CloudNameLeft] {
	case CloudLeftDisk, CloudLeftNothing:
		// refused before, and its VM is gone: there is no evidence to wait for
		return cloudEnclaveRefused(record, "")
	}
	// verified by this wizard already, the step not yet written: the nonce is spent, so the pass is taken as kept
	if run := wizard.enclaveRun(record.StackId); run != nil && run.verified != nil && bytes.Equal(run.nonce, record.Nonce) &&
		run.verified.SidecarId == *record.SidecarId {
		record.dropMadeDisk()
		return nil
	}
	deleter, ok := self.adapter.(CloudVmDeleter)
	if !ok {
		return cloudRefusal(CloudCodeNotOffered, "the cloud's adapter cannot delete an enclave's VM alone")
	}
	vm := &cloudEnclaveStackVm{
		adapter: self.adapter, deleter: deleter, wizard: wizard, record: record, maxByteCount: wizard.settings.ConsoleReadMaxByteCount,
		// the machine has the disk with the network's storage, or with the last of it as that moves away; an update's next
		// one has none yet
		stops: !record.updating() && (wizard.reopensStore(record) || record.Prior != nil && wizard.storeLeaves(ctx, record)),
	}
	stored, err := ParseStoredCanonicalAction(record.EnclaveAction)
	if err != nil {
		return err
	}
	verified, err := wizard.args.Enclaves.Verify(ctx, &CloudEnclaveVerifyArgs{
		Approved:    stored.Action.GetEnclave(),
		Region:      record.Resources.Region,
		MachineType: record.MachineType,
		Bootstrap:   record.Bootstrap,
		Nonce:       record.Nonce,
		Enrolled:    CloudEnclaveEnrolled{SidecarId: *record.SidecarId, SafetyNumber: record.SafetyNumber},
		Vm:          vm,
	})
	switch {
	case vm.stops && (errors.Is(err, ErrCloudEnclaveVmStands) || errors.Is(err, ErrCloudEnclaveEvidence) || errors.Is(err, ErrCloudEnclaveEnrolled)):
		return cloudRefusal(CloudCodeEvidence, "the computer's evidence was refused"+cloudEvidenceChecks(err)+": it was stopped, and the storage on its disk was kept, closed")
	case errors.Is(err, ErrCloudEnclaveVmStands):
		record.keepLeft(CloudLeftVm)
		return cloudEnclaveRefused(record, cloudEvidenceChecks(err))
	case errors.Is(err, ErrCloudEnclaveEvidence), errors.Is(err, ErrCloudEnclaveEnrolled):
		record.keepLeft(vm.left)
		return cloudEnclaveRefused(record, cloudEvidenceChecks(err))
	case errors.Is(err, ErrCloudEnclaveInvalid):
		return cloudRefusal(CloudCodeEvidence, "the stack's B is no enclave's in the person's own cloud")
	case errors.Is(err, ErrCloudEnclaveUnanswered):
		// the cloud's own refusal of this device says what to do, a sign-in say
		if refusal := (*CloudError)(nil); errors.As(err, &refusal) {
			return refusal
		}
		return cloudRefusal(CloudCodeUnavailable, "the VM's evidence could not be checked yet: its VM stands, admitted by no one; go on to check it again")
	case err != nil:
		return err
	}
	wizard.keepEnclaveRun(record.StackId, &cloudEnclaveRun{nonce: bytes.Clone(record.Nonce), verified: verified})
	record.dropMadeDisk()
	return nil
}

// A spent nonce can only be resumed on this wizard with its matching verified pass. Check before
// scheduling a background run and again at admission (QD-1669).
func (self *CloudWizard) verifiedEnclaveRun(record *CloudStackRecord) (*cloudEnclaveRun, error) {
	run := self.enclaveRun(record.StackId)
	if run == nil || run.verified == nil || record.SidecarId == nil || run.verified.SidecarId != *record.SidecarId ||
		!bytes.Equal(run.nonce, record.Nonce) {
		if record.updating() {
			return nil, cloudRefusal(CloudCodeEvidence, "the enclave's update was interrupted after its evidence: update it again (QD-1669)")
		}
		if record.Prior != nil {
			return nil, cloudRefusal(CloudCodeEvidence, "the enclave's restart was interrupted after its evidence: restart it again (QD-1669)")
		}
		return nil, cloudRefusal(CloudCodeEvidence, "the enclave's provisioning was interrupted after its evidence: delete the stack and create it again (QD-1669)")
	}
	return run, nil
}

// The admit step of an enclave kind (the file's comment): pending "admission" until the admission takes effect, then
// the settings sent.
func (self *cloudCreateRun) enclaveAdmit(ctx context.Context, record *CloudStackRecord) (string, error) {
	wizard := self.wizard
	if wizard.reopensStore(record) {
		return self.reopenStore(ctx, record)
	}
	provider := wizard.args.Enclaves
	run, err := wizard.verifiedEnclaveRun(record)
	if err != nil {
		return "", err
	}
	admitted, err := provider.Admitted(run.verified.SidecarId)
	if err != nil {
		return "", err
	}
	if !admitted {
		if !run.filed {
			admission, err := provider.Admit(ctx, run.verified, SidecarActConfirmed, nil)
			// a pending act is signed and goes again with the same bytes: the admission is filed either way
			if err != nil && !errors.Is(err, ErrSidecarActPending) {
				return "", err
			}
			run.filed = true
			if admission != nil && admission.ProposalId != nil {
				// an Owner's or Admin's cosign completes it (enclave_admit_cosign.go)
				return "admission", nil
			}
		}
		if admitted, err = provider.Admitted(run.verified.SidecarId); err != nil {
			return "", err
		}
		if !admitted {
			return "admission", nil
		}
	}
	if record.updating() {
		// the guest mounts its disk once, when it takes its settings
		if err := self.takeDataDisk(ctx, record); err != nil {
			return "", err
		}
	}
	if run.sealed == nil {
		settings, err := self.enclaveSettings(ctx, record, run.verified)
		if err != nil {
			return "", err
		}
		if run.sealed, err = provider.SealSettings(run.verified, &CloudEnclaveSettingsArgs{EnclaveSettings: settings}); err != nil {
			return "", err
		}
	}
	return "", self.sendSettings(ctx, run)
}

// Sends run's sealed settings until the incarnation takes them. It follows the network's log on its own and refuses this
// device until it has read its own admission there, moments after this device did. The same bytes go each time, which it
// takes once (QD-1543). A refusal of the bytes themselves, or an answer that is not theirs, ends the step.
func (self *cloudCreateRun) sendSettings(ctx context.Context, run *cloudEnclaveRun) error {
	wizard := self.wizard
	settings := wizard.args.Enclaves.settings
	until := wizard.args.Now().Add(settings.SettingsSendTimeout)
	for {
		call, err := wizard.enclaveCall(ctx, run.verified)
		if err != nil {
			return err
		}
		var unanswered error
		err = wizard.args.Enclaves.SendSettings(ctx, run.sealed, func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
			answer, err := call(ctx, messageType, body)
			unanswered = err
			return answer, err
		})
		if err == nil || unanswered == nil || cloudEnclaveSettingsRefused(unanswered) || !wizard.args.Now().Before(until) {
			return err
		}
		if wizard.args.Wait(ctx, settings.SettingsSendInterval) != nil {
			return err
		}
	}
}

// The answer to a call came from another sidecar than the one it was for.
var errCloudEnclaveOtherSidecar = errors.New("the answer came from another sidecar than the enclave's")

// Whether a call's error says that the incarnation takes these settings at no later time either.
func cloudEnclaveSettingsRefused(err error) bool {
	if errors.Is(err, errCloudEnclaveOtherSidecar) {
		return true
	}
	var refused *SubprotocolError
	if !errors.As(err, &refused) {
		return false
	}
	switch refused.Code {
	case protocol.ErrorCode_ERR_INVALID_ARGUMENT, protocol.ErrorCode_ERR_FAILED_PRECONDITION, protocol.ErrorCode_ERR_TOO_LARGE,
		protocol.ErrorCode_ERR_VERSION, protocol.ErrorCode_ERR_UNIMPLEMENTED:
		return true
	}
	return false
}

// The designate step of an enclave kind: the indexer enclave at network scope for the record's services, with store
// where the person chose it; an agents' enclave marked running in its member's settings, which is what offers it as one
// of the member's harnesses. A designation names the enclave, not the incarnation, so a restart signs none where it
// stands; and the incarnation the restart replaced is done with, with its VM after an image update.
func (self *cloudCreateRun) enclaveDesignate(ctx context.Context, record *CloudStackRecord) error {
	if self.wizard.reopensStore(record) {
		// named by its opening, which removed the earlier starts too
		if record.updating() {
			if err := deleteCloudVm(ctx, self.adapter, record.Prior.Resources); err != nil {
				return err
			}
		}
		record.Prior = nil
		return nil
	}
	if err := self.designateEnclave(ctx, record); err != nil {
		return err
	}
	if record.updating() {
		if err := self.endPriorVm(ctx, record); err != nil {
			return err
		}
	}
	record.Prior = nil
	return nil
}

// The designation itself (enclaveDesignate).
func (self *cloudCreateRun) designateEnclave(ctx context.Context, record *CloudStackRecord) error {
	if record.Kind != CloudKindIndexerEnclave {
		return self.enclaveRunning(ctx, record)
	}
	if record.Prior != nil {
		designated, err := self.wizard.args.Enclaves.Designated(*record.EnclaveId)
		if err != nil || designated {
			return err
		}
	}
	services := []protocol.IndexerService{}
	for _, name := range record.Services {
		service, ok := cloudIndexerServices[name]
		if !ok {
			return cloudRefusal(CloudCodeInvalid, "no such indexer service")
		}
		services = append(services, service)
	}
	return self.wizard.args.Enclaves.DesignateIndexer(ctx, &CloudEnclaveDesignateArgs{
		Bootstrap: record.Bootstrap, Services: services, Store: record.Store, Origin: SidecarActConfirmed,
	})
}

// The overlay call to the verified incarnation's sidecar: CloudWizardArgs.EnclaveCall where a host gives one, else the
// Sidecar's running dispatcher.
func (self *CloudWizard) enclaveCall(ctx context.Context, verified *CloudEnclaveVerified) (CloudEnclaveCall, error) {
	if self.args.EnclaveCall != nil {
		return self.args.EnclaveCall(ctx, verified)
	}
	if self.args.Sidecar == nil {
		return nil, fmt.Errorf("%w: no overlay reaches the enclave", ErrCloud)
	}
	return self.args.Sidecar.cloudEnclaveCall(verified)
}

// A call over the running client generation's dispatcher to the client the verified binding names (§6.4's Hello first),
// its answer taken only where that client's verified peer is the enrolled sidecar. With no generation running it is
// refused, and a rerun tries again.
func (self *Sidecar) cloudEnclaveCall(verified *CloudEnclaveVerified) (CloudEnclaveCall, error) {
	if verified == nil || verified.ClientId == (Id{}) {
		return nil, fmt.Errorf("%w: no client to reach", ErrCloudEnclaveInvalid)
	}
	subprotocol := self.runningSubprotocol()
	if subprotocol == nil {
		return nil, errors.New("no running client generation reaches the enclave")
	}
	sidecarId, clientId := verified.SidecarId, verified.ClientId
	return func(ctx context.Context, messageType protocol.MessageType, body []byte) ([]byte, error) {
		answer, err := subprotocol.Call(ctx, clientId, messageType, body, nil)
		if err != nil {
			return nil, err
		}
		if peer, ok := subprotocol.PeerIdentity(clientId); !ok || peer.SidecarId != sidecarId {
			return nil, errCloudEnclaveOtherSidecar
		}
		return answer, nil
	}, nil
}

// The checks that refused a VM's evidence, as the person's refusal names them, each an identifier and never a value of
// the evidence; empty where no check did, as for evidence that never came. A custodian in an excluded place is refused by a
// rule, which follows the check.
func cloudEvidenceChecks(err error) string {
	checks := []string{}
	for _, check := range AttestChecksOf(err) {
		if !slices.Contains(checks, check) {
			checks = append(checks, check)
		}
	}
	if check := EnclaveVerifyCheckOf(err); len(checks) == 0 && check != "" {
		checks = append(checks, check)
	}
	if len(checks) == 0 {
		return ""
	}
	line := " by the check " + strings.Join(checks, ", ")
	if rule := inferTeePlaceError(""); errors.As(err, &rule) {
		line += ": " + rule.Error()
	}
	return line
}
