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
//	           verified state admits it, the settings sealed to its P go over the overlay (SealSettings, SendSettings);
//	           create answers pending "admission" while the admission waits for the log or for an Owner's or Admin's
//	           cosign
//	designate  the indexer enclave designated at network scope for the record's services, with store where the person
//	           chose it (DesignateIndexer); an agents' enclave is designated nothing
//
// The verified pass, whether the admission was filed and the sealed settings live in the wizard's memory alone, by
// stack, until the settings are sent and the step is written: a create that waited for its admission goes on from them
// on this device, and a retry sends the same sealed bytes, the only ones the incarnation takes. A create interrupted
// after its evidence, on a wizard built again, does not resume from the record: the verifier spends each nonce once, so
// that evidence cannot pass again, and the owner chose a retry from the start (QD-1669). Create then refuses
// CLOUD_EVIDENCE before anything is admitted, and the person deletes the stack and creates again. While such a pass is
// held Sidecar.EndingLosesEnclave says so, and CloudStackStatus.Unfinished names the stack once it is lost. The
// automatic restart (the VM deleted alone, a new nonce, the next incarnation on the same data disk) is not built.
//
// Creating an enclave requires both a verifier and a signed decision before the first invite.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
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

// The invite step's enclave part: the enclave's id, B and nonce made into record, once.
func (self *cloudCreateRun) makeEnclaveBootstrap(ctx context.Context, record *CloudStackRecord) error {
	if !cloudEnclaveKind(record.Kind) || self.wizard.args.Enclaves == nil || record.EnclaveId != nil {
		return nil
	}
	provider := self.wizard.args.Enclaves
	enclaveId := NewEnclaveId()
	bootstrap, nonce, err := provider.NewBootstrap(&CloudEnclaveBootstrapArgs{
		Cloud: record.Cloud, Role: cloudEnclaveRole(record.Kind), EnclaveId: enclaveId,
	})
	switch {
	case errors.Is(err, ErrCloudEnclaveEvidence):
		return cloudRefusal(CloudCodeEvidence, "the verified policy pins no enclave image for this cloud")
	case errors.Is(err, ErrCloudEnclaveInvalid):
		return cloudRefusal(CloudCodeNotOffered, "no enclave is made on this cloud")
	case err != nil:
		return err
	}
	if err := provider.CheckRelease(ctx, &CloudEnclaveReleaseArgs{
		Bootstrap: bootstrap, MachineType: record.MachineType, Vcpus: cloudShapeVcpus(record.Shape),
	}); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return cloudRefusal(CloudCodeEvidence, "this device could not check the enclave's image against its signed release: nothing was made")
	}
	record.EnclaveId, record.Bootstrap, record.Nonce = &enclaveId, bootstrap, nonce
	return nil
}

// The vCPUs of a shape, cpu-<count> (§11.3's table); 0 for a shape of another form, which no release lists.
func cloudShapeVcpus(shape string) uint32 {
	count, found := strings.CutPrefix(shape, "cpu-")
	vcpus, err := strconv.ParseUint(count, 10, 32)
	if !found || err != nil {
		return 0
	}
	return uint32(vcpus)
}

// A stack's VM as the provider reads and deletes it, through the stack's adapter.
type cloudEnclaveStackVm struct {
	adapter CloudAdapter
	deleter CloudVmDeleter
	wizard  *CloudWizard
	record  *CloudStackRecord
	// what DeleteVm left, one of CloudNameLeft's values
	left         string
	stack        *CloudStackResources
	maxByteCount int64
}

// See CloudEnclaveVm.
func (self *cloudEnclaveStackVm) ReadConsole(ctx context.Context) ([]byte, error) {
	return self.adapter.ReadConsole(ctx, self.stack, self.maxByteCount)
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
		return cloudEnclaveRefused(record)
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
		adapter: self.adapter, deleter: deleter, wizard: wizard, record: record, stack: record.Resources,
		maxByteCount: wizard.settings.ConsoleReadMaxByteCount,
	}
	stored, err := ParseStoredCanonicalAction(record.EnclaveAction)
	if err != nil {
		return err
	}
	verified, err := wizard.args.Enclaves.Verify(ctx, &CloudEnclaveVerifyArgs{
		Approved:    stored.Action.GetEnclave(),
		Region:      record.Resources.Region,
		MachineType: record.MachineType,
		Vcpus:       cloudShapeVcpus(record.Shape),
		Bootstrap:   record.Bootstrap,
		Nonce:       record.Nonce,
		Enrolled:    CloudEnclaveEnrolled{SidecarId: *record.SidecarId, SafetyNumber: record.SafetyNumber},
		Vm:          vm,
	})
	switch {
	case errors.Is(err, ErrCloudEnclaveVmStands):
		record.keepLeft(CloudLeftVm)
		return cloudEnclaveRefused(record)
	case errors.Is(err, ErrCloudEnclaveEvidence), errors.Is(err, ErrCloudEnclaveEnrolled):
		record.keepLeft(vm.left)
		return cloudEnclaveRefused(record)
	case errors.Is(err, ErrCloudEnclaveInvalid):
		return cloudRefusal(CloudCodeEvidence, "the stack's B is no enclave's in the person's own cloud")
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
		return nil, cloudRefusal(CloudCodeEvidence, "the enclave's provisioning was interrupted after its evidence: delete the stack and create it again (QD-1669)")
	}
	return run, nil
}

// The admit step of an enclave kind (the file's comment): pending "admission" until the admission takes effect, then
// the settings sent.
func (self *cloudCreateRun) enclaveAdmit(ctx context.Context, record *CloudStackRecord) (string, error) {
	wizard := self.wizard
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
	if run.sealed == nil {
		settings, err := cloudEnclaveSettings(record, provider)
		if err != nil {
			return "", err
		}
		if run.sealed, err = provider.SealSettings(run.verified, &CloudEnclaveSettingsArgs{EnclaveSettings: settings}); err != nil {
			return "", err
		}
	}
	call, err := wizard.enclaveCall(ctx, run.verified)
	if err != nil {
		return "", err
	}
	return "", provider.SendSettings(ctx, run.sealed, call)
}

// The enclave's settings as its sealed bundle carries them: enclaves/<id>.json's object for the stack's enclave, its
// shape, role and cloud as provider, with no incarnation's provisioning state. The indexer enclave reads no vault, so
// this is its only copy (enclave_store.go); an agents' enclave's sponsor's harness config is not sealed beside it yet.
func cloudEnclaveSettings(record *CloudStackRecord, provider *CloudEnclaveProvider) ([]byte, error) {
	return MarshalEnclaveSettingsFile(&EnclaveSettingsFile{
		Version: enclaveSettingsVersion, EnclaveId: *record.EnclaveId, Shape: record.Shape, Role: cloudEnclaveSettingsRole(record.Kind),
		Provider: record.Cloud,
	}, provider.args.Admitter.settings)
}

// The designate step of an enclave kind: the indexer enclave at network scope for the record's services, with store
// where the person chose it; an agents' enclave nothing.
func (self *cloudCreateRun) enclaveDesignate(ctx context.Context, record *CloudStackRecord) error {
	if record.Kind != CloudKindIndexerEnclave {
		return nil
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
			return nil, errors.New("the answer came from another sidecar than the enclave's")
		}
		return answer, nil
	}, nil
}
