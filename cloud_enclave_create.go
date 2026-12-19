//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// The wizard's create of an enclave kind in the person's own cloud (DESIGN-COMPUTE §11.7's steps there; D-ENC-19,
// D-ENC-20; STORAGE-814's T71): the engine's steps (cloud_wizard.go) with the enclave's own at four of them, each
// through the provider (cloud_enclave.go), on a wizard whose CloudWizardArgs.Enclaves is set:
//
//	invite     the enclave's id, B for its first incarnation naming the cloud and no broker, and the nonce its evidence
//	           binds (CloudEnclaveProvider.NewBootstrap), kept in the stack record before the VM is made
//	create     the adapter writes B and the nonce to the VM's metadata beside the invite; an adapter that cannot delete
//	           the VM alone (CloudVmDeleter) makes no enclave, refused before anything is made
//	evidence   the evidence framed onto the VM's serial console, verified and matched to the sidecar its boot line named
//	           (Verify), any refusal deleting the VM alone, its data disk kept (D-ENC-19); the person's confirmed
//	           create is their kind 19 approval, its fields the stack's enclave id, cloud and shape
//	admit      the verified sidecar admitted with bit 4, beside bit 3 for an agents' enclave (Admit); once the newest
//	           verified state admits it, the settings sealed to its P go over the overlay (SealSettings, SendSettings);
//	           create answers pending "admission" while the admission waits for the log or for an Owner's or Admin's
//	           cosign
//	designate  the indexer enclave designated at network scope for the record's services, with store where the person
//	           chose it (DesignateIndexer); an agents' enclave is designated nothing
//
// The verified pass, whether the admission was filed and the sealed settings live in the wizard's memory alone, by
// stack: a create that waited for its admission goes on from them on this device, and a retry sends the same sealed
// bytes, the only ones the incarnation takes. A create interrupted after its evidence, on a wizard built again, does not
// resume from the record: the verifier spends each nonce once, so that evidence cannot pass again, and the owner chose a
// retry from the start (QD-1669). Create then refuses CLOUD_EVIDENCE before anything is admitted, and the person deletes
// the stack and creates again. The automatic restart (the VM deleted alone, a new nonce, the next incarnation on the same
// data disk) is not built.
//
// Without a provider, an enclave kind's VM is made with no B and create stops at its evidence, CLOUD_EVIDENCE, nothing
// admitting it, as before (cloud_wizard.go).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"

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

// Keeps run as stackId's.
func (self *CloudWizard) keepEnclaveRun(stackId Id, run *cloudEnclaveRun) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.enclaveRuns[stackId] = run
}

// Forgets stackId's run.
func (self *CloudWizard) dropEnclaveRun(stackId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.enclaveRuns, stackId)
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

// The person's approval of the enclave as the confirmed create carries it: kind 19's enclave fields, the stack's
// enclave id, its first incarnation, its cloud as provider and its shape.
func cloudEnclaveApproval(record *CloudStackRecord) *protocol.EnclaveFields {
	return &protocol.EnclaveFields{EnclaveId: record.EnclaveId.Bytes(), Shape: record.Shape, Provider: record.Cloud, Incarnation: 1}
}

// The invite step's enclave part: the enclave's id, B and nonce made into record, once.
func (self *cloudCreateRun) makeEnclaveBootstrap(record *CloudStackRecord) error {
	if !cloudEnclaveKind(record.Kind) || self.wizard.args.Enclaves == nil || record.EnclaveId != nil {
		return nil
	}
	enclaveId := NewEnclaveId()
	bootstrap, nonce, err := self.wizard.args.Enclaves.NewBootstrap(&CloudEnclaveBootstrapArgs{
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
	record.EnclaveId, record.Bootstrap, record.Nonce = &enclaveId, bootstrap, nonce
	return nil
}

// A stack's VM as the provider reads and deletes it, through the stack's adapter.
type cloudEnclaveStackVm struct {
	adapter      CloudAdapter
	deleter      CloudVmDeleter
	stack        *CloudStackResources
	maxByteCount int64
}

// See CloudEnclaveVm.
func (self *cloudEnclaveStackVm) ReadConsole(ctx context.Context) ([]byte, error) {
	return self.adapter.ReadConsole(ctx, self.stack, self.maxByteCount)
}

// See CloudEnclaveVm.
func (self *cloudEnclaveStackVm) DeleteVm(ctx context.Context) error {
	return self.deleter.DeleteVm(ctx, self.stack)
}

// The evidence step of an enclave kind (the file's comment).
func (self *cloudCreateRun) enclaveEvidence(ctx context.Context, record *CloudStackRecord) error {
	if record.SidecarId == nil || record.Resources == nil {
		return fmt.Errorf("%w: no enrolled VM to verify", ErrCloud)
	}
	wizard := self.wizard
	// verified by this wizard already, the step not yet written: the nonce is spent, so the pass is taken as kept
	if run := wizard.enclaveRun(record.StackId); run != nil && run.verified != nil && bytes.Equal(run.nonce, record.Nonce) &&
		run.verified.SidecarId == *record.SidecarId {
		return nil
	}
	deleter, ok := self.adapter.(CloudVmDeleter)
	if !ok {
		return cloudRefusal(CloudCodeNotOffered, "the cloud's adapter cannot delete an enclave's VM alone")
	}
	vm := &cloudEnclaveStackVm{adapter: self.adapter, deleter: deleter, stack: record.Resources, maxByteCount: wizard.settings.ConsoleReadMaxByteCount}
	verified, err := wizard.args.Enclaves.Verify(ctx, &CloudEnclaveVerifyArgs{
		Approved:  cloudEnclaveApproval(record),
		Bootstrap: record.Bootstrap,
		Nonce:     record.Nonce,
		Enrolled:  CloudEnclaveEnrolled{SidecarId: *record.SidecarId, SafetyNumber: record.SafetyNumber},
		Vm:        vm,
	})
	switch {
	case errors.Is(err, ErrCloudEnclaveVmStands):
		return cloudRefusal(CloudCodeEvidence, "the VM's evidence was refused and its VM could not be deleted: delete the stack")
	case errors.Is(err, ErrCloudEnclaveEvidence), errors.Is(err, ErrCloudEnclaveEnrolled):
		return cloudRefusal(CloudCodeEvidence, "the VM's evidence was refused: its VM was deleted, its data disk kept")
	case errors.Is(err, ErrCloudEnclaveInvalid):
		return cloudRefusal(CloudCodeEvidence, "the stack's B is no enclave's in the person's own cloud")
	case err != nil:
		return err
	}
	wizard.keepEnclaveRun(record.StackId, &cloudEnclaveRun{nonce: bytes.Clone(record.Nonce), verified: verified})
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
