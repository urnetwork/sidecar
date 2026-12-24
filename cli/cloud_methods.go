// ur daemon's cloud methods (owner decision 817, DESIGN-COMPUTE.md §11.3, STORAGE-814 T65): the root's
// DaemonCloudMethods over each hosted Sidecar's wizard, registered with every other control method. The wizard keeps
// its stack records in the member's vault and this device's per-stack key and credential in the instance's keychain
// namespace. Each hosted Sidecar has one wizard, made at its first cloud call and kept, so a setup sign-in begun in one
// call (cloud.sign_in_begin, or an AWS create's console page) is still open at cloud.sign_in_end, and the adapters
// keep their sessions in memory between calls. The adapters of GCP and AWS are cloud-gcp's and cloud-aws's (T66, T67;
// cloud_aws.go registers AWS's): a cloud none registers is not offered, and its plan and create are
// CLOUD_NOT_OFFERED. A confirmed create uses the hosted device's mint for an ordinary, untagged VM. The daemon
// supplies no authority for a tagged indexer enclave. The native host relays no cloud method.

package main

import (
	"sync"

	"github.com/urnetwork/sidecar"
)

// The cloud adapters ur's daemon offers, by cloud; cloud-gcp's and cloud-aws's files add theirs from init.
var urCloudAdapters = map[string]func(running *sidecar.Sidecar) (sidecar.CloudAdapter, error){}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urCloudMethods)
}

// The cloud methods over target where it hosts Sidecars; none for a target that hosts none.
func urCloudMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	running, ok := target.(*urDaemonNetwork)
	if !ok {
		return nil
	}
	backends := &sidecar.DaemonCloudBackends{Wizard: urCloudWizards.wizard}
	if running.daemon != nil {
		return running.daemon.CloudMethods(backends)
	}
	return sidecar.DaemonCloudMethods(backends)
}

// Each hosted Sidecar's wizard, made once by make and kept.
type urCloudWizardCache struct {
	make func(running *sidecar.Sidecar) (*sidecar.CloudWizard, error)

	stateLock sync.Mutex
	wizards   map[*sidecar.Sidecar]*sidecar.CloudWizard
}

// The daemon's wizards.
var urCloudWizards = &urCloudWizardCache{make: urCloudWizard, wizards: map[*sidecar.Sidecar]*sidecar.CloudWizard{}}

// running's wizard: the one kept, else a new one, kept once it is made.
func (self *urCloudWizardCache) wizard(running *sidecar.Sidecar) (*sidecar.CloudWizard, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if wizard, ok := self.wizards[running]; ok {
		return wizard, nil
	}
	wizard, err := self.make(running)
	if err != nil {
		return nil, err
	}
	self.wizards[running] = wizard
	return wizard, nil
}

// The wizard on running, over the adapters registered.
func urCloudWizard(running *sidecar.Sidecar) (*sidecar.CloudWizard, error) {
	adapters := map[string]sidecar.CloudAdapter{}
	for cloud, adapter := range urCloudAdapters {
		made, err := adapter(running)
		if err != nil {
			return nil, err
		}
		adapters[cloud] = made
	}
	return running.NewCloudWizardOn(&sidecar.CloudWizardHostArgs{Adapters: adapters})
}
