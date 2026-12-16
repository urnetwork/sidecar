// ur daemon's cloud methods (owner decision 817, DESIGN-COMPUTE.md §11.3, STORAGE-814 T65): the root's
// DaemonCloudMethods over each hosted Sidecar's wizard, registered with every other control method. The wizard keeps
// its stack records in the member's vault and this device's per-stack key and credential in the instance's keychain
// namespace. The adapters of GCP and AWS are cloud-gcp's and cloud-aws's (T66, T67): until one registers here, the
// wizard offers no cloud and every plan and create is CLOUD_NOT_OFFERED. ur's daemon mints no invite of its own (the
// admin command runner is the app's), so a create here stops at the invite until one is wired. ur native-host relays
// none of these: its allow-list holds no cloud method.

package main

import (
	"github.com/urnetwork/sidecar"
)

// The cloud adapters ur's daemon offers, by cloud; cloud-gcp's and cloud-aws's files add theirs from init.
var urCloudAdapters = map[string]func(running *sidecar.Sidecar) (sidecar.CloudAdapter, error){}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urCloudMethods)
}

// The cloud methods over target where it hosts Sidecars; none for a target that hosts none.
func urCloudMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if _, ok := target.(*urDaemonNetwork); !ok {
		return nil
	}
	return sidecar.DaemonCloudMethods(&sidecar.DaemonCloudBackends{Wizard: urCloudWizard})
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
