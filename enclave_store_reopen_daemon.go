//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The daemon's half of the network's storage in an enclave (enclave_store_reopen_status.go): where it stands, and the
// person's yes that opens it again, with this computer's unlock and the person's key.
package sidecar

import (
	"context"
)

const (
	DaemonMethodStorageEnclave       = "storage.enclave"
	DaemonMethodStorageEnclaveUnlock = "storage.enclave.unlock"
)

// ctx for a yes of call's that may open the network's storage in an enclave: what signs it asks for this computer's unlock
// and for the person's key.
func daemonCloudUnlock(ctx context.Context, call *DaemonCall) context.Context {
	return call.WithDeviceUnlock(daemonCloudPresence(ctx, call), ctx)
}

// storage.enclave, which gives an EnclaveStoreStatus, and storage.enclave.unlock, confirmed, which gives a
// CloudCreateResult and whose steps the daemon owns after it answers.
func daemonEnclaveStoreMethods(backends *DaemonCloudBackends) []*DaemonMethod {
	return []*DaemonMethod{
		daemonCloudMethod(DaemonMethodStorageEnclave, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStacksParams) (any, error) {
			return wizard.EnclaveStore(ctx)
		}),
		{
			Name: DaemonMethodStorageEnclaveUnlock, Network: true, Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				wizard, err := daemonCloudWizard(backends, call)
				if err != nil {
					return nil, err
				}
				params := &DaemonCloudStackParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				return wizard.labeled(wizard.unlockStore(daemonCloudUnlock(ctx, call), params.StackId, call.daemon.launchCloudCreate))
			},
		},
	}
}
