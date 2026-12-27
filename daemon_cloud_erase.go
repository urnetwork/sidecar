//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The daemon's half of a cloud stack's deletion: the key of the person at this computer for what the delete signs, and
// the reply that names what the cloud kept.

package sidecar

import (
	"context"
)

// cloud.delete's reply.
type DaemonCloudDeleteReply struct {
	Done bool `json:"done"`
	CloudErased
}

// cloud.delete. The delete of an indexer enclave ends its designation too, which may ask for the person's key.
func daemonCloudDelete(ctx context.Context, wizard *CloudWizard, params *DaemonCloudDeleteParams) (any, error) {
	erased, err := wizard.Erase(ctx, &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: params.StackId, Cloud: params.Cloud},
		DeleteStore: params.DeleteStore, FactsSha256: params.FactsSha256, Removed: params.Removed})
	if err != nil {
		return nil, err
	}
	return &DaemonCloudDeleteReply{Done: true, CloudErased: *erased}, nil
}

// ctx with the key of the person at this computer, where its own authenticator holds one.
func daemonCloudPresence(ctx context.Context, call *DaemonCall) context.Context {
	if call.daemon == nil {
		return ctx
	}
	check := call.daemon.PresencePromptWithin(ctx, call.Sidecar)
	if check == nil {
		return ctx
	}
	return WithEnclavePresence(ctx, check)
}
