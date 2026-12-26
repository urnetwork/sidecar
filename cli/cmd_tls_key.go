// ur tls key rotate (§13.8's Key row): a new TLS key for this device, which is made anew every 180 days by itself. The
// daemon sets it beside the one serving and orders its certificate; the old key serves until that is installed.
//
//	ur tls key rotate                a new key because the person asks
//	ur tls key rotate --suspected    a new key because someone else may have the old one, whose certificates are revoked as
//	                                 compromised once the new one serves
//
// A person's, confirmed on /dev/tty, since each spends one of the certificates the network may order.

package main

import (
	"context"
	"slices"

	"github.com/urnetwork/sidecar"
)

// The control method ur tls key rotate calls.
const urMethodTlsKeyRotate = "tls.key.rotate"

// tls.key.rotate's params.
type urTlsKeyRotateParams struct {
	Network string `json:"network,omitempty"`
	// Someone else may have the old key.
	Suspected bool `json:"suspected,omitempty"`
}

// tls.key.rotate's reply: the new key is set.
type urTlsKeyRotateReply struct {
	// A certificate on the old key serves now, and the new key's is on order. A device that never needed one orders none.
	Serving bool `json:"serving,omitempty"`
}

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urTlsKeyMethods)
}

// The key method, on a target that hosts Sidecars.
func urTlsKeyMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	if network, ok := target.(*urDaemonNetwork); !ok || network == nil {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name:    urMethodTlsKeyRotate,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urTlsKeyRotateParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				if err := call.Sidecar.RotateTlsKey(ctx, params.Suspected); err != nil {
					return nil, err
				}
				serving := slices.ContainsFunc(call.Sidecar.TlsCertificates(), func(info *sidecar.TlsCertificateInfo) bool { return info.Presented })
				return &urTlsKeyRotateReply{Serving: serving}, nil
			},
		},
	}
}

// ur tls key rotate, whose old key someone else may have when suspected.
func runUrTlsKeyRotate(ctx context.Context, cli *urCli, network string, suspected bool) error {
	question := "make a new TLS key for this device?"
	if suspected {
		question = "make a new TLS key for this device, and have the old key's certificates revoked as compromised?"
	}
	confirmed, err := confirmOnTty(cli, question)
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urTlsKeyRotateReply{}
	if err := cli.callDaemon(ctx, urMethodTlsKeyRotate, &urTlsKeyRotateParams{Network: network, Suspected: suspected}, true, reply); err != nil {
		return err
	}
	if !reply.Serving {
		cli.printf("a new TLS key is set: this device serves no certificate now, and its next one is on the new key\n")
		return nil
	}
	cli.printf("a new TLS key is set: the old one serves until the new one's certificate is installed\n")
	if suspected {
		cli.printf("the old key's certificates are revoked then\n")
	}
	return nil
}
