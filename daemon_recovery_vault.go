//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
)

// Opens the person's vault on this device by their recovery code (Sidecar.OpenVaultWithCode).
const DaemonMethodRecoveryOpenVault = "recovery.open_vault"

// The words as typed, which a request may carry once and a reply never.
type DaemonRecoveryOpenVaultParams struct {
	Network string `json:"network,omitempty"`
	// the member the person's app is signed in as, empty for whoever this device is: another one's vault isn't asked for
	ExpectedMemberId string `json:"expected_member_id,omitempty"`
	Words            []byte `json:"words"`
}

// Whether the recovery words opened the vault on this device.
type DaemonRecoveryOpenVaultReply struct {
	// VaultCodeRefusal's word, empty once the vault is open here.
	Refusal string `json:"refusal,omitempty"`
}

var errDaemonRecoveryWords = errors.New("opening your private storage takes the recovery code's 12 words")

// The person's acts by their recovery code on a device that is let in already.
func DaemonRecoveryVaultMethods() []*DaemonMethod {
	return []*DaemonMethod{{
		Name:    DaemonMethodRecoveryOpenVault,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			// the request's line held them too, and goes with this call
			defer clear(call.Params)
			params := &DaemonRecoveryOpenVaultParams{}
			decoder := json.NewDecoder(bytes.NewReader(call.Params))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(params); err != nil || len(params.Words) == 0 {
				clear(params.Words)
				return nil, errDaemonRecoveryWords
			}
			if params.ExpectedMemberId != "" && !ToolIdSame(call.Sidecar.Enrollment().MemberId, params.ExpectedMemberId) {
				clear(params.Words)
				return nil, ErrSidecarOtherMember
			}
			code, err := ParseRecoveryCode(string(params.Words))
			clear(params.Words)
			if err == nil {
				err = call.Sidecar.OpenVaultWithCode(ctx, code, SidecarActConfirmed)
			}
			if refusal := VaultCodeRefusal(err); refusal != "" {
				return &DaemonRecoveryOpenVaultReply{Refusal: refusal}, nil
			}
			if err != nil {
				return nil, err
			}
			return &DaemonRecoveryOpenVaultReply{}, nil
		},
	}}
}
