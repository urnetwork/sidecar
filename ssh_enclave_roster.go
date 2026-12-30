//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Sponsor inventory and attach for one measured agents' incarnation.
// Neither the list nor the dialer accepts addresses or key material
// from a command. Resolve both from current confirmed state.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// Offer a target only to the sponsor who can read this directory.
// A missing vault cannot prevent a person from seeing their devices.
func (self *Sidecar) sshEnclaveRoster(ctx context.Context, member Id) ([]RemoteHarnessEnclave, error) {
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil {
		return nil, ctx.Err()
	}
	place, err := store.place()
	if err != nil || place.memberId != member {
		return nil, ctx.Err()
	}
	state, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	var rows []RemoteHarnessEnclave
	now := time.UnixMilli(max(state.TimeMs(), clockOrReal(self.clock).Now().UnixMilli()))
	err = store.walk(ctx, func(file *EnclaveSettingsFile) error {
		if file.Role != "agents" || len(file.Incarnations) == 0 {
			return nil
		}
		last := file.Incarnations[len(file.Incarnations)-1]
		row := RemoteHarnessEnclave{
			Name: file.Name, EnclaveId: file.EnclaveId, Incarnation: last.Incarnation, State: "unavailable", Provider: file.Provider, Label: file.Label,
		}
		if last.Step == EnclaveStepRunning && last.SidecarId != nil {
			peer := *last.SidecarId
			admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(peer))
			if ok && admission.Agents && admission.MemberId == member &&
				admission.EnclaveTagId == EnclaveIdTagAtom(file.EnclaveId) && acl.EvsMember(peer, member, now) {
				row.SidecarId = peer
			}
		}
		rows = append(rows, row)
		return nil
	})
	if errors.Is(err, ErrEnclaveSettingsWriter) {
		return nil, ctx.Err()
	}
	if _, offline := EvsHolderOfflineOf(err); offline || errors.Is(err, ErrEnclaveSettingsUnavailable) {
		// the walk reads the directory as it stands now, so evs answers a holder that is away as an error
		return nil, errRemoteHarnessUnread
	}
	if err != nil {
		return nil, err
	}
	return rows, nil
}

// What a failed read of an enclave's settings says of it: nothing yet where their holder did not answer, and otherwise that
// the settings name no such enclave for this device.
func sshEnclaveReadError(err error) error {
	for _, final := range []error{ErrEnclaveNameMissing, ErrEnclaveNameAmbiguous, ErrEnclaveSettingsWriter, ErrEnclaveSettingsUnreadable} {
		if errors.Is(err, final) {
			return ErrRemoteHarnessUnavailable
		}
	}
	return errRemoteHarnessUnread
}

// The newest settings record must still name the same running host.
// A new incarnation displaces the old one even before it is ready.
func sshEnclaveFromSettings(file *EnclaveSettingsFile, target RemoteHarnessTarget, formats *EnclaveFormatSettings) (*sshEnclaveInstance, error) {
	if file == nil || file.Role != "agents" || file.EnclaveId != target.EnclaveId || file.Name == "" ||
		target.Name != "enclave:"+file.Name || target.DeviceId != (Id{}) || len(file.Incarnations) == 0 {
		return nil, ErrRemoteHarnessUnavailable
	}
	last := file.Incarnations[len(file.Incarnations)-1]
	if last == nil || last.Step != EnclaveStepRunning || last.Incarnation != target.Incarnation ||
		last.SidecarId == nil || *last.SidecarId != target.writer {
		return nil, ErrRemoteHarnessUnavailable
	}
	keys, err := last.PublicKeys()
	if err != nil || keys == nil {
		return nil, ErrEnclaveEvidenceInvalid
	}
	result, err := last.AttestationResult()
	if err != nil {
		return nil, ErrEnclaveEvidenceInvalid
	}
	// Only a room at Cathedral as offered is recorded with no
	// attestation, and then with no label either (QD-1632).
	room := result == nil && file.Provider == EnclaveProviderCathedral
	if result == nil && (!room || file.Label != "") ||
		result != nil && (result.GetProvider() != file.Provider || result.GetLabel() != file.Label) {
		return nil, ErrEnclaveEvidenceInvalid
	}
	instance := &sshEnclaveInstance{
		id: file.EnclaveId, network: target.NetworkId, device: target.writer,
		incarnation: last.Incarnation, bootstrap: last.Bootstrap, keys: keys, result: result, room: room,
	}
	if _, err := instance.check(formats); err != nil {
		return nil, err
	}
	return instance, nil
}

// A room gives no evidence at a session, so this device's own policy is what still stands behind its host: a freshness
// ticket, and the policy pinning Cathedral now (INTEGRATION ENC-1).
func (self *Sidecar) sshRoomCurrent(ctx context.Context) error {
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return err
	}
	if err := gate.RemoteWork(ctx, ComputeRemoteEnclaveStart); err != nil {
		return err
	}
	policy, err := gate.PolicyCurrent()
	if err != nil {
		return err
	}
	pins, err := policy.CathedralPins(self.settings.Attest)
	if err != nil {
		return err
	}
	_, err = pins.RoomImage(gate.Now().UnixMilli())
	return err
}

// Reopen the member's selected file at each new connection. Key and
// sponsor checks precede dialing. The receiving endpoint repeats them.
func (self *Sidecar) openSshEnclaveHarness(ctx context.Context, target RemoteHarnessTarget, session Id,
	origin *HarnessOrigin, probe bool, dial SshDeviceDial) (*HarnessRemoteSessionArgs, error) {
	if target.scopeLock == nil {
		target.scopeLock = new(sync.Mutex)
	}
	if target.EnclaveId == (Id{}) || target.writer == (Id{}) || target.scope == nil || !target.standing() ||
		dial == nil || !strings.HasPrefix(target.Name, "enclave:") || !sshLaunchAllowed(ctx, target.writer, session, origin, probe) {
		return nil, ErrHarnessRpcRefused
	}
	local, err := self.followedSshIdentity(ctx)
	if err != nil || local.network != target.NetworkId || local.device != target.CallerId || local.device == target.writer {
		return nil, ErrSshDeviceKeyRefused
	}
	store, err := self.EnclaveSettingsStore()
	if err != nil || store == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	place, err := store.place()
	if err != nil || place.sidecarId != local.device || place.memberId != target.MemberId {
		return nil, ErrHarnessRpcRefused
	}
	id, err := store.ResolveName(ctx, target.Name[len("enclave:"):])
	if err != nil {
		return nil, sshEnclaveReadError(err)
	}
	if id != target.EnclaveId {
		return nil, ErrRemoteHarnessUnavailable
	}
	read, err := store.readAt(ctx, place, id)
	if err != nil {
		return nil, sshEnclaveReadError(err)
	}
	if read == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	verifier, err := self.EnclaveVerifier()
	if err != nil || verifier == nil {
		return nil, ErrEnclaveEvidenceInvalid
	}
	instance, err := sshEnclaveFromSettings(read.File, target, verifier.formats)
	if err != nil {
		return nil, err
	}
	// before the dial, whose handshake is timed. The challenge refuses without one.
	if !EnclaveCloudKnown(instance.provider()) {
		if gate, err := self.ComputePolicyGate(); err == nil {
			gate.FetchCurrent(ctx)
		}
	}
	if instance.room {
		if err := self.sshRoomCurrent(ctx); err != nil {
			return nil, err
		}
	}
	key, err := local.registry.HostKey(instance.id, target.writer, instance.keys.GetSshHostPublicKey())
	if err != nil {
		return nil, err
	}
	grant := &sshDeviceGrant{
		local: local, enclave: instance, source: AclSidecarSubject(local.device), target: target.writer,
		sourceKey: local.signer.PublicKey(), targetKey: key,
	}
	command, _ := ctx.Value(sshCommandDialKey{}).(*sshCommandDial)
	if command != nil {
		grant.login = command.user
	}
	if err := grant.verifyFollowed(ctx); err != nil {
		return nil, sshEnclaveRefusalOf(sshEnclaveRefusal(target.Name, err), ErrHarnessRpcRefused)
	}
	if !target.standing() {
		return nil, ErrHarnessRpcRefused
	}
	if command != nil && command.connections != nil {
		return nil, self.callSshCommand(ctx, command, target, grant, verifier, origin, dial)
	}
	// Carry the already verified admission only to the private
	// connection, never to the caller or to a public socket. It is
	// checked at each read and write, for as long as this device runs.
	life := target.scope.host.ctx
	allowed := func() bool {
		return target.standing() && grant.verifyFollowed(life) == nil && (command == nil || command.allowed(ctx, target.writer, session, origin, probe))
	}
	private := context.WithValue(ctx, sshEnclaveWindowKey{}, &sshEnclaveWindow{core: self, network: target.NetworkId, device: target.writer, allowed: allowed})
	conn, err := dial(private, target.NetworkId, target.writer)
	if err != nil {
		return nil, err
	}
	if conn == nil || !target.standing() || grant.verifyFollowed(ctx) != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, ErrHarnessRpcRefused
	}
	return local.openAttachChannel(ctx, conn, target.writer, session, self.SignHarnessAttachOrigin, origin, probe, instance, verifier)
}

// Only the signed enclave entry above may authorize a private window.
type sshEnclaveWindow struct {
	core    *Sidecar
	network Id
	device  Id
	// the connection ends once the server has proved its host key, before this side signs in (enclaveSshHostKey)
	hostKey bool
	allowed func() bool
}

// The typed marker carries no authority itself. The value contains
// the live verifier and cannot serve as a comparable context key.
type sshEnclaveWindowKey struct{}
