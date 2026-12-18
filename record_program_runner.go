//go:build !ios_extension

// The runner's separate proof of access to the sponsor's schedule.
// Ordinary program, share and schedule edits still use recordProgramVault.
package sidecar

// Resolve only an active agents' incarnation with a consented signer
// and the actual read and write rights to the sponsor's own vault.
// The record verifier supplies the historical snapshot at the push.
// The scheduler supplies a fresh view for each operation.
func recordProgramRunnerVault(auth RecordAuthView, runner Id) (Id, Id, bool) {
	view, ok := auth.(*configRecordAuth)
	if !ok || view == nil || runner == (Id{}) {
		return Id{}, Id{}, false
	}
	row := view.state.SidecarRow(runner)
	admission, ok := ConfigRowEnclaveAdmission(row)
	if !ok || !admission.Agents || !view.acl.EvsMember(runner, admission.MemberId, view.at) {
		return Id{}, Id{}, false
	}
	vault, ok := view.Vault(admission.MemberId)
	if !ok || recordIsTeamLog(auth, vault) || !view.Reads(vault, runner) || !view.Writes(vault, runner) {
		return Id{}, Id{}, false
	}
	return admission.MemberId, vault, true
}
