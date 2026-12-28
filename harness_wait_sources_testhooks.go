//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The sources and design text the waits register is checked over (DESIGN-COMPUTE §34.5; INTEGRATION.md's PAR-14), as
// the tested build holds them: the end-to-end test runs from a prebuilt binary beside no checkout, so it reads Appendix
// K, its decided amendments and the Harness's files from here and holds one to the other with sidecartest/harnesswaits.
// Only the sidecar_testhooks build has it, which no release leg is (§22.4), and only a binary that calls it carries it.

package sidecar

import (
	"embed"
	"io/fs"
)

//go:embed DESIGN-COMPUTE.md DESIGN-SECOND-PASS.md harness*.go agents_work_activity.go
//go:embed acl_compute_features_on.go agents_deliver.go agents_harness_inbox.go agents_tools.go attest_collateral.go
//go:embed calendar_cards.go calendar_component.go calendar_http.go calendar_tool_write.go cloud_wizard.go
//go:embed compute_overruns.go device_limit.go enclave_admit.go enclave_keeper.go enclave_provision.go fetch_get.go
//go:embed file_open_park.go
//go:embed gateway_responses.go human_park.go infer_catalog_remote.go infer_direct_send.go infer_engine_share.go
//go:embed infer_pulls.go infer_tee_admission.go infer_tee_pin.go infer_tee_schedule.go listeners_daemon.go
//go:embed mail_block_client.go mail_block_secret.go mail_block_worker.go models_egress_dial.go oauth_client.go
//go:embed oauth_egress.go oauth_flow.go oauth_service_call.go oauth_strict.go plan_limit.go
//go:embed plan_signin_chatgpt.go plan_signin_grok.go program_import_keep.go program_import_runtime_approval.go
//go:embed program_import_rooms.go program_import_session.go program_import_setup.go program_schedule_sheet.go
//go:embed program_scheduled_execution.go program_scheduled_parks.go program_scheduled_run.go program_template_checks.go
//go:embed program_template_delivery.go program_template_fuzz.go provider_key_stop.go safety_auto_ok.go
//go:embed ssh_device_requested.go ssh_exec.go support_client.go
//go:embed thread_drop.go thread_finish_carry.go websearch_client.go
var testHookHarnessWaitSources embed.FS

// DESIGN-COMPUTE.md, DESIGN-SECOND-PASS.md, every file of the root package named
// harness*.go and every other file of it that names a row of Appendix K, by name.
func TestHookHarnessWaitSources() fs.FS {
	return testHookHarnessWaitSources
}
