//go:build !ios_extension && !sidecar_http

// The network's indexer enclave's shape (DESIGN-SECOND-PASS.md §48.14, its item 32's §11.5 rows; D-TIER-7, D-TIER-16;
// Q-TIER-8, Q-TIER-9; R-TIER-13; tier-month-reserve-shapes), built before the second pass folds entry 23 in as
// DESIGN-COMPUTE §48.14:
//
//	cpu-1   1 vCPU, 2 GiB and 10 GiB of scratch, the size of Cathedral's smallest room, sealed-1x2: the indexer's
//	        default, so a tier's mail enclave costs what §48.5 prices ($4.38 a month at $0.006 an hour, the markup in).
//	        It must fit a network of 5 mailboxes, each with five years of mail at 100 messages a day, under 1.6 GiB
//	        (TIER-12)
//	cpu-2s  2 vCPU, 4 GiB and 10 GiB, Cathedral's second room, sealed-2x4, $8.76 a month: the step up the setup
//	        offers a network whose mail needs more, more than 5 mailboxes to index, its difference paid from the
//	        allowance
//
// The setup's sheet (§11.10's, DESIGN-UI.md T67) reads EnclaveIndexerShapeFor for the shape it shows chosen and whether
// it is the step up. This is the brokered indexer's choice: an indexer in the person's own cloud keeps the cloud
// wizard's shapes (cloud_settings.go), whose smallest confidential machine types have 2 vCPU, so cpu-1 maps to none
// there (question tier-month-reserve-shapes-own-cloud-cpu-1).

package sidecar

// What the indexer's setup offers (QD-702).
type EnclaveIndexerShapeSettings struct {
	// The indexer's default shape: cpu-1.
	DefaultShapeId string
	// The step up a network whose mail needs more is offered: cpu-2s.
	StepUpShapeId string
	// The most mailboxes the default shape indexes: 5, past which the setup offers the step up.
	DefaultMailboxMaxCount int
	// The hours of the average month the sheet's monthly price counts: 730 (§48.5).
	MonthHourCount int64
}

// The defaults, the only place one is set.
func DefaultEnclaveIndexerShapeSettings() *EnclaveIndexerShapeSettings {
	return &EnclaveIndexerShapeSettings{
		DefaultShapeId:         "cpu-1",
		StepUpShapeId:          "cpu-2s",
		DefaultMailboxMaxCount: 5,
		MonthHourCount:         730,
	}
}

// What the indexer's setup sheet shows.
type EnclaveIndexerShapeOffer struct {
	// The shape the sheet shows chosen.
	ShapeId string
	// Whether it is the step up, offered because the network's mail is past what the default indexes; the sheet then
	// shows the difference paid from the allowance.
	StepUp bool
}

// The shape the indexer's setup offers a network with mailboxCount mailboxes to index (see the file header); nil
// settings take the defaults.
func EnclaveIndexerShapeFor(settings *EnclaveIndexerShapeSettings, mailboxCount int) *EnclaveIndexerShapeOffer {
	if settings == nil {
		settings = DefaultEnclaveIndexerShapeSettings()
	}
	if settings.DefaultMailboxMaxCount < mailboxCount && settings.StepUpShapeId != "" {
		return &EnclaveIndexerShapeOffer{ShapeId: settings.StepUpShapeId, StepUp: true}
	}
	return &EnclaveIndexerShapeOffer{ShapeId: settings.DefaultShapeId, StepUp: false}
}
