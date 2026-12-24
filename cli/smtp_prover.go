package main

import (
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/smtpproof"
)

// The prover ur gives each of its Sidecars, which proves the member's mail to addresses outside URnetwork (§14.9,
// D-SMTP-18; owner decision 1214): smtpproof's, with no key set to fetch or check. The daemon sets it at startup, and
// its mail component times a proof at idle only once mail is on on this device.
func newSmtpProver() sidecar.SmtpProver {
	return smtpproof.NewProverF2(smtpproof.DefaultProverSettings(), nil)
}
