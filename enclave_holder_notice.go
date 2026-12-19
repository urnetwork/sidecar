//go:build !ios_extension

// CO-116 language on a brokered, attested machine without independent
// custody evidence. The sealed action's provider cannot opt out.
package sidecar

// The same words on the offer, launch and approval.
const enclaveAnonymousHolderWarning = "Whoever holds this machine could read everything your devices hold, by an attack no check can detect."

// A network indexer's additional exposure before personal mailbox access.
const enclaveAnonymousIndexerWarning = "Its holder could read every member’s mail it receives."
