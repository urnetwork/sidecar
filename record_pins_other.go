//go:build js || ios_extension || sidecar_http

package sidecar

// Native disk selection is unavailable on these builds.
func recordPinsOnDisk(store SidecarStore) bool { return false }

// These builds have no native sealed working files.
func newRecordPinSession(host *Sidecar, networkId Id, store SidecarStore) recordPinSession {
	return nil
}

// Keep the existing document and single store write on these builds.
func writeRecordPinsNative(store SidecarStore, logId Id, pins *recordPins) (bool, error) {
	return false, nil
}

// Read the complete document on these builds.
func readRecordPinsOrdinary(chain *RecordChainStore, logId Id) (*recordPins, error) {
	return readRecordPins(chain, logId)
}
