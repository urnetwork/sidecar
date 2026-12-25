//go:build !sidecar_testhooks

package smtpproof

// Whether FS-31's rows also run each part's circuit beside the relation (fs31Backend): this leg does.
const testCircuitsRun = true
