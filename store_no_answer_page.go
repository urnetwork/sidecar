//go:build sidecar_page || sidecar_http || ios_extension

package sidecar

// See store_no_answer.go.
const storeTellsNoAnswer = false

// These run no model of their own, so they never go on offline. A browser doesn't tell a certificate error from no network either.
func storeDidNotAnswer(err error) bool {
	return false
}

// See store_no_answer.go.
func storeAnswered(err error) bool {
	return err != nil
}

// See store_no_answer.go.
func storeConnectionUnsafe(err error) bool {
	return false
}

// See store_no_answer.go.
func (self *EvsClient) storeIdentity() string {
	return ""
}
