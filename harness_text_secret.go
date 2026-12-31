//go:build !ios_extension && !sidecar_http

package sidecar

// A text of a tool's own as it may be said on this network, "" for not at all, and what the reader has to know of that, ""
// where it is whole (record_secret_text.go).
func harnessTextWithoutSecrets(network harnessDesignNetwork, text string) (shown string, note string) {
	matches, err := network.ResultMatcher()
	if err != nil {
		return "", secretTextUnread
	}
	isCredential, err := network.CredentialMatcher()
	if err != nil {
		return "", secretTextUnread
	}
	return (&secretTextReader{matches: func(data []byte) bool { return matches(data) }, isCredential: isCredential}).without(text)
}
