//go:build !ios_extension && !sidecar_http && js

package sidecar

// A browser's page has no network exit to load a message's pictures through, and nothing here goes out by any other
// way: they stay off, and the page says so.
func (self *MailClient) picturesEgress() (*FetchClient, FetchSessionOpener, error) {
	return nil, nil, ErrMailSentPicturesOff
}
