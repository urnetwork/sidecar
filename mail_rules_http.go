//go:build !ios_extension && sidecar_http

// The build that serves http alone turns no authorization feature on and has no person: mail_rules.go's other half.

package sidecar

// See mail_rules.go.
type MailRulesStatus struct{}

// This build has no mail rules to report.
func (self *MailClient) rulesStatus() *MailRulesStatus {
	return nil
}

// See mail_rules.go.
func (self *MailClient) rulesRefusal(err error) error {
	return err
}
