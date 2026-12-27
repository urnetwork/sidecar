//go:build !ios_extension && sidecar_http

// The build that serves http alone has no person: mail_rules.go's other half.

package sidecar

// See mail_rules.go.
type MailRulesStatus struct{}

// This build has no mail rules to report.
func (self *MailClient) rulesStatus() *MailRulesStatus {
	return nil
}
