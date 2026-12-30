//go:build !js && !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
	"time"
)

// Keys whose hosted selector signs once the sender's own lookup, under root over resolver, finds it served. The first
// use mints and posts the key, returned with the selector's record name.
func NewSmtpDkimKeysOverResolverForTest(t *testing.T, root string, resolver *MailSenderResolver, clock Clock) (func() error, string, []byte) {
	t.Helper()
	_, secrets := newSmtpDkimTestSecrets(t)
	publisher := &smtpDkimTestPublisher{}
	keys := newSmtpDkimTestKeys(secrets, publisher, newSmtpDkimTestClock())
	keys.SetAuthorityForTest(root, mailSenderRecordLookup(root, resolver, clock, time.Minute))
	current := func() error {
		key, err := keys.Current(t.Context(), testDkimBurnerDomain)
		if err == nil {
			key.Release()
		}
		return err
	}
	if current() == nil {
		t.Fatal("signed without proof")
	}
	posted := publisher.lastCall().Publish[0]
	return current, SmtpDkimKeyName(posted.Selector, testDkimBurnerDomain), posted.PublicKey
}
