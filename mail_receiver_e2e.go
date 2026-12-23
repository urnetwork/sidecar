//go:build linux && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && sidecar_e2e && sidecar_pending && sidecar_localstack && sidecar_testhooks

// How long the stock `ur` of an end-to-end case waits before it serves a new receiver key. A resolver may hold an older
// answer for the TLSA's TTL, so a receiver waits two of them, ten minutes (§15.5, RFC 7671 §8.1). A case's private
// zone has no such resolver, and an app's core there is given a shorter TTL by its settings. A daemon in its own process
// has no caller to give it any, so the case names it in the daemon's environment. No release has these tags.
package sidecar

import (
	"os"
	"time"
)

// The TTL a case gives its daemon's receiver, as time.ParseDuration reads it.
const mailReceiverE2eTtlEnv = "UR_E2E_MAIL_TLSA_TTL"

func init() {
	ttl, err := time.ParseDuration(os.Getenv(mailReceiverE2eTtlEnv))
	if err != nil || ttl <= 0 {
		return
	}
	mailReceiverE2eDefaults = func(settings *MailReceiverSettings) {
		settings.TlsaTtl = ttl
	}
}
