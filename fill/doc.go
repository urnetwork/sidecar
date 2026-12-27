// Package fill holds the rules of filling a login into another program, in one place for every app: what a site is, which
// login is for it, a passkey's bytes, a one-time code, a new password, and the sealed copy of the logins that a helper
// reads where no Sidecar runs (DESIGN.md §15.8, §18.15; DESIGN-UI.md B8).
//
// Apple gives the extension that fills a hard bound on its memory, so nothing here imports the rest of this repository, or
// connect, or protobuf: the standard library and golang.org/x/net's idna and publicsuffix alone, which check's layering row
// holds. The core calls the same functions for Android, for a paired device and for ur, so there is one answer everywhere.
//
//	site      site.go. One https host on the default port, whole: a parent, a sibling and a child are other sites
//	app       app_link.go. An Android app is a site's where the site's assetlinks.json says so of every signer
//	passkey   passkey.go. ES256 with attestation none, over the client data's hash that the platform gives
//	code      totp.go, RFC 6238. password.go draws a new password
//	copy      copy.go. The logins sealed to a P-256 key whose private half stays in the device's chip and needs the
//	          person's unlock for each use
//	saved     saved.go. What the helper saved, sealed for the app and for the helper's own next unlock
//
// No error or log line here names a site, an account, a code or a secret (I-7, I-13).
package fill
