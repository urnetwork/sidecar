// The default policy's rule for a public name that stays until it's ended (§13.9), an authorization feature
// (DESIGN-COMPUTE §16.6), publish_until_ended.
//
//	implicit  acl_implicit_publish.hujson, the feature's fragment, which a network with no document compiles after the
//	          frozen implicit document once a base turns the feature on. The implicit document's first request gives a
//	          week and never changes (acl_mail_rules.go says why), so the longer ask is a rule beside it
//	document  a network with a document of its own has the times that it names: its Owner or Admin writes maxExpiry none
//	bounds    the rule is every network's, and its plan bounds it: a week on Community and 24 hours in a network's first
//	          days, which the device holds an ask to before it asks anybody (tlsPublishBackend.planLongest) and the sockets
//	          service holds each registration to (TlsNamespaceHooks.publishLifetimeCap)
//	older     in a network made before the feature a public name lasts a week at most until an Owner or Admin turns it on
//
// On every leg, since every reader of the log compiles this row: root Id, no connect type.

package sidecar

import (
	_ "embed"
)

//go:embed acl_implicit_publish.hujson
var aclImplicitPublishFragment []byte

// This build implements the publish_until_ended feature: every reader here compiles its fragment past the base that
// turns it on.
func init() {
	registerAuthFeature(AuthFeaturePublishUntilEnded, aclImplicitPublishFragment)
}
