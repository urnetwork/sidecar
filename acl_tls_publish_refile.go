// The verified policy precondition for re-filing a live publication under one requested grant.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"

	"github.com/urnetwork/sidecar/protocol"
)

// Whether a rule belongs solely to one publisher's TLS publication: it names the publisher alone, the host and its
// socket name alone, and publish and listen alone.
func aclTlsPublicationRule(rule *aclRule, subjectId Id, host string, name string) bool {
	ownerAtom := AclDerivedAtom(AclDerivedAtomSidecar, subjectId.Bytes())
	row := rule.row
	return len(row.GetSrcAtoms()) == 1 && bytes.Equal(row.GetSrcAtoms()[0], ownerAtom.Bytes()) &&
		len(row.GetTargets()) == 2 && len(rule.publicNames) == 2 &&
		slices.Contains(rule.publicNames, host) && slices.Contains(rule.publicNames, name) &&
		len(row.GetActions()) == 2 && rule.allows(protocol.AclAction_ACL_ACTION_PUBLISH) &&
		rule.allows(protocol.AclAction_ACL_ACTION_LISTEN)
}

// The requested grants in force at nowMs that the publisher holds solely for the publication a publish action names,
// and that give its front another audience, app mode, pin, open routes or visitors-pay mode than the action: an earlier
// publish's, whose daemon stopped with it or whose raw link's key was lost. A standing rule is the config's, and none
// of them.
func (self *AclState) tlsPublishSupersededGrants(subjectId Id, action *protocol.CanonicalAction, nowMs int64) [][]byte {
	host := action.GetHost()
	name := "tls/" + strconv.FormatUint(uint64(action.GetPort()), 10) + "/" + host
	grantIds := [][]byte{}
	for i := range self.rules {
		rule := &self.rules[i]
		if !rule.activeAt(nowMs) || len(rule.row.GetSourceRuleId()) == 0 || !aclTlsPublicationRule(rule, subjectId, host, name) {
			continue
		}
		fields, _ := aclPublishGrantFields(rule)
		if fields.audience == aclPublishAudience(protocol.AclAudience(action.GetAudience())) &&
			fields.appMode == aclPublishAppMode(protocol.AclAppMode(action.GetAppMode())) &&
			bytes.Equal(fields.pin, action.GetLinkSpkiSha256()) && fields.openRoutes == action.GetOpenRoutes() &&
			fields.visitorPays == aclPublishVisitorPays(protocol.AclVisitorPays(action.GetVisitorPays())) {
			continue
		}
		grantIds = append(grantIds, bytes.Clone(rule.row.GetRuleId()))
	}
	return grantIds
}

// The rules in force at nowMs, standing ones and activated grants alike, that give the publisher's raw link publish of
// socketName to the client key spkiSha256 names. A rule counts whether or not the gate passes the publish on it now,
// beside a rule that disagrees or for a device suspended for a while: it takes no other key once the gate does.
func (self *AclState) tlsPublishLinkKeyGrants(subjectId Id, socketName string, spkiSha256 []byte, nowMs int64) [][]byte {
	host, ok := aclPublishSocketHost(socketName)
	if self == nil || !ok || len(spkiSha256) == 0 {
		return nil
	}
	subject := AclSidecarSubject(subjectId)
	resolved := self.resolve(&subject, nowMs)
	if resolved.sidecar == nil {
		return nil
	}
	grantIds := [][]byte{}
	self.findResourceRule(&resolved, nowMs, protocol.AclAction_ACL_ACTION_PUBLISH, func(rule *aclRule) bool {
		if bytes.Equal(rule.row.GetLinkSpkiSha256(), spkiSha256) && aclPublishClass(rule, socketName, host, false) != aclPublishClassNone {
			grantIds = append(grantIds, bytes.Clone(rule.row.GetRuleId()))
		}
		// every rule is read
		return false
	})
	return grantIds
}

// Finds the exact finite HTTP publish-and-listen grant the publisher may replace at this state. A second effective
// grant or publisher makes it unsafe to change the endpoint's grant fields. The publisher separately verifies its
// live listener and keeps it for the lifetime of the operation. A check of the log: who holds the name is judged as
// every reader of the log judges it (resolveLogPublisher), and whether the publisher may use it now is not asked.
func (self *AclState) tlsPublishRefilePredecessor(subjectId Id, socketName string, grantId []byte, nowMs int64) (*aclRule, error) {
	name, namespace, err := ParseSocketName(socketName)
	if err != nil || namespace != SocketNamespaceTls || name != socketName || name == aclSystemPublishName {
		return nil, fmt.Errorf("%w: invalid TLS publication name", ErrConfigRule)
	}
	if self == nil || len(grantId) != sha256.Size {
		return nil, fmt.Errorf("%w: TLS re-file requires a current requested grant", ErrConfigAuthority)
	}
	host, _ := aclPublishSocketHost(name)
	predecessor := self.grantRule(grantId)
	if predecessor == nil || !predecessor.activeAt(nowMs) || predecessor.expiresMs == 0 ||
		len(predecessor.row.GetSourceRuleId()) != aclAtomByteCount ||
		aclPublishAppMode(predecessor.row.GetAppMode()) != protocol.AclAppMode_ACL_APP_MODE_HTTP {
		return nil, fmt.Errorf("%w: TLS re-file requires an active, time-bound HTTP grant", ErrConfigAuthority)
	}
	// Retire only the publisher's exact grant. A rule that also authorizes another endpoint or action is ineligible.
	if !aclTlsPublicationRule(predecessor, subjectId, host, name) {
		return nil, fmt.Errorf("%w: predecessor does not belong solely to this TLS publication", ErrConfigAuthority)
	}
	if _, valid := aclPublishGrantFields(predecessor); !valid {
		return nil, fmt.Errorf("%w: predecessor's TLS grant fields are invalid", ErrConfigAuthority)
	}

	found := false
	for i := range self.sidecars {
		publisherId := self.sidecars[i].id
		subject := AclSidecarSubject(publisherId)
		resolved := self.resolveLogPublisher(&subject, nowMs)
		if resolved.deny != 0 {
			continue
		}
		hostOnly := false
		other := self.findResourceRule(&resolved, nowMs, protocol.AclAction_ACL_ACTION_PUBLISH, func(rule *aclRule) bool {
			switch aclPublishClass(rule, name, host, false) {
			case aclPublishClassBound:
				if rule != predecessor || publisherId != subjectId {
					return true
				}
				found = true
			case aclPublishClassHostOnly:
				hostOnly = true
			}
			return false
		})
		if other != nil || (publisherId != subjectId && hostOnly && self.publicNameListenRule(&resolved, name, nowMs, false) != nil) {
			return nil, fmt.Errorf("%w: TLS publication has another effective grant", ErrConfigAuthority)
		}
	}
	if !found {
		return nil, fmt.Errorf("%w: publisher no longer holds its TLS grant", ErrConfigAuthority)
	}
	return predecessor, nil
}
