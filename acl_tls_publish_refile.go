// The verified policy precondition for re-filing a live publication under one requested grant.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Finds the exact finite HTTP publish-and-listen grant the publisher may replace at this state. A second effective
// grant or publisher makes it unsafe to change the endpoint's grant fields. The publisher separately verifies its
// live listener and keeps it for the lifetime of the operation.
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
	ownerAtom := AclDerivedAtom(AclDerivedAtomSidecar, subjectId.Bytes())
	row := predecessor.row
	if len(row.GetSrcAtoms()) != 1 || !bytes.Equal(row.GetSrcAtoms()[0], ownerAtom.Bytes()) ||
		len(row.GetTargets()) != 2 || len(predecessor.publicNames) != 2 ||
		!slices.Contains(predecessor.publicNames, host) || !slices.Contains(predecessor.publicNames, name) ||
		len(row.GetActions()) != 2 || !predecessor.allows(protocol.AclAction_ACL_ACTION_PUBLISH) ||
		!predecessor.allows(protocol.AclAction_ACL_ACTION_LISTEN) {
		return nil, fmt.Errorf("%w: predecessor does not belong solely to this TLS publication", ErrConfigAuthority)
	}
	if _, valid := aclPublishGrantFields(predecessor); !valid {
		return nil, fmt.Errorf("%w: predecessor's TLS grant fields are invalid", ErrConfigAuthority)
	}

	found := false
	for i := range self.sidecars {
		publisherId := self.sidecars[i].id
		subject := AclSidecarSubject(publisherId)
		resolved := self.resolvePublisher(&subject, nowMs)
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
