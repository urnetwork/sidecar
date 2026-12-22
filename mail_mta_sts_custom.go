//go:build !sidecar_http && !ios_extension

// MAILDNS-16, QD-2239. Only the receiver's own policy handler and its existing system registration can use
// these names. Both recheck the current authenticated DNS snapshot without doing I/O on a sender's request.
package sidecar

import (
	"strconv"
	"strings"
	"time"
)

// The current receiver, network and custom certificate store. A new receiver gets a new source.
type mailMtaStsHosts struct {
	dns      *DnsClient
	manager  *TlsCertManager
	settings *MtaStsSettings
	current  func() (NetworkLabelRow, bool)
}

// Capture the receiver, not a copy of today's domain list. Rebinding, withdrawal and loss of its grant take effect
// on the next request, including one on an existing HTTP connection.
func (self *MailClient) mailPolicyHosts(run *mailComponentRun, binding *MailBinding, receiver *MailReceiver, settings *MailMtaStsSettings) *mailMtaStsHosts {
	if self.sidecar == nil || binding == nil || binding.Engine == nil {
		return nil
	}
	component := self.sidecar.tlsComponent()
	if component == nil || component.manager == nil || component.networkId != self.networkId {
		return nil
	}
	dns, err := self.sidecar.Dns()
	if err != nil || dns.networkId != self.networkId {
		return nil
	}
	policy := settings.Policy
	if policy == nil {
		policy = DefaultMtaStsSettings()
	}
	return &mailMtaStsHosts{
		dns:      dns,
		manager:  component.manager,
		settings: policy,
		current: func() (NetworkLabelRow, bool) {
			active := func() bool {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				return run.receiver == receiver && self.binding != nil && self.binding.Engine == binding.Engine
			}()
			if !active || run.ctx.Err() != nil || !self.Enabled() || !receiver.Status().Listening ||
				!binding.Engine.State().mayReceiveMailPolicy(self.networkId, self.sidecarId, self.clock.Now()) {
				return NetworkLabelRow{}, false
			}
			identity := self.sidecar.currentIdentity()
			network := self.sidecar.enrolledNetworkId()
			if identity == nil || identity.SidecarId != self.sidecarId || network == nil || *network != self.networkId {
				return NetworkLabelRow{}, false
			}
			return self.mtaStsNetwork(binding), true
		},
	}
}

// A fetch publishes an immutable zone. An invalidation wakes the front before the replacement fetch completes.
// A lost or stale read permits neither the last enforce answer nor a guessed departure.
func (self *mailMtaStsHosts) snapshot() (map[string]DnsMailPolicy, <-chan struct{}, time.Time) {
	client := self.dns
	now := client.clock.Now()
	zone, changed, refresh := func() (*DnsZone, <-chan struct{}, time.Time) {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		if client.mailPolicyChanged == nil {
			client.mailPolicyChanged = make(chan struct{})
		}
		end := client.fetchTime.Add(client.settings.ResyncInterval)
		if client.zone == nil || client.stale || now.Before(client.fetchTime) || !now.Before(end) {
			return nil, client.mailPolicyChanged, time.Time{}
		}
		return client.zone, client.mailPolicyChanged, end
	}()
	if zone == nil {
		return nil, changed, refresh
	}
	row, held := self.current()
	if !held || row.NetworkId != client.networkId || row.NetworkId != zone.NetworkId ||
		row.Label != zone.Label || row.Root+"." != zone.Root {
		return nil, changed, refresh
	}
	policies := zone.MailPolicies(now, self.settings)
	for _, policy := range policies {
		if policy.Departed != 0 {
			if cutoff := time.UnixMilli(policy.Departed).Add(self.settings.CustomMaxAge); cutoff.Before(refresh) {
				refresh = cutoff
			}
		}
	}
	return policies, changed, refresh
}

// The receiver never orders, borrows another network's key, or falls back to the label certificate here.
// The original issued row must still be current for the installed key and exact custom host.
func (self *mailMtaStsHosts) certificate(host string, policy DnsMailPolicy) *TlsFrontCustomCertificate {
	manager := self.manager
	now := manager.clock.Now()
	manager.stateLock.Lock()
	defer manager.stateLock.Unlock()
	entry := manager.selectWithLock([]string{host}, now)
	if entry == nil || entry.CustomHost != host || policy.Departed != 0 && entry.leaf.NotBefore.After(time.UnixMilli(policy.Departed)) {
		return nil
	}
	certificate := manager.certificateWithLock(entry)
	if certificate == nil {
		return nil
	}
	return &TlsFrontCustomCertificate{Name: host, Certificate: certificate, NotAfter: entry.leaf.NotAfter}
}

// See TlsFrontCustomSource. The registration contains no unsigned, pending or ordinary publish names.
func (self *mailMtaStsHosts) CustomCertificates() []*TlsFrontCustomCertificate {
	policies, changed, _ := self.snapshot()
	var entries []*TlsFrontCustomCertificate
	for host, policy := range policies {
		if item := self.certificate(host, policy); item != nil {
			entries = append(entries, item)
		}
	}
	select {
	case <-changed:
		return nil
	default:
		return entries
	}
}

// Certificate revocation and DNS withdrawal independently wake the same front.
func (self *mailMtaStsHosts) CustomChanged() <-chan struct{} {
	_, changed := self.manager.WatchCustomCertificates()
	return changed
}

// Enforce the exact approved MX set, then withdraw without any MX at departure. The domain's one day is
// anchored to the original UTC event, including after restart. The DNS id is never taken from HTTP.
func (self *mailMtaStsHosts) policy(host string) string {
	policies, changed, _ := self.snapshot()
	policy, ok := policies[host]
	if !ok || self.certificate(host, policy) == nil {
		return ""
	}
	var text strings.Builder
	text.WriteString("version: STSv1\r\n")
	if policy.Departed != 0 {
		text.WriteString("mode: none\r\n")
	} else {
		text.WriteString("mode: enforce\r\n")
		for _, name := range policy.Mx {
			text.WriteString("mx: " + name + "\r\n")
		}
	}
	text.WriteString("max_age: " + strconv.FormatInt(int64(self.settings.CustomMaxAge/time.Second), 10) + "\r\n")
	select {
	case <-changed:
		return ""
	default:
		return text.String()
	}
}
