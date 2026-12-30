//go:build !ios_extension && !sidecar_http

// Listeners' settings, DESIGN-COMPUTE §26's, which LSTN's tasks fill. Every limit, size, count, time, interval,
// threshold, retry or budget the component reads is a field here, its default set only in DefaultListenersSettings,
// protocol and format limits included; only identifiers stay constants (QD-702). The struct is created empty by the
// compute skeleton (CARCH-M11-01, CONTRACTS C-38), so no later task edits settings.go: SidecarSettings holds it, and
// DefaultSidecarSettings sets it from DefaultListenersSettings.
//
// The listeners file's limits (EntryMaxCount, DescriptionMaxCharCount, FieldMaxByteCount, FileMaxByteCount) are a
// format's: the device that writes a list and every device that reads it hold them alike, so a deployment never changes
// one on one side alone. The file's writer and its readers are both this package (listeners_file.go), so this object
// is the one place they live.
//
// Only the legs that run compute build this file. The forwarding leg, which runs only IP and port forwarding (owner
// decision 197), and the page Worker's sidecar_http leg, which gets no compute surface (DESIGN-COMPUTE §15.4), declare
// an empty stand-in instead (sidecar_compute_leg.go).

package sidecar

import (
	"fmt"
	"time"
)

// DESIGN-COMPUTE §26, listeners: discovery, the list, the listeners repo, publishing and hiding, the live ask, the
// viewer and the agents' tool. A settings value is read, never changed, once a component holds it.
type ListenersSettings struct {
	// Discovery (§26.5).

	// How often the bridge dumps its OS's socket tables while it runs: 15 s (§26.5's poll). A live ask (§26.8) and a
	// destruction notice dump at once beside it. Positive.
	PollInterval time.Duration
	// The most one dump may take before it is cut; a cut dump is no change, never every socket gone. 5 s, proposed: the
	// design names none, and a dump of a few hundred sockets takes a few milliseconds. Positive.
	DumpTimeout time.Duration
	// The least time from one dump's start to the next: 1 s, proposed, so a run of live asks or destruction notices
	// costs at most one dump a second, each answered within it (CODESTYLE's rate limit on a loop). Positive.
	DumpMinInterval time.Duration
	// The most owner lookups one dump makes: on Linux the /proc/<pid>/fd links read, on macOS the socket fds asked of
	// libproc. 4,096, proposed: the design names none. A dump that spends it before every new socket has an owner
	// resumes at the next, the rest unnamed until then. Positive.
	OwnerScanMaxCount int
	// The most bytes one OS table may take: a sysctl pcblist, an iphlpapi table, a libproc pid or fd list. 16 MiB,
	// proposed: a table past it is a failed dump, which changes nothing. Positive.
	TableMaxByteCount int
	// The buffer one netlink read takes on Linux: 64 KiB. A message the kernel cut to fit it (MSG_TRUNC) fails the dump,
	// which changes nothing. Positive.
	NetlinkReadByteCount int
	// The longest program path, in UTF-16 units, QueryFullProcessImageNameW is asked for on Windows: 32,768, Windows'
	// longest path. A longer one reads as "a system program". Positive.
	ImageNameMaxCharCount int
	// The first port of the OS's ephemeral range on macOS and Windows, and on any OS whose discoverer reads none:
	// 49152 (§26.5, IANA's dynamic range). A UDP server's port is under it (Q-LSTN-6). Positive.
	EphemeralFirstPort uint16
	// Linux's, where /proc/sys/net/ipv4/ip_local_port_range cannot be read: 32768, the kernel's default (§26.5).
	// Positive.
	LinuxEphemeralFirstPort uint16
	// The platforms' own UDP responders, which are never a listed UDP server: DHCP 67 and 68, NetBIOS 137 and 138, SSDP
	// 1900, mDNS 5353 and LLMNR 5355 (§26.5).
	UdpResponderPorts []uint16

	// The list and its file (§26.4, §26.6).

	// The most entries a device lists: 512 (§26.5's caps), maps, forwards, tls, ssh and sock entries first, then sockets
	// by port, truncated set past it. A file holding more is refused. The own view takes as many. Positive.
	EntryMaxCount int
	// The longest description, in characters (Unicode code points): 64 (§26.5's caps, D-LSTN-2). A writer cuts a
	// description to it, and a reader refuses a file holding a longer one. A label is held to it too. Positive.
	DescriptionMaxCharCount int
	// The longest bind, target, to or name an entry holds, in bytes: 255, a DNS name's bound, proposed: the design
	// names none. A writer drops an entry whose field is longer; a reader refuses the file. Positive.
	FieldMaxByteCount int
	// The most bytes a listeners file may hold: 256 KiB, proposed: the design names none; 512 entries of the longest
	// fields fit. A reader refuses a longer file before it parses it, and a writer refuses to write one. Positive.
	FileMaxByteCount int
	// The most labels a device keeps (`ur listeners label`), and the most hides where no discovery component keeps
	// them: 1,024, proposed, as discovery's HideCount. Positive.
	LabelMaxCount int
	// The common web ports, by which an entry is openable in the system browser (§26.10): 80, 443, 3000, 5173, 8000,
	// 8080, 8443 and 8888, judged by port and label and never by connecting.
	WebPorts []uint16
	// Those of WebPorts an entry opens by https, the rest by http (§26.8's types: 443 and 8443 _https._tcp).
	WebHttpsPorts []uint16

	// Publishing (§26.6's When).

	// How long after the last change a list is written: 10 s. Positive.
	PublishDelay time.Duration
	// The least time between two writes of a device's list: 1 min. A hide is written at once whatever it says.
	// Positive.
	PublishMinInterval time.Duration
	// How often an unchanged list is written again: 6 h. Positive.
	PublishRefreshInterval time.Duration
	// The longest one write of a device's file may take before it counts as failed, which the schedule retries: 2 min,
	// proposed: the design names none. Positive.
	PublishWriteTimeout time.Duration
	// How often the publisher reads listeners:publish's acknowledgments again for a change nothing announced, the
	// person's from their vault and the network's from the verified state: 15 s, as the disclosure check's await reads
	// again (ComputeDisclosureSettings.AwaitRecheckInterval). A grace's end is read at its instant whatever this says.
	// Positive.
	AcknowledgmentRecheckInterval time.Duration
	// The longest one read of them may take before it reads as none standing: 30 s, as the disclosure check's sources
	// (ComputeDisclosureSettings.SourceReadTimeout). Positive.
	AcknowledgmentReadTimeout time.Duration
	// The least time between two claims of a desktop's overlay address (§26.6's each desktop's own list) once one has
	// failed: 1 min, proposed. Positive.
	AddressClaimRetryInterval time.Duration
	// How long after a call into the hook's sink failed the publisher calls it again, so a removal the device role did not
	// take is not left standing: 1 s, proposed, as discovery's least dump interval. Positive.
	HookRetryInterval time.Duration

	// The viewer and the live ask (§26.7, §26.8).

	// How old a host's list is before its entries read offline, unless the host answers a live ask: 30 min. Positive.
	OfflineAge time.Duration
	// The least time between two answers a host gives one asker; a repeat inside it is answered from the last answer,
	// not a new dump: 10 s (D-LSTN-7). Positive.
	AskMinInterval time.Duration
	// How long a view's Open waits for its lease of the s/ prefix before it answers with the lease still owed, which the
	// subscriber's rounds keep trying: 30 s, as the directory's (DirectoryEvsCardsSettings.LeaseWait). Positive.
	ViewLeaseWait time.Duration
	// The longest one read of the network's files may take: 1 min, proposed. Positive.
	ViewReadTimeout time.Duration
	// Maximum distinct subnet prefixes across the visible devices of one app list, counted once per device.
	// Nonpositive disables this column. On overflow the answer omits the whole column and reports that fact.
	ViewSubnetMaxCount int
	// The longest one live ask may take at the viewer, the host's client resolved, its Hello run and the call answered:
	// 15 s, proposed, §6.6's default call timeout, within which a host's dump at once and its build answer. Positive, and
	// within §6.6's call cap, MaxCallTimeout (55 s), past which a call is refused.
	AskTimeout time.Duration
	// Asking a device whose list is past half of OfflineAge whether it is there (listeners_ask.go's seen row): the least
	// time between two asks of one device, 5 min; the most devices one List asks, 64, the newest lists first; and the
	// longest a list with no view open waits for the answers, 5 s. Proposed. Positive.
	SeenAskInterval time.Duration
	SeenAskMaxCount int
	SeenAskWait     time.Duration
	// The longest a live ask waits first for the lists the network's store holds, which tell a list written before the
	// answer from a later one of the same minute: 2 s, proposed. Past it, or with the store out of reach, the ask goes on
	// with those the viewer has taken. Positive.
	AskStoredReadTimeout time.Duration
	// The longest "map it"'s run on an enclave may take over the sponsor's root session (§26.4's Enclaves; LSTN-M14-01),
	// its expose's wait for the sponsor's approval within it: 11 min, proposed, past `ur bridge expose`'s own 10 min
	// wait for a decision, so the expose's own answer comes first. Positive.
	MapTimeout time.Duration
	// How long a rule PlanRule planned stays for AddRule (listeners_rule_plan.go): 10 min, proposed, time for a person to
	// read who else the rule opens an entry to and confirm it, past which they plan again over the state then. Positive.
	RulePlanTimeout time.Duration
	// The most plans one component holds for AddRule, the one lapsing first dropped for a new one: 16, proposed, a few
	// screens' worth. Positive.
	RulePlanMaxCount int
	// The most devices one plan counts who else a rule opens an entry to over: 4096, proposed. Each plan compiles the
	// entry's host for every standing device twice, under the head and under the plan; a network with more answers no
	// plan, never a partial count. Positive.
	RulePlanDeviceMaxCount int
	// How long a refusal of access to a blocked entry stands from the asking (listeners_access.go): 1 h, proposed, as
	// HarnessSettings.ManagementRefusalDuration, so nobody is asked until they give in. Positive.
	AccessRefusalDuration time.Duration
	// The most members one answer names who decide about access to an entry: 32, proposed. Positive.
	AccessDeciderMaxCount int
	// The most requests for access that wait for an answer at once: 20, proposed, as a teammate's sessions have it.
	// Positive.
	AccessWaitingMaxCount int
	// How long ur daemon's listeners.watch holds a call while List's answer stays as its caller last read it, before it
	// answers anew (LSTN-M13-14): 25 s, proposed, as agents.watch's (SkillSettings.DaemonWatchWait), under the sdk's
	// bound of one call. A change a view is told, a file written, a live answer or this device's own list, answers at
	// once; the answer is read again at the wait's end too, so a change by time alone, a list aging past OfflineAge,
	// reaches a desktop app's listener within it. The watch's view closes once no caller has polled for twice it.
	// Positive.
	DaemonWatchWait time.Duration

	// The agents' tool (§26.9).

	// The longest description token a model reads, in characters: 32 (§26.9). Positive.
	ModelTokenMaxCharCount int
	// The most bytes of description tokens one listeners_list result carries, the rest withheld and counted: 2 KiB
	// (§26.9). Positive.
	ModelDescriptionMaxByteCount int
}

// The component's defaults, the only place one is set.
func DefaultListenersSettings() *ListenersSettings {
	return &ListenersSettings{
		PollInterval:            15 * time.Second,
		DumpTimeout:             5 * time.Second,
		DumpMinInterval:         1 * time.Second,
		OwnerScanMaxCount:       4096,
		TableMaxByteCount:       16 * 1024 * 1024,
		NetlinkReadByteCount:    64 * 1024,
		ImageNameMaxCharCount:   32768,
		EphemeralFirstPort:      49152,
		LinuxEphemeralFirstPort: 32768,
		UdpResponderPorts:       []uint16{67, 68, 137, 138, 1900, 5353, 5355},

		EntryMaxCount:           512,
		DescriptionMaxCharCount: 64,
		FieldMaxByteCount:       255,
		FileMaxByteCount:        256 * 1024,
		LabelMaxCount:           1024,
		WebPorts:                []uint16{80, 443, 3000, 5173, 8000, 8080, 8443, 8888},
		WebHttpsPorts:           []uint16{443, 8443},

		PublishDelay:                  10 * time.Second,
		PublishMinInterval:            1 * time.Minute,
		PublishRefreshInterval:        6 * time.Hour,
		PublishWriteTimeout:           2 * time.Minute,
		AcknowledgmentRecheckInterval: 15 * time.Second,
		AcknowledgmentReadTimeout:     30 * time.Second,
		AddressClaimRetryInterval:     1 * time.Minute,
		HookRetryInterval:             1 * time.Second,

		OfflineAge:           30 * time.Minute,
		AskMinInterval:       10 * time.Second,
		ViewLeaseWait:        30 * time.Second,
		ViewReadTimeout:      1 * time.Minute,
		ViewSubnetMaxCount:   512,
		AskTimeout:           15 * time.Second,
		SeenAskInterval:      5 * time.Minute,
		SeenAskMaxCount:      64,
		SeenAskWait:          5 * time.Second,
		AskStoredReadTimeout: 2 * time.Second,
		MapTimeout:           11 * time.Minute,
		DaemonWatchWait:      25 * time.Second,

		RulePlanTimeout:        10 * time.Minute,
		RulePlanMaxCount:       16,
		RulePlanDeviceMaxCount: 4096,

		AccessRefusalDuration: 1 * time.Hour,
		AccessDeciderMaxCount: 32,
		AccessWaitingMaxCount: 20,

		ModelTokenMaxCharCount:       32,
		ModelDescriptionMaxByteCount: 2 * 1024,
	}
}

// An error naming the first field out of its range, nil for settings the component may run on.
func (self *ListenersSettings) validate() error {
	if self == nil {
		return fmt.Errorf("%w: no listeners settings", errInvalidSettings)
	}
	durations := []struct {
		name  string
		value time.Duration
	}{
		{name: "PollInterval", value: self.PollInterval},
		{name: "DumpTimeout", value: self.DumpTimeout},
		{name: "DumpMinInterval", value: self.DumpMinInterval},
		{name: "PublishDelay", value: self.PublishDelay},
		{name: "PublishMinInterval", value: self.PublishMinInterval},
		{name: "PublishRefreshInterval", value: self.PublishRefreshInterval},
		{name: "PublishWriteTimeout", value: self.PublishWriteTimeout},
		{name: "AcknowledgmentRecheckInterval", value: self.AcknowledgmentRecheckInterval},
		{name: "AcknowledgmentReadTimeout", value: self.AcknowledgmentReadTimeout},
		{name: "AddressClaimRetryInterval", value: self.AddressClaimRetryInterval},
		{name: "HookRetryInterval", value: self.HookRetryInterval},
		{name: "OfflineAge", value: self.OfflineAge},
		{name: "AskMinInterval", value: self.AskMinInterval},
		{name: "ViewLeaseWait", value: self.ViewLeaseWait},
		{name: "ViewReadTimeout", value: self.ViewReadTimeout},
		{name: "AskTimeout", value: self.AskTimeout},
		{name: "SeenAskInterval", value: self.SeenAskInterval},
		{name: "SeenAskWait", value: self.SeenAskWait},
		{name: "AskStoredReadTimeout", value: self.AskStoredReadTimeout},
		{name: "MapTimeout", value: self.MapTimeout},
		{name: "DaemonWatchWait", value: self.DaemonWatchWait},
		{name: "RulePlanTimeout", value: self.RulePlanTimeout},
		{name: "AccessRefusalDuration", value: self.AccessRefusalDuration},
	}
	for _, duration := range durations {
		if duration.value <= 0 {
			return fmt.Errorf("%w: listeners %s is not positive", errInvalidSettings, duration.name)
		}
	}
	counts := []struct {
		name  string
		value int
	}{
		{name: "OwnerScanMaxCount", value: self.OwnerScanMaxCount},
		{name: "TableMaxByteCount", value: self.TableMaxByteCount},
		{name: "NetlinkReadByteCount", value: self.NetlinkReadByteCount},
		{name: "ImageNameMaxCharCount", value: self.ImageNameMaxCharCount},
		{name: "EntryMaxCount", value: self.EntryMaxCount},
		{name: "DescriptionMaxCharCount", value: self.DescriptionMaxCharCount},
		{name: "FieldMaxByteCount", value: self.FieldMaxByteCount},
		{name: "FileMaxByteCount", value: self.FileMaxByteCount},
		{name: "LabelMaxCount", value: self.LabelMaxCount},
		{name: "SeenAskMaxCount", value: self.SeenAskMaxCount},
		{name: "ModelTokenMaxCharCount", value: self.ModelTokenMaxCharCount},
		{name: "ModelDescriptionMaxByteCount", value: self.ModelDescriptionMaxByteCount},
		{name: "RulePlanMaxCount", value: self.RulePlanMaxCount},
		{name: "RulePlanDeviceMaxCount", value: self.RulePlanDeviceMaxCount},
		{name: "AccessDeciderMaxCount", value: self.AccessDeciderMaxCount},
		{name: "AccessWaitingMaxCount", value: self.AccessWaitingMaxCount},
	}
	for _, count := range counts {
		if count.value <= 0 {
			return fmt.Errorf("%w: listeners %s is not positive", errInvalidSettings, count.name)
		}
	}
	if self.EphemeralFirstPort == 0 || self.LinuxEphemeralFirstPort == 0 {
		return fmt.Errorf("%w: listeners' ephemeral thresholds are not positive", errInvalidSettings)
	}
	return nil
}
