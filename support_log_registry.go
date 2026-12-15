// Code generated from support/registry/common.yml by check/support_log_generate_test.go. DO NOT EDIT.

//go:build !ios_extension && !sidecar_http

package sidecar

import "time"

const supportLogRegistryVersionCommon = 3

// The registry's version, which every bundle's header names.
const SupportLogRegistryVersion = supportLogRegistryVersionCommon +
	supportLogRegistryVersionSupportLog +
	supportLogRegistryVersionDaemon +
	supportLogRegistryVersionApp +
	supportLogRegistryVersionSupport +
	supportLogRegistryVersionEvs +
	supportLogRegistryVersionGkm +
	supportLogRegistryVersionConfig +
	supportLogRegistryVersionRecord +
	supportLogRegistryVersionDirectory +
	supportLogRegistryVersionBridge +
	supportLogRegistryVersionDiscovery +
	supportLogRegistryVersionListeners +
	supportLogRegistryVersionSocket +
	supportLogRegistryVersionDns +
	supportLogRegistryVersionTls +
	supportLogRegistryVersionPush +
	supportLogRegistryVersionMail +
	supportLogRegistryVersionCalendar +
	supportLogRegistryVersionConnections +
	supportLogRegistryVersionHarness +
	supportLogRegistryVersionSession +
	supportLogRegistryVersionSafety +
	supportLogRegistryVersionGateway +
	supportLogRegistryVersionInfer +
	supportLogRegistryVersionModels +
	supportLogRegistryVersionWebsearch +
	supportLogRegistryVersionFetch +
	supportLogRegistryVersionAttest +
	supportLogRegistryVersionGit +
	supportLogRegistryVersionAgents +
	supportLogRegistryVersionPrograms +
	supportLogRegistryVersionEnclave +
	supportLogRegistryVersionSsh +
	supportLogRegistryVersionStorage +
	supportLogRegistryVersionCloud +
	supportLogRegistryVersionCompute +
	supportLogRegistryVersionVpn +
	supportLogRegistryVersionPlans

const (
	supportLogFieldNumberCount   SupportLogFieldNumber = 1
	supportLogFieldNumberRelease SupportLogFieldNumber = 2
	supportLogFieldNumberUptime  SupportLogFieldNumber = 4
	supportLogFieldNumberEntry   SupportLogFieldNumber = 10
	supportLogFieldNumberRun     SupportLogFieldNumber = 11
	supportLogFieldNumberAgent   SupportLogFieldNumber = 12
	supportLogFieldNumberRequest SupportLogFieldNumber = 13
	supportLogFieldNumberSidecar SupportLogFieldNumber = 26
)

// count: a count, kept as its bucket.
func SupportLogFieldCount(count int64) SupportLogField {
	return supportLogCountField(supportLogFieldNumberCount, count)
}

// release: a version, kept only once it passes its format check.
func SupportLogFieldRelease(version string) SupportLogField {
	return supportLogVersionField(supportLogFieldNumberRelease, version)
}

// uptime: a duration, kept as its bucket.
func SupportLogFieldUptime(duration time.Duration) SupportLogField {
	return supportLogDurationField(supportLogFieldNumberUptime, duration)
}

// entry: the entry's id, kept only as an HMAC under the ring's key.
func SupportLogFieldEntry(id []byte) SupportLogField {
	return supportLogTokenField(supportLogFieldNumberEntry, id)
}

// run: the run's id, kept only as an HMAC under the ring's key.
func SupportLogFieldRun(id []byte) SupportLogField {
	return supportLogTokenField(supportLogFieldNumberRun, id)
}

// agent: the agent's id, kept only as an HMAC under the ring's key.
func SupportLogFieldAgent(id []byte) SupportLogField {
	return supportLogTokenField(supportLogFieldNumberAgent, id)
}

// request: the request's id, kept only as an HMAC under the ring's key.
func SupportLogFieldRequest(id []byte) SupportLogField {
	return supportLogTokenField(supportLogFieldNumberRequest, id)
}

// sidecar: the sidecar's id, kept only as an HMAC under the ring's key.
func SupportLogFieldSidecar(id []byte) SupportLogField {
	return supportLogTokenField(supportLogFieldNumberSidecar, id)
}

var supportLogRegistryPartCommon = supportLogRegistryPart{
	fields: map[SupportLogFieldNumber]*supportLogFieldRow{
		supportLogFieldNumberCount:   {name: "count", fieldType: supportLogFieldTypeCount},
		supportLogFieldNumberRelease: {name: "release", fieldType: supportLogFieldTypeVersion},
		supportLogFieldNumberUptime:  {name: "uptime", fieldType: supportLogFieldTypeDuration},
		supportLogFieldNumberEntry:   {name: "entry", fieldType: supportLogFieldTypeToken, object: "entry"},
		supportLogFieldNumberRun:     {name: "run", fieldType: supportLogFieldTypeToken, object: "run"},
		supportLogFieldNumberAgent:   {name: "agent", fieldType: supportLogFieldTypeToken, object: "agent"},
		supportLogFieldNumberRequest: {name: "request", fieldType: supportLogFieldTypeToken, object: "request"},
		supportLogFieldNumberSidecar: {name: "sidecar", fieldType: supportLogFieldTypeToken, object: "sidecar"},
	},
}

var supportLogRegistry = composeSupportLogRegistry(&supportLogRegistryTable{
	version: SupportLogRegistryVersion,
	countBuckets: []supportLogBucket{
		{label: "0", max: 0, bounded: true},
		{label: "1", max: 1, bounded: true},
		{label: "2-9", max: 9, bounded: true},
		{label: "10-99", max: 99, bounded: true},
		{label: "100+"},
	},
	durationBuckets: []supportLogBucket{
		{label: "<10ms", max: 9, bounded: true},
		{label: "10-99ms", max: 99, bounded: true},
		{label: "100-999ms", max: 999, bounded: true},
		{label: "1-9s", max: 9999, bounded: true},
		{label: "10-59s", max: 59999, bounded: true},
		{label: "1-9m", max: 599999, bounded: true},
		{label: "10-59m", max: 3599999, bounded: true},
		{label: "1-23h", max: 86399999, bounded: true},
		{label: "1d+"},
	},
	sizeBuckets: []supportLogBucket{
		{label: "0", max: 0, bounded: true},
		{label: "<1KiB", max: 1023, bounded: true},
		{label: "1-63KiB", max: 65535, bounded: true},
		{label: "64KiB-1MiB", max: 1048575, bounded: true},
		{label: "1-15MiB", max: 16777215, bounded: true},
		{label: "16-255MiB", max: 268435455, bounded: true},
		{label: "256MiB+"},
	},
	components: map[SupportLogComponent]string{
		SupportLogComponentSupportLog:  "support_log",
		SupportLogComponentDaemon:      "daemon",
		SupportLogComponentApp:         "app",
		SupportLogComponentSupport:     "support",
		SupportLogComponentEvs:         "evs",
		SupportLogComponentGkm:         "gkm",
		SupportLogComponentConfig:      "config",
		SupportLogComponentRecord:      "record",
		SupportLogComponentDirectory:   "directory",
		SupportLogComponentBridge:      "bridge",
		SupportLogComponentDiscovery:   "discovery",
		SupportLogComponentListeners:   "listeners",
		SupportLogComponentSocket:      "socket",
		SupportLogComponentDns:         "dns",
		SupportLogComponentTls:         "tls",
		SupportLogComponentPush:        "push",
		SupportLogComponentMail:        "mail",
		SupportLogComponentCalendar:    "calendar",
		SupportLogComponentConnections: "connections",
		SupportLogComponentHarness:     "harness",
		SupportLogComponentSession:     "session",
		SupportLogComponentSafety:      "safety",
		SupportLogComponentGateway:     "gateway",
		SupportLogComponentInfer:       "infer",
		SupportLogComponentModels:      "models",
		SupportLogComponentWebsearch:   "websearch",
		SupportLogComponentFetch:       "fetch",
		SupportLogComponentAttest:      "attest",
		SupportLogComponentGit:         "git",
		SupportLogComponentAgents:      "agents",
		SupportLogComponentPrograms:    "programs",
		SupportLogComponentEnclave:     "enclave",
		SupportLogComponentSsh:         "ssh",
		SupportLogComponentStorage:     "storage",
		SupportLogComponentCloud:       "cloud",
		SupportLogComponentCompute:     "compute",
		SupportLogComponentVpn:         "vpn",
		SupportLogComponentPlans:       "plans",
	},
},
	supportLogRegistryPartCommon,
	supportLogRegistryPartSupportLog,
	supportLogRegistryPartDaemon,
	supportLogRegistryPartApp,
	supportLogRegistryPartSupport,
	supportLogRegistryPartEvs,
	supportLogRegistryPartGkm,
	supportLogRegistryPartConfig,
	supportLogRegistryPartRecord,
	supportLogRegistryPartDirectory,
	supportLogRegistryPartBridge,
	supportLogRegistryPartDiscovery,
	supportLogRegistryPartListeners,
	supportLogRegistryPartSocket,
	supportLogRegistryPartDns,
	supportLogRegistryPartTls,
	supportLogRegistryPartPush,
	supportLogRegistryPartMail,
	supportLogRegistryPartCalendar,
	supportLogRegistryPartConnections,
	supportLogRegistryPartHarness,
	supportLogRegistryPartSession,
	supportLogRegistryPartSafety,
	supportLogRegistryPartGateway,
	supportLogRegistryPartInfer,
	supportLogRegistryPartModels,
	supportLogRegistryPartWebsearch,
	supportLogRegistryPartFetch,
	supportLogRegistryPartAttest,
	supportLogRegistryPartGit,
	supportLogRegistryPartAgents,
	supportLogRegistryPartPrograms,
	supportLogRegistryPartEnclave,
	supportLogRegistryPartSsh,
	supportLogRegistryPartStorage,
	supportLogRegistryPartCloud,
	supportLogRegistryPartCompute,
	supportLogRegistryPartVpn,
	supportLogRegistryPartPlans,
)
