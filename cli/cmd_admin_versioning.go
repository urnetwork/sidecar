// ur admin versioning (TEAM-M10-01; §7.9's VersioningRules, §11.7; owner decisions 164, 167): shows the network's
// VersioningRules from the verified config head, or, with --rules, replaces them with the JSON given, signed by this
// device, an Owner's, Admin's or Network admin's, confirmed on /dev/tty, and saved into the config head through this
// device's config writer, never through MCP. The record sets the versioning an honest writer gives each path it
// creates from then on; existing paths keep theirs.
//
// --rules is JSON, rules in order, each selector optional, as in
//
//	{"rules": [{"kinds": ["general"], "path_glob": "build/**", "size_above_bytes": 1048576, "versioning": "off"}]}
//
// The show prints the rules on stdout as --rules takes them, and on stderr, where the record is carried under a signer
// who no longer stands as an Owner's, Admin's or Network admin's device, that signer, why, and that a fresh record is
// filed with --rules (D-TEAM-26; owner decision 699; QD-1207): the record stands under that signer, as every reader
// holds it, until one of them files another.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// The control methods ur admin versioning calls.
const (
	urMethodAdminVersioning     = "admin.versioning.get"
	urMethodAdminVersioningSave = "admin.versioning.save"
)

func init() {
	urDaemonMethodExtensions = append(urDaemonMethodExtensions, urAdminVersioningMethods)
}

// What the versioning methods act on, of the network a call names (namedSidecar).
type urAdminVersioningTarget interface {
	versioningRules(network string) (*protocol.VersioningRules, bool, error)
	// Answers the records the save left out of the head.
	saveVersioningRules(ctx context.Context, network string, rules *protocol.VersioningRules) ([]*sidecar.ConfigLeftOutRecord, error)
	// The head's records whose signer no longer stands (sidecar.CarriedConfigRecords).
	carriedConfigRecords(ctx context.Context, network string) ([]*sidecar.ConfigCarriedRecord, error)
}

func (self *urDaemonNetwork) versioningRules(network string) (*protocol.VersioningRules, bool, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, false, err
	}
	return running.VersioningRules()
}

func (self *urDaemonNetwork) carriedConfigRecords(ctx context.Context, network string) ([]*sidecar.ConfigCarriedRecord, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.CarriedConfigRecords(ctx)
}

// A confirmed control call.
func (self *urDaemonNetwork) saveVersioningRules(ctx context.Context, network string, rules *protocol.VersioningRules) ([]*sidecar.ConfigLeftOutRecord, error) {
	running, err := self.namedSidecar(network)
	if err != nil {
		return nil, err
	}
	return running.ConfigSaveLeftOut(func() error {
		return running.SaveVersioningRules(ctx, rules, sidecar.SidecarActConfirmed)
	})
}

// One rule as --rules writes it.
type urVersioningRuleJson struct {
	Kinds          []string `json:"kinds,omitempty"`
	RepoIds        []string `json:"repo_ids,omitempty"`
	PathGlob       string   `json:"path_glob,omitempty"`
	SizeAboveBytes uint64   `json:"size_above_bytes,omitempty"`
	Versioning     string   `json:"versioning"`
}

type urVersioningRulesJson struct {
	Rules []*urVersioningRuleJson `json:"rules"`
}

// The record --rules writes, checked as every reader checks it.
func urParseVersioningRules(text string) (*protocol.VersioningRules, error) {
	parsed := &urVersioningRulesJson{}
	if err := json.Unmarshal([]byte(text), parsed); err != nil {
		return nil, fmt.Errorf("the rules do not parse: %w", err)
	}
	rules := &protocol.VersioningRules{}
	for i, rule := range parsed.Rules {
		if rule == nil {
			return nil, fmt.Errorf("rule %d is empty", i)
		}
		next := &protocol.VersioningRule{PathGlob: rule.PathGlob, SizeAboveBytes: rule.SizeAboveBytes}
		switch rule.Versioning {
		case "on":
			next.Versioning = protocol.VersioningMode_VERSIONING_MODE_ON
		case "off":
			next.Versioning = protocol.VersioningMode_VERSIONING_MODE_OFF
		default:
			return nil, fmt.Errorf("rule %d's versioning is on or off: %q", i, rule.Versioning)
		}
		for _, kind := range rule.Kinds {
			value, ok := protocol.RepoKind_value["REPO_KIND_"+strings.ToUpper(kind)]
			if !ok {
				return nil, fmt.Errorf("rule %d names no repo kind %q", i, kind)
			}
			next.Kinds = append(next.Kinds, uint32(value))
		}
		for _, repoIdText := range rule.RepoIds {
			repoId, err := sidecar.ParseId(repoIdText)
			if err != nil {
				return nil, fmt.Errorf("rule %d names no repo id %q", i, repoIdText)
			}
			next.RepoIds = append(next.RepoIds, repoId.Bytes())
		}
		rules.Rules = append(rules.Rules, next)
	}
	if err := sidecar.CheckVersioningRules(rules); err != nil {
		return nil, err
	}
	return rules, nil
}

// A record as --rules would write it.
func urFormatVersioningRules(rules *protocol.VersioningRules) string {
	formatted := &urVersioningRulesJson{Rules: []*urVersioningRuleJson{}}
	for _, rule := range rules.GetRules() {
		next := &urVersioningRuleJson{PathGlob: rule.GetPathGlob(), SizeAboveBytes: rule.GetSizeAboveBytes(), Versioning: "on"}
		if rule.GetVersioning() == protocol.VersioningMode_VERSIONING_MODE_OFF {
			next.Versioning = "off"
		}
		for _, kind := range rule.GetKinds() {
			next.Kinds = append(next.Kinds, strings.ToLower(strings.TrimPrefix(protocol.RepoKind(kind).String(), "REPO_KIND_")))
		}
		for _, repoId := range rule.GetRepoIds() {
			if id, err := sidecar.IdFromBytes(repoId); err == nil {
				next.RepoIds = append(next.RepoIds, id.String())
			}
		}
		formatted.Rules = append(formatted.Rules, next)
	}
	text, _ := json.Marshal(formatted)
	return string(text)
}

// The rules as the methods carry them: --rules' JSON.
type urVersioningReply struct {
	Rules string `json:"rules,omitempty"`
	// No record: the platform rule holds, versionless above 64 MiB.
	Platform bool `json:"platform,omitempty"`
	// The record is carried under a signer who no longer stands as one who may sign it (QD-1207); nil while its signer
	// stands.
	Carried *sidecar.ConfigCarriedRecord `json:"carried,omitempty"`
	// The daemon could not read the head's records now, so Carried says nothing.
	CarriedUnknown bool `json:"carried_unknown,omitempty"`
	// The records a save left out of the head, signed by a device that may not sign them; empty for none.
	LeftOut []*sidecar.ConfigLeftOutRecord `json:"left_out,omitempty"`
}

// admin.versioning.save's params.
type urVersioningParams struct {
	// The daemon's network, where it hosts several. Empty for the only one hosted.
	Network string `json:"network,omitempty"`
	Rules   string `json:"rules"`
}

// The versioning methods over target, when it hosts a Sidecar.
func urAdminVersioningMethods(target urDaemonTarget) []*sidecar.DaemonMethod {
	versioning, ok := target.(urAdminVersioningTarget)
	if !ok {
		return nil
	}
	return []*sidecar.DaemonMethod{
		{
			Name: urMethodAdminVersioning,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urNetworkParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				rules, known, err := versioning.versioningRules(params.Network)
				if err != nil {
					return nil, err
				}
				if !known {
					return nil, errors.New("this device opens no config head, so it cannot read the network's rules")
				}
				if rules == nil {
					return &urVersioningReply{Platform: true}, nil
				}
				reply := &urVersioningReply{Rules: urFormatVersioningRules(rules)}
				carried, err := versioning.carriedConfigRecords(ctx, params.Network)
				if err != nil {
					reply.CarriedUnknown = true
					return reply, nil
				}
				for _, record := range carried {
					if record != nil && record.Record == sidecar.ConfigHeadVersioningRulesPath {
						reply.Carried = record
					}
				}
				return reply, nil
			},
		},
		{
			Name:    urMethodAdminVersioningSave,
			Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &urVersioningParams{}
				if err := decodeUrParams(call, params); err != nil {
					return nil, err
				}
				rules, err := urParseVersioningRules(params.Rules)
				if err != nil {
					return nil, err
				}
				leftOut, err := versioning.saveVersioningRules(ctx, params.Network, rules)
				if err != nil {
					return nil, err
				}
				return &urVersioningReply{LeftOut: leftOut}, nil
			},
		},
	}
}

// ur admin versioning: the rules, or a new record confirmed on the terminal.
func runUrAdminVersioning(ctx context.Context, cli *urCli, options docopt.Opts) error {
	network := urOptionString(options, "--network")
	text, _ := options.String("--rules")
	if text == "" {
		reply := &urVersioningReply{}
		if err := cli.callDaemon(ctx, urMethodAdminVersioning, &urNetworkParams{Network: network}, false, reply); err != nil {
			return err
		}
		if reply.Platform {
			cli.printf("no VersioningRules: the platform rule holds, versionless above 64 MiB\n")
			return nil
		}
		cli.printf("%s\n", reply.Rules)
		// on stderr, so stdout stays the rules as --rules takes them
		switch {
		case reply.CarriedUnknown:
			fmt.Fprintf(cli.stderr, "ur admin versioning: whether these rules' signer still stands is not known here, since this device could not read the config head's records now\n")
		case reply.Carried != nil:
			fmt.Fprintf(cli.stderr, "ur admin versioning: these rules stand under a signer who no longer stands until another record is filed: %s\n", urTerminalText(urAdminCarriedLine(reply.Carried)))
		}
		return nil
	}
	rules, err := urParseVersioningRules(text)
	if err != nil {
		return err
	}
	confirmed, err := confirmOnTty(cli, fmt.Sprintf("replace the network's VersioningRules with %d rule(s), for paths created from now on?", len(rules.GetRules())))
	if err != nil {
		return err
	}
	if !confirmed {
		cli.printf("nothing changed\n")
		return nil
	}
	reply := &urVersioningReply{}
	if err := cli.callDaemon(ctx, urMethodAdminVersioningSave, &urVersioningParams{Network: network, Rules: text}, true, reply); err != nil {
		return err
	}
	cli.printConfigLeftOut(reply.LeftOut)
	cli.printf("the network's VersioningRules are saved\n")
	return nil
}
