package cli

// ur assistants --enclave=<name>: the same switch on a cloud computer of the person's (owner decision 1613). That computer
// answers over the link that manages its sessions, and files a request for its address: the person's yes to it, under
// ur approve or in any app, is what turns it on.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar"
)

const (
	urAssistantsCloudOnAsks = "Claude, ChatGPT and other assistants can then ask to use your network through this cloud computer.\n" +
		"You approve each one by itself, and choose what it reads and until when. What it reads goes to the company that runs it.\n" +
		"While they use it, it doesn't stop as idle, and each hour costs the same as before. When it stops, its assistants are removed.\n"
	urAssistantsCloudCathedral = "This computer runs on Cathedral. URnetwork's account key and Cathedral's staff can run commands on it, so they could read what an assistant reads there.\n"
)

var errUrAssistantsCloudAnswer = errors.New("this cloud computer didn't answer: try again")

// The person's cloud computers that run now. An error is a list that wasn't read.
func urAssistantsClouds(ctx context.Context, cli *urCli, network string) ([]*sidecar.EnclaveSummary, error) {
	reply := &urEnclaveSummaryReply{}
	if err := cli.callDaemon(ctx, urEnclaveSummaryMethod, &urEnclaveSummaryParams{Network: network}, false, reply); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(reply.Cards, func(card *sidecar.EnclaveSummary) bool {
		return card == nil || card.State != "running" || card.Role != "agents" || card.Name == ""
	}), nil
}

// One method at the cloud computer name, over a link that is held for this one call.
func urAssistantsCloudCall(ctx context.Context, cli *urCli, network string, name string, method string) (*sidecar.DaemonAssistantsReply, error) {
	dial, cancel := context.WithTimeout(ctx, cli.settings.CallTimeout)
	client, err := cli.connectDaemon(dial, cli.hello(sidecar.DaemonModeControl), nil)
	cancel()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	remote := &urHarnessAttach{view: &urHarnessView{cli: cli, person: true, network: network}, name: "enclave:" + name, client: client}
	opened, err := remote.request(ctx, "manage", nil)
	if err != nil {
		if isUrPersonOnly(err) {
			return nil, sidecar.ErrHarnessPersonOnly
		}
		return nil, err
	}
	remote.handle = opened.View
	defer remote.request(ctx, "unmanage", nil)
	params, err := json.Marshal(&sidecar.DaemonAssistantsParams{})
	if err != nil {
		return nil, err
	}
	answered, err := remote.request(ctx, sidecar.HarnessRemoteNames, &sidecar.HarnessNamesCall{Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	reply := &sidecar.DaemonAssistantsReply{}
	if answered.Names == nil || answered.Names.Refusal != "" || json.Unmarshal(answered.Names.Answer, reply) != nil ||
		reply.View == nil || reply.View.Here == nil {
		return nil, errUrAssistantsCloudAnswer
	}
	return reply, nil
}

func urAssistantsPrintCloud(cli *urCli, name string, here *sidecar.AssistantServerStatus) {
	switch {
	case here.Asked:
		cli.printf("This cloud computer waits for approval. To answer it: ur approve\nIn a Team, an admin may have to approve it too.\n")
	case here.Refusal == sidecar.AssistantServes && !here.On:
		cli.printf("Off. No assistant from outside reaches this cloud computer. To turn it on: ur assistants on --enclave=%s\n", urLastingName(name))
	case here.Refusal == sidecar.AssistantServes && here.Reachable && here.WindowEndMs == 0:
		cli.printf("On. To let in another assistant: ur assistants connect --enclave=%s\n", urLastingName(name))
		if here.Address != "" {
			cli.printf("Address: %s\n", urLastingName(here.Address))
		}
	default:
		urAssistantsPrintHere(cli, here)
	}
}

// The switch of the cloud computer name: act is "", "on", "off" or "connect".
func runUrAssistantsCloud(ctx context.Context, cli *urCli, network string, name string, act string, isJson bool) error {
	if strings.TrimSpace(name) != name || strings.ContainsAny(name, "/:\x00\n\r") {
		return sidecar.ErrHarnessRpcRefused
	}
	clouds, err := urAssistantsClouds(ctx, cli, network)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(clouds, func(card *sidecar.EnclaveSummary) bool { return card.Name == name })
	if index < 0 {
		return errors.New("no cloud computer with this name runs now: ur enclave ls lists them")
	}
	method, done := sidecar.DaemonMethodAssistantsStatus, ""
	switch act {
	case "on":
		text := urAssistantsCloudOnAsks
		if clouds[index].Provider == sidecar.EnclaveProviderCathedral {
			text += urAssistantsCloudCathedral
		}
		if confirmed, err := urAssistantsAsk(cli, text, "let assistants use this cloud computer?"); err != nil || !confirmed {
			return err
		}
		method = sidecar.DaemonMethodAssistantsTurnOn
	case "off":
		text := "Every assistant of this cloud computer is removed at once. To use them again, connect them again.\n"
		if confirmed, err := urAssistantsAsk(cli, text, "turn this off?"); err != nil || !confirmed {
			return err
		}
		method, done = sidecar.DaemonMethodAssistantsTurnOff, "Off. Every assistant of this cloud computer was removed."
	case "connect":
		method = sidecar.DaemonMethodAssistantsConnect
	}
	reply, err := urAssistantsCloudCall(ctx, cli, network, name, method)
	if err != nil {
		return err
	}
	here := reply.View.Here
	switch reply.Refused {
	case "":
	case sidecar.AssistantsRefusedDevice:
		return urAssistantsRefused(here.Refusal)
	case sidecar.AssistantsRefusedOff:
		return fmt.Errorf("this cloud computer serves no assistants: turn it on first with ur assistants on --enclave=%s", urLastingName(name))
	case sidecar.AssistantsRefusedNotKept:
		return errors.New("it is off now, but the network's log doesn't have that. This cloud computer keeps trying. To be sure, take the approval back: ur approvals lasting")
	default:
		return errors.New("nothing changed: try again")
	}
	switch {
	case isJson:
		return printUrProgramJson(cli, here)
	case done != "":
		cli.printf("%s\n", done)
		return nil
	}
	urAssistantsPrintCloud(cli, name, here)
	if here.On && here.WindowEndMs != 0 {
		cli.printf("%s", urAssistantsConnectHint)
	}
	return nil
}

// The cloud computers beside this one, by name: each says how it stands when it is asked, which takes a link to it.
func urAssistantsPrintClouds(cli *urCli, clouds []*sidecar.EnclaveSummary) {
	for _, card := range clouds {
		cli.printf("Your cloud computer %s can serve assistants too: ur assistants --enclave=%s\n", urLastingName(card.Name), urLastingName(card.Name))
	}
}
