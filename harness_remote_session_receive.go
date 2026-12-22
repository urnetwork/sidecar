//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// Serve a person's requests for one fixed session. The host supplies a
// handler limited to this grant's operations. Recheck the decoded origin
// and the current grant before dispatch and before returning any data.
func ServeHarnessRemoteSession(ctx context.Context, args *HarnessRemoteSessionArgs, handle HarnessRemoteHandler) error {
	if handle == nil {
		if args != nil && args.Link != nil {
			args.Link.Close()
		}
		return ErrHarnessRpcRefused
	}
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcReceiver, HarnessRpcModeSession)
	if err != nil {
		return err
	}
	defer session.Close()
	var sender *harnessWatchSender
	if agent := args.receivingAgent; agent != nil {
		sender = &harnessWatchSender{codec: session.codec, harness: agent.harness, selected: agent.id, authorize: session.allowed}
		defer sender.close()
	}
	for {
		cmd, err := session.codec.ReadCommand()
		if _, answered := err.(*HarnessRpcRefusal); answered {
			continue
		}
		if err == ErrHarnessRpcClosed {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		if harnessOriginCheck(cmd.Origin) != nil || cmd.Origin.Kind != HarnessOriginPerson ||
			cmd.Field("agent") != nil || !session.allowed(ctx) {
			return ErrHarnessRpcRefused
		}
		if joined := sshJoinedRun(args.Link); joined != (Id{}) {
			if !sshJoinHolder(args.Link, args.receivingAgent, joined) || !sshJoinCommandAllowed(cmd) || cmd.Type != HarnessRpcPrompt && !args.receivingAgent.sessionHeld(ctx) {
				return ErrHarnessRpcRefused
			}
		}
		if cmd.Type == HarnessRpcUiResponse && sender != nil {
			if err := sender.answer(ctx, cmd); err != nil {
				return err
			}
			continue
		}
		if cmd.Type == HarnessRpcSubscribe && sender != nil {
			if err := sender.subscribe(ctx, cmd); err != nil {
				return err
			}
			continue
		}
		id, kind := cmd.Id, cmd.Type
		response, err := handle(ctx, cmd)
		if !session.allowed(ctx) {
			return ErrHarnessRpcRefused
		}
		if err != nil || response == nil || response.Command != kind || response.Id != id {
			response = NewHarnessRpcFailure(id, kind, "The session could not perform that request.")
		}
		if err := session.codec.WriteResponse(response); err != nil {
			return err
		}
	}
}
