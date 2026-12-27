//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
)

// Answers one method for the person at another device of theirs. ErrTlsComponentAbsent where this is no cloud computer that
// serves assistants: a person's own computer is turned on at that computer alone.
func (self *Assistants) answerCloud(ctx context.Context, method string) (*DaemonAssistantsReply, error) {
	cloud := (assistantsCloudHere)(nil)
	if held := self.cloud.Load(); held != nil {
		cloud = *held
	}
	if cloud == nil {
		return nil, ErrTlsComponentAbsent
	}
	refused, err := "", error(nil)
	switch method {
	case DaemonMethodAssistantsStatus:
	case DaemonMethodAssistantsTurnOn:
		refused, err = cloud.turnOn(ctx)
	case DaemonMethodAssistantsTurnOff:
		refused, err = cloud.turnOff(ctx)
	case DaemonMethodAssistantsConnect:
		refused, err = cloud.connect()
	default:
		return nil, ErrHarnessRpcRefused
	}
	if err != nil {
		return nil, err
	}
	return &DaemonAssistantsReply{View: &AssistantsView{Here: cloud.status(), Computers: []*AssistantComputer{}}, Refused: refused}, nil
}

// The methods as tls_names_answer.go takes them.
func assistantCloudMethods() []*tlsNamesMethod {
	methods := []*tlsNamesMethod{}
	for _, method := range []string{DaemonMethodAssistantsStatus, DaemonMethodAssistantsTurnOn, DaemonMethodAssistantsTurnOff, DaemonMethodAssistantsConnect} {
		methods = append(methods, &tlsNamesMethod{name: method, answer: func(ctx context.Context, sidecar *Sidecar, content json.RawMessage) (any, error) {
			if err := decodeTlsNamesParams(content, &DaemonAssistantsParams{}); err != nil {
				return nil, err
			}
			assistants, err := sidecar.Assistants()
			if err != nil {
				return nil, ErrTlsComponentAbsent
			}
			return assistants.answerCloud(ctx, method)
		}})
	}
	return methods
}
