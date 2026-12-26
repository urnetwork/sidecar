//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's methods for the public names a person gives to ports of this computer from an app (tls_names.go), and
// the same methods for the person's other devices over a management link (harness_remote_names.go).
//
//	tls.names         this computer's names
//	tls.name_choices  what a port can be given
//	tls.name_publish  files the request; the approval is the gate's, whoever asks
//	tls.name_stop     ends a name, or takes its request back
//	tls.name_link     makes the link of a name anew, for whoever has it; the one before ends
//	tls.name_forget   takes an ended name off the list
//
// None of them is an agent's or a program's to call. Over a link a person's device may also call the three methods for
// who may open a name that is already there. It sets no routes and no invites: those are the config repo's.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

// The names this computer gives, ErrTlsComponentAbsent where it can give none.
func (self *Sidecar) givenNames() (*tlsNames, error) {
	component := self.tlsComponent()
	if component == nil || component.given == nil {
		return nil, ErrTlsComponentAbsent
	}
	return component.given, nil
}

// A method of one network that reads its params as P and hands them to handle with the names.
func daemonTlsNamesMethod[P any](name string, handle func(ctx context.Context, names *tlsNames, params *P) (any, error)) *DaemonMethod {
	return &DaemonMethod{
		Name:    name,
		Network: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := new(P)
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, err
			}
			names, err := call.Sidecar.givenNames()
			if err != nil {
				return nil, err
			}
			return handle(ctx, names, params)
		},
	}
}

// The methods of the file's comment, for the daemon's table.
func daemonTlsNamesMethods() []*DaemonMethod {
	return []*DaemonMethod{
		daemonTlsNamesMethod(TlsMethodNames, func(ctx context.Context, names *tlsNames, params *TlsNamesParams) (any, error) {
			return names.list(), nil
		}),
		daemonTlsNamesMethod(TlsMethodNameChoices, func(ctx context.Context, names *tlsNames, params *TlsNameChoicesParams) (any, error) {
			return names.choices(ctx, params)
		}),
		daemonTlsNamesMethod(TlsMethodNamePublish, func(ctx context.Context, names *tlsNames, params *TlsNamePublishParams) (any, error) {
			return names.publish(ctx, params)
		}),
		daemonTlsNamesMethod(TlsMethodNameStop, func(ctx context.Context, names *tlsNames, params *TlsNameKeyParams) (any, error) {
			return names.stop(ctx, params.Key)
		}),
		daemonTlsNamesMethod(TlsMethodNameLink, func(ctx context.Context, names *tlsNames, params *TlsNameKeyParams) (any, error) {
			return names.newLink(params.Key)
		}),
		daemonTlsNamesMethod(TlsMethodNameForget, func(ctx context.Context, names *tlsNames, params *TlsNameKeyParams) (any, error) {
			return names.forget(params.Key)
		}),
	}
}

// What a person's other device may call here, beside daemonTlsNamesMethods.
var harnessNamesSignInMethods = map[string]bool{
	DaemonMethodTlsSignInState: true, DaemonMethodTlsSetSignIn: true, DaemonMethodTlsChargesEnded: true,
}

// What answers the person's other devices for the public names of this one's ports.
func (self *Sidecar) harnessNamesHandler() HarnessNamesHandler {
	return self.answerNames
}

// A person confirmed the link as they opened it, and none of the acts on it. So a call here changes nothing that would
// need them: a publish files its request, a stop closes, a change of who may open a name is asked of a person whatever
// rule there is (tlsNames.asking), and the end of the charges records what api has done already.
func (self *Sidecar) answerNames(ctx context.Context, call *HarnessNamesCall) (*HarnessNamesReply, error) {
	method := (*DaemonMethod)(nil)
	for _, named := range daemonTlsNamesMethods() {
		if named.Name == call.Method {
			method = named
		}
	}
	if harnessNamesSignInMethods[call.Method] {
		for _, named := range DaemonTlsMethods() {
			if named.Name == call.Method {
				method = named
			}
		}
	}
	if method == nil {
		return nil, ErrHarnessRpcRefused
	}
	if _, err := self.tlsPublisher(); err != nil {
		return &HarnessNamesReply{Refusal: HarnessNamesRefusalNone}, nil
	}
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return &HarnessNamesReply{Refusal: HarnessNamesRefusalUnavailable}, nil
	}
	named := struct {
		Network string `json:"network"`
	}{}
	if len(call.Params) != 0 && json.Unmarshal(call.Params, &named) != nil || named.Network != "" && named.Network != networkId.String() {
		return &HarnessNamesReply{Refusal: HarnessNamesRefusalInvalid}, nil
	}
	result, err := method.Handler(ctx, &DaemonCall{Params: call.Params, NetworkId: *networkId, Sidecar: self, Confirmed: true, linked: true})
	if err != nil {
		return &HarnessNamesReply{Refusal: harnessNamesRefusal(err)}, nil
	}
	answer, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &HarnessNamesReply{Answer: answer}, nil
}

// The word that another device's app is told for err, never its text.
func harnessNamesRefusal(err error) string {
	switch {
	case errors.Is(err, ErrTlsComponentAbsent):
		return HarnessNamesRefusalNone
	case errors.Is(err, ErrTlsPublishAbsent):
		return HarnessNamesRefusalAbsent
	case errors.Is(err, ErrTlsRefileRefused):
		return HarnessNamesRefusalRefused
	case errors.Is(err, ErrTlsPublishInvalid), errors.Is(err, ErrTlsPublishNoLink), errors.Is(err, ErrTlsSignInRulesInvalid), errors.Is(err, errDaemonSocketParams):
		return HarnessNamesRefusalInvalid
	}
	return HarnessNamesRefusalUnavailable
}
