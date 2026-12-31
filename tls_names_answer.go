//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The methods for the public names a person gives to ports of this computer from an app (tls_names.go), whoever asks
// them: the daemon's control session (daemon_tls_names.go), a Mac's app that runs its Sidecar itself (AnswerTlsNames),
// and the person's other devices over a management link (harness_remote_names.go).
//
//	tls.names         this computer's names
//	tls.name_choices  what a port can be given
//	tls.name_publish  files the request; the approval is the gate's, whoever asks
//	tls.name_stop     ends a name, or takes its request back
//	tls.name_link     makes the link of a name anew, for whoever has it; the one before ends
//	tls.name_forget   takes an ended name off the list
//	tls.name_check    looks now whether the records of a name's own address are there
//
// None of them is an agent's or a program's to call. Over a link a person's device may also call the three methods for
// who may open a name that is already there (tls_names_sign_in.go). It sets no routes and no invites: those are the
// config repo's. A person's cloud computer also takes the methods for its assistants (assistant_cloud_facts.go).

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// Params that do not decode. The text names nothing they held.
var errTlsNamesParams = errors.New("the params do not decode")

// One of the methods above, with what answers it.
type tlsNamesMethod struct {
	name string
	// params are the call's own, none for an empty object
	answer func(ctx context.Context, sidecar *Sidecar, params json.RawMessage) (any, error)
}

// The names this computer gives, ErrTlsComponentAbsent where it can give none.
func (self *Sidecar) givenNames() (*tlsNames, error) {
	component := self.tlsComponent()
	if component == nil || component.given == nil {
		return nil, ErrTlsComponentAbsent
	}
	return component.given, nil
}

// A field params doesn't know is refused.
func decodeTlsNamesParams(content json.RawMessage, params any) error {
	if len(content) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if decoder.Decode(params) != nil {
		return errTlsNamesParams
	}
	return nil
}

// A method that reads its params as P and hands them to answer with the names of this computer.
func newTlsNamesMethod[P any](name string, answer func(ctx context.Context, names *tlsNames, params *P) (any, error)) *tlsNamesMethod {
	return &tlsNamesMethod{name: name, answer: func(ctx context.Context, sidecar *Sidecar, content json.RawMessage) (any, error) {
		params := new(P)
		if err := decodeTlsNamesParams(content, params); err != nil {
			return nil, err
		}
		names, err := sidecar.givenNames()
		if err != nil {
			return nil, err
		}
		return answer(ctx, names, params)
	}}
}

// The methods of the file's comment, alike for whoever asks.
func tlsNamesMethods() []*tlsNamesMethod {
	return []*tlsNamesMethod{
		newTlsNamesMethod(TlsMethodNames, func(ctx context.Context, names *tlsNames, params *TlsNamesParams) (any, error) {
			return names.list(), nil
		}),
		newTlsNamesMethod(TlsMethodNameChoices, func(ctx context.Context, names *tlsNames, params *TlsNameChoicesParams) (any, error) {
			return names.choices(ctx, params)
		}),
		newTlsNamesMethod(TlsMethodNamePublish, func(ctx context.Context, names *tlsNames, params *TlsNamePublishParams) (any, error) {
			return names.publish(ctx, params)
		}),
		newTlsNamesMethod(TlsMethodNameStop, func(ctx context.Context, names *tlsNames, params *TlsNameKeyParams) (any, error) {
			return names.stop(ctx, params.Key)
		}),
		newTlsNamesMethod(TlsMethodNameLink, func(ctx context.Context, names *tlsNames, params *TlsNameKeyParams) (any, error) {
			return names.newLink(params.Key)
		}),
		newTlsNamesMethod(TlsMethodNameCheck, func(ctx context.Context, names *tlsNames, params *TlsNameKeyParams) (any, error) {
			return names.check(ctx, params.Key)
		}),
		newTlsNamesMethod(TlsMethodNameForget, func(ctx context.Context, names *tlsNames, params *TlsNameKeyParams) (any, error) {
			return names.forget(params.Key)
		}),
	}
}

// What a person's other device may ask here beside tlsNamesMethods: who may open a name.
func tlsNamesSignInMethods() []*tlsNamesMethod {
	return []*tlsNamesMethod{
		{name: DaemonMethodTlsSignInState, answer: func(ctx context.Context, sidecar *Sidecar, content json.RawMessage) (any, error) {
			if err := decodeTlsNamesParams(content, &DaemonTlsSignInStateParams{}); err != nil {
				return nil, err
			}
			return tlsSignInStateOf(&sidecarTlsSignInBackend{sidecar: sidecar})
		}},
		{name: DaemonMethodTlsSetSignIn, answer: func(ctx context.Context, sidecar *Sidecar, content json.RawMessage) (any, error) {
			params := &DaemonTlsSetSignInParams{}
			if err := decodeTlsNamesParams(content, params); err != nil {
				return nil, err
			}
			return sidecar.setTlsSignIn(ctx, params, true)
		}},
		{name: DaemonMethodTlsChargesEnded, answer: func(ctx context.Context, sidecar *Sidecar, content json.RawMessage) (any, error) {
			params := &DaemonTlsChargesEndedParams{}
			if err := decodeTlsNamesParams(content, params); err != nil {
				return nil, err
			}
			return struct{}{}, sidecar.endTlsCharges(params)
		}},
	}
}

// What the app that runs this Sidecar in its own process asks for the person in front of it: one of tlsNamesMethods, its
// params and its answer. Whether that device gives names at all is the host's (TlsComponentArgs.Publish).
func (self *Sidecar) AnswerTlsNames(ctx context.Context, method string, params json.RawMessage) (any, error) {
	for _, named := range tlsNamesMethods() {
		if named.name == method {
			return named.answer(ctx, self, params)
		}
	}
	return nil, fmt.Errorf("%w: no such method", ErrTlsPublishInvalid)
}

// What answers the person's other devices for the public names of this one's ports.
func (self *Sidecar) harnessNamesHandler() HarnessNamesHandler {
	return self.answerNames
}

// A person confirmed the link as they opened it, and none of the acts on it. So a call here changes nothing that would
// need them: a publish files its request, a stop closes, a change of who may open a name is asked of a person whatever
// rule there is (tlsNames.asking), and the end of the charges records what api has done already.
func (self *Sidecar) answerNames(ctx context.Context, call *HarnessNamesCall) (*HarnessNamesReply, error) {
	method := (*tlsNamesMethod)(nil)
	for _, named := range slices.Concat(tlsNamesMethods(), tlsNamesSignInMethods(), assistantCloudMethods()) {
		if named.name == call.Method {
			method = named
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
	if len(call.Params) != 0 && json.Unmarshal(call.Params, &named) != nil || named.Network != "" && !ToolIdNames(named.Network, *networkId) {
		return &HarnessNamesReply{Refusal: HarnessNamesRefusalInvalid}, nil
	}
	result, err := method.answer(ctx, self, call.Params)
	if err != nil {
		return &HarnessNamesReply{Refusal: harnessNamesRefusal(err)}, nil
	}
	answer, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	return &HarnessNamesReply{Answer: answer}, nil
}

// The word a person's other device gets for err, which never tells it more than that.
func harnessNamesRefusal(err error) string {
	switch {
	case errors.Is(err, ErrTlsComponentAbsent):
		return HarnessNamesRefusalNone
	case errors.Is(err, ErrTlsPublishAbsent):
		return HarnessNamesRefusalAbsent
	case errors.Is(err, ErrTlsRefileRefused):
		return HarnessNamesRefusalRefused
	case errors.Is(err, ErrTlsPublishInvalid), errors.Is(err, ErrTlsPublishNoLink), errors.Is(err, ErrTlsSignInRulesInvalid), errors.Is(err, errTlsNamesParams):
		return HarnessNamesRefusalInvalid
	}
	return HarnessNamesRefusalUnavailable
}
