//go:build js && wasm

// CTEST-M13-07's compute page protocol fixture for Node. The frame sends
// messages over stdin and the native test driver supplies the host operations.
// This is the seam for the unbuilt compute page Worker, with no network client.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

type frameMessage struct {
	Id     int             `json:"id"`
	Kind   string          `json:"kind"`
	Method string          `json:"method,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// One page's session state lives in the worker until the frame reloads it.
type pageState struct {
	classifierReady bool
}

// Serves frame requests until the driver closes stdin on page close or reload.
func main() {
	input := json.NewDecoder(os.Stdin)
	output := json.NewEncoder(os.Stdout)
	state := &pageState{}
	for {
		var request frameMessage
		if err := input.Decode(&request); err != nil {
			if err == io.EOF {
				return
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		result := frameMessage{Id: request.Id, Kind: "result"}
		result.Data, result.Error = state.handle(request, input, output)
		if err := output.Encode(&result); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

// Fixture-only page UI state and the boundary to core model and harness work.
func (self *pageState) handle(request frameMessage, input *json.Decoder, output *json.Encoder) (json.RawMessage, string) {
	if request.Kind != "frame" || request.Id <= 0 {
		return nil, "malformed frame request"
	}
	switch request.Method {
	case "probe":
		var device struct {
			WebGpu    bool
			MemoryGib int
		}
		if err := json.Unmarshal(request.Data, &device); err != nil {
			return nil, "malformed fixture device"
		}
		reply := struct{ Model, Reason, Alternative string }{}
		switch {
		case !device.WebGpu:
			reply.Reason, reply.Alternative = "webgpu-unavailable", "desktop-app"
		case device.MemoryGib < 4:
			reply.Reason, reply.Alternative = "insufficient-memory", "desktop-app"
		default:
			reply.Model = "local-gemma-4-e2b-off"
		}
		data, _ := json.Marshal(reply)
		return data, ""
	case "classifier-bench":
		var passed bool
		if err := json.Unmarshal(request.Data, &passed); err != nil {
			return nil, "malformed fixture benchmark result"
		}
		self.classifierReady = passed
		return request.Data, ""
	case "classify":
		if !self.classifierReady {
			return json.RawMessage(`"person-required"`), ""
		}
	case "download", "open-model", "prompt", "approve":
	default:
		return nil, "unknown frame method"
	}
	return callHost(request, input, output)
}

// Relays host replies and intermediate progress as frame-visible messages.
func callHost(request frameMessage, input *json.Decoder, output *json.Encoder) (json.RawMessage, string) {
	request.Kind = "host"
	if err := output.Encode(&request); err != nil {
		return nil, err.Error()
	}
	for {
		var message frameMessage
		if err := input.Decode(&message); err != nil {
			return nil, err.Error()
		}
		if message.Id != request.Id {
			return nil, "host reply belongs to another request"
		}
		switch message.Kind {
		case "result":
			return message.Data, message.Error
		case "progress":
			if err := output.Encode(&message); err != nil {
				return nil, err.Error()
			}
		default:
			return nil, "unknown fixture host reply"
		}
	}
}
