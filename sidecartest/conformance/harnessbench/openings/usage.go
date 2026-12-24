//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package main

import (
	"bytes"
	"encoding/json"
	"regexp"
)

// Reads the usage out of an answer as it passes, a stream of events or one JSON value, in any of the three APIs. Only
// the last word counts: a Messages stream gives its input at the start and its output, summed so far, at the end.
type usageReader struct {
	rest []byte
	// What was seen of each API's own form.
	messagesInput  *messagesUsage
	messagesOutput *int64
	other          *otherUsage
	webSearches    int64
	// The kind of error an answer names, which quotes nothing.
	refusal string
}

// The form of an error's kind.
var refusalKind = regexp.MustCompile(`^[a-z_]{1,64}$`)

// The Messages API's usage.
type messagesUsage struct {
	InputTokens              *int64 `json:"input_tokens"`
	CacheReadInputTokens     *int64 `json:"cache_read_input_tokens"`
	CacheCreationInputTokens *int64 `json:"cache_creation_input_tokens"`
	CacheCreation            *struct {
		Long int64 `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
	OutputTokens  *int64 `json:"output_tokens"`
	ServerToolUse *struct {
		WebSearchRequests int64 `json:"web_search_requests"`
	} `json:"server_tool_use"`
}

// The Responses API's and the chat completions API's usage, whose input counts what came from the cache.
type otherUsage struct {
	InputTokens        *int64 `json:"input_tokens"`
	InputTokensDetails *struct {
		CachedTokens     int64 `json:"cached_tokens"`
		CacheWriteTokens int64 `json:"cache_write_tokens"`
	} `json:"input_tokens_details"`
	OutputTokens        *int64 `json:"output_tokens"`
	PromptTokens        *int64 `json:"prompt_tokens"`
	PromptTokensDetails *struct {
		CachedTokens     int64 `json:"cached_tokens"`
		CacheWriteTokens int64 `json:"cache_write_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokens *int64 `json:"completion_tokens"`
}

// Takes the next bytes of an answer.
func (self *usageReader) take(data []byte) {
	self.rest = append(self.rest, data...)
	for {
		at := bytes.IndexByte(self.rest, '\n')
		if at < 0 {
			return
		}
		self.line(self.rest[:at])
		self.rest = self.rest[at+1:]
	}
}

// Reads what is left once the answer is whole.
func (self *usageReader) finish() {
	self.line(self.rest)
	self.rest = nil
}

// One line: an event's data, or a JSON value that is the whole answer. A pretty-printed answer isn't read, and its
// call then counts as the most it could have cost.
func (self *usageReader) line(line []byte) {
	line = bytes.TrimSpace(line)
	line = bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
	if len(line) == 0 || line[0] != '{' {
		return
	}
	var event struct {
		Type    string `json:"type"`
		Message *struct {
			Usage *messagesUsage `json:"usage"`
		} `json:"message"`
		Response *struct {
			Usage  json.RawMessage `json:"usage"`
			Output []struct {
				Type string `json:"type"`
			} `json:"output"`
		} `json:"response"`
		Output []struct {
			Type string `json:"type"`
		} `json:"output"`
		Usage json.RawMessage `json:"usage"`
		Error *struct {
			Type string `json:"type"`
		} `json:"error"`
	}
	if json.Unmarshal(line, &event) != nil {
		return
	}
	if event.Error != nil && refusalKind.MatchString(event.Error.Type) {
		self.refusal = event.Error.Type
	}
	switch event.Type {
	case "message_start":
		if event.Message != nil {
			self.messagesInput = event.Message.Usage
		}
	case "message_delta", "message":
		usage := &messagesUsage{}
		if json.Unmarshal(event.Usage, usage) != nil {
			return
		}
		if self.messagesInput == nil || usage.InputTokens != nil {
			// the last word on the input too, where a later event repeats it
			self.messagesInput = usage
		}
		self.messagesOutput = usage.OutputTokens
		if usage.ServerToolUse != nil {
			self.webSearches = usage.ServerToolUse.WebSearchRequests
		}
	case "response.completed", "response.incomplete", "response.failed":
		if event.Response != nil {
			self.takeOther(event.Response.Usage)
			for _, item := range event.Response.Output {
				if item.Type == "web_search_call" {
					self.webSearches++
				}
			}
		}
	default:
		// a chunk or a whole answer of the chat completions API, or a whole one of the Responses API
		self.takeOther(event.Usage)
		for _, item := range event.Output {
			if item.Type == "web_search_call" {
				self.webSearches++
			}
		}
	}
}

func (self *usageReader) takeOther(raw json.RawMessage) {
	usage := &otherUsage{}
	if len(raw) == 0 || string(raw) == "null" || json.Unmarshal(raw, usage) != nil {
		return
	}
	if usage.InputTokens != nil || usage.PromptTokens != nil {
		self.other = usage
	}
}

// What the whole answer used, or nil where it never said both its input and its output.
func (self *usageReader) usage() *modelUsage {
	number := func(value *int64) int64 {
		if value == nil {
			return 0
		}
		return *value
	}
	if input := self.messagesInput; input != nil && input.InputTokens != nil && self.messagesOutput != nil {
		usage := &modelUsage{
			Input:       number(input.InputTokens),
			CacheRead:   number(input.CacheReadInputTokens),
			CacheWrite:  number(input.CacheCreationInputTokens),
			Output:      *self.messagesOutput,
			WebSearches: self.webSearches,
		}
		if input.CacheCreation != nil {
			usage.CacheWriteLong = min(input.CacheCreation.Long, usage.CacheWrite)
			usage.CacheWrite -= usage.CacheWriteLong
		}
		return usage
	}
	if other := self.other; other != nil {
		usage := &modelUsage{WebSearches: self.webSearches}
		switch {
		case other.InputTokens != nil && other.OutputTokens != nil:
			usage.Input, usage.Output = *other.InputTokens, *other.OutputTokens
			if other.InputTokensDetails != nil {
				usage.CacheRead, usage.CacheWrite = other.InputTokensDetails.CachedTokens, other.InputTokensDetails.CacheWriteTokens
			}
		case other.PromptTokens != nil && other.CompletionTokens != nil:
			usage.Input, usage.Output = *other.PromptTokens, *other.CompletionTokens
			if other.PromptTokensDetails != nil {
				usage.CacheRead, usage.CacheWrite = other.PromptTokensDetails.CachedTokens, other.PromptTokensDetails.CacheWriteTokens
			}
		default:
			return nil
		}
		usage.Input = max(0, usage.Input-usage.CacheRead-usage.CacheWrite)
		return usage
	}
	return nil
}
