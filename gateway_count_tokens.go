//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// POST /v1/messages/count_tokens (DESIGN-COMPUTE §8.4; GW-M13-01), and the count the Messages front's window check
// takes (gateway_messages.go):
//
//	request    a Messages request without max_tokens, routed and translated as a call's is (gateway_messages.go), so
//	           what is counted is what a model would receive: the attribution block and foreign thinking dropped,
//	           images at the size they are sent, server tools left out. Nothing binds, nothing is checked, recorded,
//	           held or charged: a count is no call
//	tokenizer  the model's own tokenizer counts it where the network gives one for the model's catalog entry
//	           (GatewayTokenizerNetwork, §6.3's "where the catalog carries one"); none does in this build, the catalog
//	           carrying no tokenizer yet, so every count is the estimate
//	estimate   otherwise ceil(bytes / GatewaySettings.EstimateBytesPerToken) of the text a model reads (the system text,
//	           each message's text and reasoning, each tool call's name and arguments, each tool's name, description
//	           and schema, the answer's schema), and for each image ceil(pixels / EstimatePixelsPerToken) at the size
//	           it is sent, its header read and no pixel decoded; a model the catalog does not hold is estimated too
//	answer     Anthropic's {"input_tokens": n}, with ur_estimate, true where the count is the estimate, the gateway's
//	           label, which Claude Code ignores; refusals in Anthropic's words
//
// Package-level functions are safe for concurrent use.

package sidecar

import (
	"context"
	"io"
	"math"
	"net/http"
)

// The route: a format value.
const GatewayRouteCountTokens = "POST /v1/messages/count_tokens"

// Registers the route.
func init() {
	if !daemonBuild {
		return
	}
	gatewayFrontRoutes = append(gatewayFrontRoutes, &gatewayFrontRoute{
		pattern: GatewayRouteCountTokens,
		serve:   (*GatewayFronts).serveCountTokens,
	})
}

// A model's tokenizer: the tokens a request takes as the model counts them.
type GatewayTokenizer interface {
	CountTokens(request *InferRequest) (int64, error)
}

// What gives the tokenizer of a model's catalog entry, where the catalog carries one (§6.3). No network gives one in
// this build, since the catalog carries no tokenizer yet (INFER's), so the gateway's counts are estimates.
type GatewayTokenizerNetwork interface {
	GatewayTokenizer(ctx context.Context, entry *InferCatalogEntry) (GatewayTokenizer, bool)
}

// The tokens request takes for the model of entry, and whether the count is the estimate: the tokenizer's count where
// network gives one for entry, else the estimate, as for a nil entry (see the file header).
func gatewayCountTokens(ctx context.Context, settings *GatewaySettings, network any, entry *InferCatalogEntry, request *InferRequest) (int64, bool) {
	if tokenizers, ok := network.(GatewayTokenizerNetwork); ok && entry != nil {
		if tokenizer, ok := tokenizers.GatewayTokenizer(ctx, entry); ok {
			if count, err := tokenizer.CountTokens(request); err == nil && 0 <= count {
				return count, false
			}
		}
	}
	return gatewayEstimateTokens(settings, request), true
}

// The estimate of request's tokens (see the file header's estimate row).
func gatewayEstimateTokens(settings *GatewaySettings, request *InferRequest) int64 {
	textByteCount := len(request.Schema)
	imageTokenCount := int64(0)
	for _, message := range request.Messages {
		if message == nil {
			continue
		}
		textByteCount += len(message.Reasoning)
		for _, part := range message.Parts {
			if part == nil {
				continue
			}
			switch part.Kind {
			case InferPartText:
				textByteCount += len(part.Text)
			case InferPartImage:
				imageTokenCount += gatewayEstimateImageTokens(settings, part.Data)
			}
		}
		for _, toolCall := range message.ToolCalls {
			if toolCall != nil {
				textByteCount += len(toolCall.Name) + len(toolCall.Arguments)
			}
		}
	}
	for _, tool := range request.Tools {
		if tool != nil {
			textByteCount += len(tool.Name) + len(tool.Description) + len(tool.Schema)
		}
	}
	textTokenCount := int64(textByteCount)
	if 0 < settings.EstimateBytesPerToken {
		textTokenCount = int64(math.Ceil(float64(textByteCount) / settings.EstimateBytesPerToken))
	}
	return textTokenCount + imageTokenCount
}

// An image's tokens in the estimate: its pixels at the size it is sent (gatewayImageTargetSize), its header alone read,
// over EstimatePixelsPerToken, rounded up; ImageMaxPixelCount's where its header does not read.
func gatewayEstimateImageTokens(settings *GatewaySettings, data []byte) int64 {
	if settings.EstimatePixelsPerToken <= 0 {
		return 0
	}
	pixelCount := uint64(max(settings.ImageMaxPixelCount, 0))
	if format := gatewayImageFormatOf(data); format != nil {
		if config, err := format.decodeConfig(data); err == nil {
			width, height, _ := gatewayImageTargetSize(settings, config.Width, config.Height)
			pixelCount = uint64(max(width, 0)) * uint64(max(height, 0))
		}
	}
	perToken := uint64(settings.EstimatePixelsPerToken)
	return int64((pixelCount + perToken - 1) / perToken)
}

// count_tokens' answer: Anthropic's input_tokens, and the gateway's label for an estimate.
type GatewayCountTokensAnswer struct {
	InputTokens int64 `json:"input_tokens"`
	// The count is the estimate, not the model's tokenizer's.
	Estimate bool `json:"ur_estimate"`
}

// POST /v1/messages/count_tokens (see the file header).
func (self *GatewayFronts) serveCountTokens(writer http.ResponseWriter, request *http.Request, caller *GatewayCaller) {
	api := SessionGatewayApiMessages
	body, err := io.ReadAll(request.Body)
	if err != nil {
		gatewayReadError(err, self.settings.RequestByteCount).write(writer, api)
		return
	}
	routed, refusal := func() ([]byte, *gatewayError) {
		// the network's reasoning key opens the gateway's own thinking, so it is counted as a call would send it
		var key []byte
		if keys, ok := caller.Network.(GatewayKeyNetwork); ok {
			if opened, err := keys.GatewayKey(gatewayKeyReasoning); err == nil {
				key = opened
			}
		}
		defer clear(key)
		return gatewayRouteMessages(self.settings, body, key)
	}()
	if refusal != nil {
		refusal.write(writer, api)
		return
	}
	inferRequest, _, refusal := gatewayTranslateMessages(routed)
	if refusal != nil {
		refusal.write(writer, api)
		return
	}
	var entry *InferCatalogEntry
	if catalog, refusal := self.callerCatalog(request.Context(), caller); refusal == nil {
		if resolution, err := catalog.Resolve(inferRequest.Model, inferRequest.Reasoning); err == nil {
			entry = resolution.Entry
		}
	}
	count, estimated := gatewayCountTokens(request.Context(), self.settings, caller.Network, entry, inferRequest)
	gatewayWriteJson(writer, &GatewayCountTokensAnswer{InputTokens: count, Estimate: estimated})
}
