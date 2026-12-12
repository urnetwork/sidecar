//go:build !sidecar_http && !sidecar_page && !ios_extension

// POST /sidecar/hint (D-PROTO-24, §6.8's Local stores; owner decision 816): a Community store's holder asks api to
// hint the subscribers whose lease is live and whose hints stream to it is closed, a phone whose app sleeps among
// them, as an owning service would, so api's hint script and §18.7's evs-class enqueue run for each and §19.4's push
// sender wakes one whose resident is down. Only evs:<repo_id> goes this way, with no hint bytes: api learns the repo
// id and the push sequence alone, never a ref, a chain or a push id.
//
// Client class, on §7.4's strict_exp allowlist, the bearer any sidecar's client. 1 to SidecarHintMaxItemCount items a
// call; api answers each item on its own (200, or 403 for a target that is no client of the caller's network), and
// the whole call 429 with retry_after_ms past 600 items a minute per network, which SidecarApiError.RetryAfterMs
// carries to the holder's wake batcher (storage_backend_wake.go). Only a host that holds a store calls it, so it
// builds where the storage service does.
//
// The topic is the form subscribers match, evs: then the repo id's 36-character string (Id.String, push_topic.go's
// one form; question storage-plan-sidecar-hint-route), where the design's text writes 32 hex. The version is a
// canonical decimal. Nothing here logs a topic, a version or a sidecar id (I-13).

package sidecar

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// The route as errors name it.
const sidecarHintRoute = "POST /sidecar/hint"

// The most items one POST /sidecar/hint carries (D-PROTO-24).
const SidecarHintMaxItemCount = 64

// The one kind POST /sidecar/hint takes: protocol.MessageType_EVS_HEAD_CHANGED's name.
const SidecarHintKindEvsHeadChanged = "EVS_HEAD_CHANGED"

// One target's hint: the sidecar to hint, evs:<repo_id>, the repo's push sequence and EVS_HEAD_CHANGED.
type SidecarHintItem struct {
	SidecarId Id     `json:"sidecar_id"`
	Topic     string `json:"topic"`
	// A canonical decimal: no sign, no leading zero, above 0, within uint64.
	Version string `json:"version"`
	Kind    string `json:"kind"`
}

// POST /sidecar/hint's body.
type SidecarHintArgs struct {
	Hints []*SidecarHintItem `json:"hints"`
}

// One item's answer, in the order the items went.
type SidecarHintItemResult struct {
	// 200 when api ran the script and the enqueue for it; 403 for a target that is no client of the caller's network;
	// 503 for one whose hint api could not write.
	Status int `json:"status"`
}

// POST /sidecar/hint's 200: one result an item.
type SidecarHintResult struct {
	Results []*SidecarHintItemResult `json:"results"`
}

// An item for sidecarId of repoId's push sequence version.
func NewSidecarHintItem(sidecarId Id, repoId Id, version uint64) *SidecarHintItem {
	return &SidecarHintItem{
		SidecarId: sidecarId,
		Topic:     PushTopicEvs(repoId),
		Version:   strconv.FormatUint(version, 10),
		Kind:      SidecarHintKindEvsHeadChanged,
	}
}

// Whether version is a canonical decimal above 0 within uint64, and its value.
func ParseSidecarHintVersion(version string) (uint64, bool) {
	if version == "" || version[0] == '0' || 20 < len(version) {
		return 0, false
	}
	value, err := strconv.ParseUint(version, 10, 64)
	if err != nil || strconv.FormatUint(value, 10) != version {
		return 0, false
	}
	return value, true
}

// Whether topic is one POST /sidecar/hint takes: evs:<repo_id>, the id in the one string form subscribers match and
// not the zero id.
func ValidSidecarHintTopic(topic string) bool {
	idText, found := strings.CutPrefix(topic, PushTopicEvsPrefix)
	if !found || PushTopicClassOf(topic) == PushTopicUnknown {
		return false
	}
	id, err := ParseId(idText)
	return err == nil && id != (Id{})
}

// Whether item is one POST /sidecar/hint takes: a sidecar, evs:<repo_id> in the form subscribers match, a canonical
// decimal version and EVS_HEAD_CHANGED. api holds each item to the same rule.
func ValidSidecarHintItem(item *SidecarHintItem) bool {
	if item == nil || item.SidecarId == (Id{}) || item.Kind != SidecarHintKindEvsHeadChanged || !ValidSidecarHintTopic(item.Topic) {
		return false
	}
	_, ok := ParseSidecarHintVersion(item.Version)
	return ok
}

// Posts items, 1 to SidecarHintMaxItemCount of them, each valid, and answers api's result for each, in order. Items
// the route does not take are ErrSidecarApiArgs, and nothing is sent. A 429 is a *SidecarApiError whose RetryAfterMs
// says how long to wait, api having counted and written nothing then; an answer that is not one result an item is
// ErrSidecarApiReply. Never on a packet path.
func (self *SidecarApi) SidecarHint(ctx context.Context, items []*SidecarHintItem) ([]*SidecarHintItemResult, error) {
	if len(items) == 0 || SidecarHintMaxItemCount < len(items) {
		return nil, fmt.Errorf("sidecar api %s: %w", sidecarHintRoute, ErrSidecarApiArgs)
	}
	for _, item := range items {
		if !ValidSidecarHintItem(item) {
			return nil, fmt.Errorf("sidecar api %s: %w", sidecarHintRoute, ErrSidecarApiArgs)
		}
	}
	result := &SidecarHintResult{}
	err := self.sendJson(ctx, &sidecarApiRequest{
		route:     sidecarHintRoute,
		operation: "hint",
		method:    "POST",
		url:       self.settings.ApiUrl + "/sidecar/hint",
		bearer:    true,
	}, &SidecarHintArgs{Hints: items}, result)
	if err != nil {
		return nil, err
	}
	if len(result.Results) != len(items) {
		return nil, fmt.Errorf("sidecar api %s: %w", sidecarHintRoute, ErrSidecarApiReply)
	}
	for _, itemResult := range result.Results {
		if itemResult == nil || itemResult.Status < http.StatusOK || 600 <= itemResult.Status {
			return nil, fmt.Errorf("sidecar api %s: %w", sidecarHintRoute, ErrSidecarApiReply)
		}
	}
	return result.Results, nil
}
