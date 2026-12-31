//go:build !ios_extension && !sidecar_http

// The support tools' answers in the forms that every tool has (DESIGN-COMPUTE §31.5; CO-253). The apps and the terminal read
// SupportItemStub and SupportReadResult as they are.

package sidecar

import "encoding/hex"

// One item as support_list shows it. See SupportItemStub.
type SupportToolItem struct {
	Entry         string   `json:"entry"`
	Status        string   `json:"status"`
	FixedIn       string   `json:"fixed_in,omitempty"`
	Final         bool     `json:"final"`
	FixCheck      string   `json:"fix_check,omitempty"`
	Senders       []string `json:"senders"`
	Messages      int      `json:"messages"`
	Replies       int      `json:"replies"`
	UnreadReplies int      `json:"unread_replies"`
	FirstTime     string   `json:"first_time,omitempty"`
	// Of its last change.
	Time string `json:"time,omitempty"`
	// The messages still in the outbox, each by the client_ref that support_send answered.
	Waiting  []string    `json:"waiting,omitempty"`
	NotSent  []string    `json:"not_sent,omitempty"`
	Approval []string    `json:"approval_pending,omitempty"`
	Hold     SupportHold `json:"hold,omitempty"`
}

// The listed items as a tool's answer has them. Empty, never nil.
func SupportToolItems(stubs []*SupportItemStub) []*SupportToolItem {
	items := []*SupportToolItem{}
	for _, stub := range stubs {
		items = append(items, &SupportToolItem{
			Entry: stub.Entry, Status: stub.Status, FixedIn: stub.FixedIn, Final: stub.Final, FixCheck: stub.FixCheck, Senders: stub.Senders,
			Messages: stub.Messages, Replies: stub.Replies, UnreadReplies: stub.UnreadReplies, FirstTime: ToolMillisText(stub.FirstMillis),
			Time: ToolMillisText(stub.UpdatedMillis), Waiting: supportToolIds(stub.Waiting), NotSent: supportToolIds(stub.NotSent), Approval: supportToolIds(stub.Approval), Hold: stub.Hold,
		})
	}
	return items
}

// The ids as tools write them. Empty, never nil.
func supportToolIds(texts []string) []string {
	ids := []string{}
	for _, text := range texts {
		ids = append(ids, ToolIdTextOf(text))
	}
	return ids
}

// One message or reply as support_read shows it. See SupportReadMessage.
type SupportToolMessage struct {
	Seq   uint32      `json:"seq"`
	From  string      `json:"from"`
	Tier  SupportTier `json:"tier,omitempty"`
	Text  string      `json:"text"`
	Time  string      `json:"time,omitempty"`
	Reply bool        `json:"reply"`
}

// An item's messages and replies as support_read shows them. See SupportReadResult.
type SupportToolRead struct {
	Entry    string                `json:"entry"`
	Status   string                `json:"status"`
	FixedIn  string                `json:"fixed_in,omitempty"`
	Final    bool                  `json:"final"`
	Messages []*SupportToolMessage `json:"messages"`
}

// One item's messages as a tool's answer has them.
func SupportToolReadOf(read *SupportReadResult) *SupportToolRead {
	out := &SupportToolRead{Entry: read.Entry, Status: read.Status, FixedIn: read.FixedIn, Final: read.Final, Messages: []*SupportToolMessage{}}
	for _, message := range read.Messages {
		out.Messages = append(out.Messages, &SupportToolMessage{
			Seq: message.Seq, From: message.From, Tier: message.Tier, Text: message.Text, Time: ToolMillisText(message.Millis), Reply: message.Reply,
		})
	}
	return out
}

// What support_send tells of a bundle. See SupportLogManifest.
type SupportToolManifest struct {
	Events    int                    `json:"events"`
	FirstTime string                 `json:"first_time,omitempty"`
	LastTime  string                 `json:"last_time,omitempty"`
	Size      int64                  `json:"size"`
	Sha256    string                 `json:"sha256"`
	Codes     []*SupportLogCodeCount `json:"codes"`
}

// Nil for no bundle.
func SupportToolManifestOf(manifest *SupportLogManifest) *SupportToolManifest {
	if manifest == nil {
		return nil
	}
	return &SupportToolManifest{
		Events: manifest.Events, FirstTime: ToolMillisText(manifest.First), LastTime: ToolMillisText(manifest.Last), Size: manifest.ByteCount,
		Sha256: hex.EncodeToString(manifest.Sha256), Codes: manifest.Codes,
	}
}
