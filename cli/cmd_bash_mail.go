package cli

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/urbash"
)

// The mailbox of a script, by the calls that ur mail makes. Outside mail taints an agent's runs there as it does here,
// and an agent's shell is refused what ur mail refuses it.
type urScriptMail struct {
	cli     *urCli
	network string
}

var _ urbash.Mail = (*urScriptMail)(nil)

// How many messages one call lists.
const urScriptMailPageCount = 200

func (self *urScriptMail) Addresses(ctx context.Context) ([]string, error) {
	ids, burners := &urIdListReply{}, &urBurnerListReply{}
	params := &urMailNetworkParams{Network: self.network}
	if err := self.cli.callDaemon(ctx, urMethodIdList, params, false, ids); err != nil {
		return nil, err
	}
	addresses := []string{}
	for _, id := range ids.Addresses {
		addresses = append(addresses, id.Address)
	}
	if err := self.cli.callDaemon(ctx, urMethodBurnerList, params, false, burners); err != nil {
		return nil, err
	}
	for _, burner := range burners.Burners {
		// a burner has many addresses, and one inbox under its label
		addresses = append(addresses, burner.Label)
	}
	return addresses, nil
}

func (self *urScriptMail) Messages(ctx context.Context, address string, cursor string) ([]*urbash.Message, string, error) {
	page := &sidecar.MailInboxPage{}
	params := &urMailListParams{Network: self.network, Folder: "all", Cursor: cursor, Limit: urScriptMailPageCount}
	if strings.Contains(address, "@") {
		params.Addresses = []string{address}
	} else {
		params.BurnerLabels = []string{address}
	}
	if err := self.cli.callDaemon(ctx, urMethodMailList, params, false, page); err != nil {
		return nil, "", err
	}
	messages := []*urbash.Message{}
	for _, message := range page.Messages {
		messages = append(messages, &urbash.Message{Id: message.Id, Time: time.UnixMilli(int64(message.TimeMillis)), From: message.From, Subject: message.Subject, Thread: message.ThreadKey, ByteCount: int64(message.ByteCount)})
	}
	return messages, page.NextCursor, nil
}

func (self *urScriptMail) Read(ctx context.Context, id string) ([]byte, error) {
	reply := &urMailReadReply{}
	if err := self.cli.callDaemon(ctx, urMethodMailRead, &urMailReadParams{Network: self.network, Id: id}, false, reply); err != nil {
		return nil, err
	}
	text := &strings.Builder{}
	// the id is what the mail command takes
	fmt.Fprintf(text, "Id: %s\n", id)
	for _, header := range reply.Message.Headers {
		fmt.Fprintf(text, "%s: %s\n", header.Name, header.Value)
	}
	for _, attachment := range reply.Message.Attachments {
		fmt.Fprintf(text, "Attachment: %d %s\n", attachment.Index, attachment.Name)
	}
	fmt.Fprintf(text, "\n%s", strings.TrimRight(reply.Message.Text, "\n")+"\n")
	return []byte(text.String()), nil
}
