//go:build !ios_extension && !sidecar_http

// The compute views an owner reads with their own sign-in (DESIGN-COMPUTE §14, D-CACL-9). On Community api holds no
// projection that names an Owner's sidecar, so it answers a device's token neither the charges, a statement, the spend
// view nor the compute terms, and takes the owner's sign-in. No daemon holds one (D-TEAM-7), so `ur` runs the read as one admin command
// its person allows, and hands the daemon the answer alone:
//
//	command  GET of the view's path, its body one JSON object of texts: the network, since the person's browser may be
//	         signed in to another one, and the query, since a command binds its method, path and body and takes no query
//	api      reads the body as the query (ParseComputeViewCommand), for the owner of that Community network alone
//	daemon   holds the answer to the checks of one it fetched itself, and names its ids; the terms need no daemon to
//	         name them, so `ur` checks and prints them itself
//
// An app holds its person's sign-in beside the Sidecar, never in it (I-6): it sends the same view itself, whose query
// ParseComputeViewCommand reads from the command, and hands the answer to its own core with
// ContextWithComputeViewAnswer, or to the daemon it is attached to as `ur` does.
//
// The command holds no secret and changes nothing.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/urnetwork/sidecar/protocol"
)

// The views' paths, each with the query keys its command may name.
var computeViewCommandKeys = map[string][]string{
	"/compute/charges":   {"cursor", "limit"},
	"/compute/spend":     {"by", "days"},
	"/compute/statement": {"month"},
	computeTermsPath:     {},
}

// The key of a command's body that names its network.
const computeViewCommandNetwork = "network"

// A command's body that is not the canonical object of its network and its view's query: the error names no value.
var ErrComputeViewCommand = errors.New("a compute view's command names its network and the view's own query alone")

// One view's read, as its command's body names it.
type ComputeViewCommand struct {
	NetworkId Id
	Query     url.Values
}

// The views' paths, in order.
func ComputeViewCommandPaths() []string {
	paths := []string{}
	for path := range computeViewCommandKeys {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	return paths
}

// The read the command of path names: its body is the JSON object ComputeSpendCommand and the others write, byte for
// byte, so a consent page shows all of what is read.
func ParseComputeViewCommand(path string, body []byte) (*ComputeViewCommand, error) {
	keys, ok := computeViewCommandKeys[path]
	if !ok {
		return nil, ErrComputeViewCommand
	}
	fields := map[string]string{}
	if json.Unmarshal(body, &fields) != nil {
		return nil, ErrComputeViewCommand
	}
	if canonical, err := json.Marshal(fields); err != nil || !bytes.Equal(canonical, body) {
		return nil, ErrComputeViewCommand
	}
	networkId, err := ParseId(fields[computeViewCommandNetwork])
	if err != nil || networkId == (Id{}) {
		return nil, ErrComputeViewCommand
	}
	view := &ComputeViewCommand{NetworkId: networkId, Query: url.Values{}}
	for key, value := range fields {
		if key == computeViewCommandNetwork {
			continue
		}
		if !slices.Contains(keys, key) || value == "" {
			return nil, ErrComputeViewCommand
		}
		view.Query.Set(key, value)
	}
	return view, nil
}

// path's command for networkId, fields its query.
func computeViewCommand(path string, networkId Id, fields map[string]string) (*AdminCommand, error) {
	fields[computeViewCommandNetwork] = networkId.String()
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	command := &AdminCommand{Method: http.MethodGet, Path: path, Body: body}
	if err := command.Validate(); err != nil {
		return nil, err
	}
	return command, nil
}

// The read behind `ur compute spend`: the days its daemon asks for, broken down by by.
func ComputeSpendCommand(networkId Id, by ComputeSpendBy) (*AdminCommand, error) {
	if _, err := ParseComputeSpendBy(string(by)); err != nil {
		return nil, err
	}
	fields := map[string]string{"days": strconv.Itoa(protocol.DefaultComputeSpendSettings().DayCount)}
	if by != ComputeSpendByNone {
		fields["by"] = string(by)
	}
	return computeViewCommand("/compute/spend", networkId, fields)
}

// The read behind `ur compute charges`: the page after cursor, empty for the first.
func ComputeChargesCommand(networkId Id, cursor string) (*AdminCommand, error) {
	settings := DefaultComputeClientSettings()
	if !computeCursorValid(cursor, settings) {
		return nil, computeArgsError(computeChargesRoute, "a cursor no page answered")
	}
	fields := map[string]string{"limit": strconv.Itoa(settings.ChargesPageRowCount)}
	if cursor != "" {
		fields["cursor"] = cursor
	}
	return computeViewCommand("/compute/charges", networkId, fields)
}

// The read behind `ur compute terms`, and behind the clause `ur compute terms accept` shows.
func ComputeTermsCommand(networkId Id) (*AdminCommand, error) {
	return computeViewCommand(computeTermsPath, networkId, map[string]string{})
}

// The read behind `ur compute statement`: month, as YYYY-MM.
func ComputeStatementCommand(networkId Id, month string) (*AdminCommand, error) {
	if !computeMonthValid(month) {
		return nil, computeArgsError(computeStatementRoute, "a month is written like 2026-03")
	}
	return computeViewCommand("/compute/statement", networkId, map[string]string{"month": month})
}

// An answer handed in by a caller that is not its person at their own terminal.
var errComputeViewAnswer = errors.New("only the person hands in what their own sign-in read")

// Where a context carries a sign-in answer the person handed in.
type computeViewAnswerKey struct{}

// The answer api gave the person's own sign-in for route.
type computeViewAnswer struct {
	route string
	body  []byte
}

// ctx with body as what api answers route's next read, for a client that then sends none; ctx where body is empty.
// personal says that the person themself handed it in, since an answer names ids an agent must not have named for it.
func withComputeViewAnswer(ctx context.Context, route string, body []byte, personal bool) (context.Context, error) {
	if len(body) == 0 {
		return ctx, nil
	}
	if !personal {
		return nil, errComputeViewAnswer
	}
	return context.WithValue(ctx, computeViewAnswerKey{}, &computeViewAnswer{route: route, body: body}), nil
}

// ctx with body as what api answered the person's own sign-in for the view at path, one of ComputeViewCommandPaths,
// which the ComputeClient's next read of that view names and checks as one it fetched, sending nothing. Only the app
// whose person is signed in calls it: nothing an agent reaches does.
func ContextWithComputeViewAnswer(ctx context.Context, path string, body []byte) (context.Context, error) {
	if _, ok := computeViewCommandKeys[path]; !ok || len(body) == 0 {
		return nil, ErrComputeViewCommand
	}
	return withComputeViewAnswer(ctx, http.MethodGet+" "+path, body, true)
}

// Sends request, or takes the answer ctx holds for its route.
func (self *SidecarApi) sendComputeView(ctx context.Context, request *sidecarApiRequest, result any) error {
	answer, ok := ctx.Value(computeViewAnswerKey{}).(*computeViewAnswer)
	if !ok || answer.route != request.route {
		return self.sendJson(ctx, request, nil, result)
	}
	if request.beforeSend != nil {
		if err := request.beforeSend(); err != nil {
			return err
		}
	}
	if json.Unmarshal(answer.body, result) != nil {
		return fmt.Errorf("sidecar api %s: %w", request.route, ErrSidecarApiReply)
	}
	return nil
}
