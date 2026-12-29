//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The catalog's rows that the tool framework doesn't serve, on the local `ur mcp` (DESIGN-MCP.md §51.4; owner decisions
// 1596 and 1597): the account's own tools and those that a person alone does. Each says plainly what happens:
//
//	providerLocations  served: api's public search, which names nobody and reads nothing of the person's
//	disclosure_ack     served, and it acknowledges nothing: a disclosure's whole text from the signed policy, with how the
//	                   person acknowledges it on their device
//	proxy_create, proxy_release, usage
//	                   hosted: URnetwork's own server makes the proxies and keeps the counts, so they run at
//	                   mcp.bringyour.com, which signs the person in itself
//	buy, approval_answer
//	                   person: no tool pays or answers an approval. Only the person does, on a device of theirs
//	ur                 needs_enclave, as before
//
// None of them files an approval, spends or changes anything here.

package mcp

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/urnetwork/sidecar"
)

const (
	// Listed; a call answers hosted, naming the server that serves it.
	McpAvailabilityHosted = "hosted"
	// Listed; a call answers person: only the person does it.
	McpAvailabilityPerson = "person"
)

// URnetwork's public MCP server, whose tools carry nothing private.
const McpCatalogHostedUrl = "https://mcp.bringyour.com"

const (
	mcpCatalogHostedMessage = "hosted: this tool runs on URnetwork's own MCP server, https://mcp.bringyour.com, and not on this " +
		"computer. Ask the person to add that address to this app as another MCP server; it signs them in itself."
	mcpCatalogBuyMessage = "person: nothing is bought through a tool, and nothing was bought. The person buys it themself, " +
		"where they see the price first: in the URnetwork app under Account, Plan, or at https://ur.io/app. Tell them what you " +
		"need it for."
	mcpCatalogApprovalAnswerMessage = "person: only the person answers an approval, on a device of theirs, and nothing was " +
		"answered. Ask them to look at it in the URnetwork app, or to run ur approve in their own terminal. approval_status " +
		"says when they have."
)

var (
	errMcpProviderLocations = NewMcpError(McpCodeUnavailable, "the provider locations can't be read now", true)
	errMcpDisclosures       = NewMcpError(McpCodeUnavailable, "this device holds no verified disclosures now", true)
	errMcpDisclosureUnknown = NewMcpError(McpCodeInvalidArguments, "no disclosure of that id: name one as disclosure_required named it", false)
)

// A row's answer where the row isn't served by a handler of this file.
type mcpCatalogLocalAnswer struct {
	availability string
	message      string
}

var mcpCatalogLocalAnswers = map[string]mcpCatalogLocalAnswer{
	"proxy_create":    {McpAvailabilityHosted, mcpCatalogHostedMessage},
	"proxy_release":   {McpAvailabilityHosted, mcpCatalogHostedMessage},
	"usage":           {McpAvailabilityHosted, mcpCatalogHostedMessage},
	"buy":             {McpAvailabilityPerson, mcpCatalogBuyMessage},
	"approval_answer": {McpAvailabilityPerson, mcpCatalogApprovalAnswerMessage},
}

// The answer of one of mcpCatalogLocalAnswers' rows.
func mcpCatalogLocalError(name string, answer mcpCatalogLocalAnswer) *jsonrpc.Error {
	data := McpCatalogAnswerData{Answer: answer.availability, Tool: name}
	if answer.availability == McpAvailabilityHosted {
		data.Address = McpCatalogHostedUrl
	}
	encoded, _ := json.Marshal(&data)
	return &jsonrpc.Error{Code: McpCatalogAnswerCode, Message: answer.message, Data: encoded}
}

// The rows this file serves.
var mcpCatalogLocalServed = map[string]func(self *McpServer, ctx context.Context, request *gomcp.CallToolRequest) (any, error){
	"providerLocations": (*McpServer).providerLocations,
	"disclosure_ack":    (*McpServer).disclosureText,
}

// The arguments of request, refusing one that into doesn't name.
func mcpCatalogArguments(request *gomcp.CallToolRequest, into any) error {
	if len(request.Params.Arguments) == 0 {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(request.Params.Arguments))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return mcpArgumentsRefused(sidecar.ToolArgumentsIssue(err, into))
	}
	return nil
}

func (self *McpServer) providerLocations(ctx context.Context, request *gomcp.CallToolRequest) (any, error) {
	arguments := struct {
		Query string `json:"query"`
	}{}
	if err := mcpCatalogArguments(request, &arguments); err != nil {
		return nil, err
	}
	network, err := self.catalogNetwork(request, "")
	if err != nil {
		return nil, err
	}
	places, ok := network.(interface {
		ProviderLocations(ctx context.Context, query string) ([]*sidecar.ProviderLocation, error)
	})
	if !ok {
		return nil, errMcpProviderLocations
	}
	locations, err := places.ProviderLocations(ctx, arguments.Query)
	if err != nil {
		return nil, errMcpProviderLocations
	}
	return map[string]any{"locations": locations}, nil
}

type mcpDisclosureTextOut struct {
	Id      string   `json:"id"`
	Version uint32   `json:"version"`
	Summary string   `json:"summary"`
	Exposed []string `json:"exposed"`
	Private []string `json:"private"`
	// Whether the person's acknowledgment covers a use now.
	Acknowledged bool `json:"acknowledged"`
	// What the person does to acknowledge it: no tool does it for them.
	Person string `json:"person"`
}

func (self *McpServer) disclosureText(ctx context.Context, request *gomcp.CallToolRequest) (any, error) {
	arguments := struct {
		Network    string `json:"network"`
		Disclosure string `json:"disclosure"`
	}{}
	if err := mcpCatalogArguments(request, &arguments); err != nil {
		return nil, err
	}
	if arguments.Disclosure == "" {
		return nil, mcpArgumentsRefused(`"disclosure" is a disclosure's id.`)
	}
	network, err := self.catalogNetwork(request, arguments.Network)
	if err != nil {
		return nil, err
	}
	held, ok := network.(interface {
		ComputeDisclosures(ctx context.Context, locale string) (*sidecar.ComputeDisclosureList, error)
	})
	if !ok {
		return nil, errMcpDisclosures
	}
	list, err := held.ComputeDisclosures(ctx, "en")
	if err != nil {
		return nil, errMcpDisclosures
	}
	for _, view := range list.Disclosures {
		if view.Id == arguments.Disclosure {
			return &mcpDisclosureTextOut{Id: view.Id, Version: view.Version, Summary: view.Summary, Exposed: view.Exposed, Private: view.Private,
				Acknowledged: view.Covered,
				Person:       "Nothing was acknowledged. Only the person does that, on their device: in the URnetwork app, or with ur disclosures ack " + view.Id + " in their own terminal."}, nil
		}
	}
	return nil, errMcpDisclosureUnknown
}

// The network that a call of this file's rows is about: the session's, and for an outside assistant its own alone.
func (self *McpServer) catalogNetwork(request *gomcp.CallToolRequest, name string) (McpNetwork, error) {
	session := self.sessionOf(request.Session)
	if session == nil {
		return nil, errMcpNoCall
	}
	_, network, err := self.sessionNetwork(session, name)
	return network, err
}

// What a served row of this file answers: its text for a harness that reads only text, and the same as data.
func mcpCatalogResult(out any, err error) (*gomcp.CallToolResult, error) {
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, errMcpAnswerFailed
	}
	return &gomcp.CallToolResult{Content: []gomcp.Content{&gomcp.TextContent{Text: string(encoded)}}, StructuredContent: json.RawMessage(encoded)}, nil
}

// disclosure_ack's arguments here: what the row's twin on an agent-only network's enclave takes besides, it has no use for.
func mcpCatalogDisclosureInput() *jsonschema.Schema {
	return mcpCatalogObject(map[string]*jsonschema.Schema{
		"disclosure": mcpCatalogString("the disclosure's id, as disclosure_required named it, e.g. enclave:cathedral"),
	}, "disclosure")
}
