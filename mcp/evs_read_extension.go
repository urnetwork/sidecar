//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// An optional, per-connection agreement for the EVS read envelope. With no
// agreed extension identifier the daemon installs no negotiation middleware.
package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// Only both fields together select this unit and its required nullable shape.
// Settings are never retained from the requesting peer.
const mcpEvsReadUnit = "accepted-relay-http-request-response-with-framing-retries-and-key-lookups"

type mcpEvsReadRegistration struct {
	tool      *gomcp.Tool
	resource  bool
	started   bool
	extension *mcpEvsReadExtension
}

type mcpEvsReadExtension struct {
	server             *McpServer
	name               string
	legacy, compatible *gomcp.Tool
	profile            *mcpEvsReadResponses
}

type mcpEvsReadProfileKey struct{}

// EnableEvsReadExtension allows new sessions to negotiate nullable EVS relay
// counts. Install the built-in catalog and resources first. Call once, before
// the first ServerFor or Serve, with a vendor-prefix/extension-name agreed
// with the reader. The default is disabled. A reader must check the server's
// matching settings and schema before interpreting a count in the new unit.
func (self *McpServer) EnableEvsReadExtension(name string) error {
	return self.enableEvsReadExtension(name, &mcpEvsReadResponses{})
}

func (self *McpServer) enableEvsReadExtension(name string, profile *mcpEvsReadResponses) error {
	if err := validateMcpEvsReadExtensionName(name); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	reg := &self.evsRead
	if reg.started || reg.extension != nil {
		return errors.New("mcp: EVS read extension configuration is closed")
	}
	if reg.tool == nil || !reg.resource || profile == nil {
		return errors.New("mcp: install both EVS read registrations first")
	}
	schema, ok := reg.tool.OutputSchema.(*jsonschema.Schema)
	if !ok || schema == nil || schema.Properties["data"] == nil {
		return errors.New("mcp: missing EVS read envelope schema")
	}
	// The static definition and the data schema are shared by all sessions.
	// Only the compatible definition gets a new envelope.
	tool := *reg.tool
	tool.OutputSchema = mcpEnvelopeSchema(schema.Properties["data"], true, false)
	snapshot := *profile
	self.evsRead.extension = &mcpEvsReadExtension{
		server: self, name: name, legacy: reg.tool, compatible: &tool, profile: &snapshot,
	}
	return nil
}

func validateMcpEvsReadExtensionName(name string) error {
	vendor, label, _ := strings.Cut(name, "/")
	if vendor == "" || label == "" || strings.Contains(label, "/") || !utf8.ValidString(name) ||
		strings.IndexFunc(name, unicode.IsSpace) >= 0 || strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return errors.New("mcp: expected a vendor-prefix/extension-name")
	}
	return nil
}

// NewMcpEvsReadOfferCheck recognizes the same exact handshake settings as
// EnableEvsReadExtension. A relay uses the offer alone to prevent a hidden
// renegotiation, even when the first daemon declines it. A match is never
// evidence of server acceptance or permission to use the new measurement.
func NewMcpEvsReadOfferCheck(name string) (func(method string, params json.RawMessage) bool, error) {
	if err := validateMcpEvsReadExtensionName(name); err != nil {
		return nil, err
	}
	extension := &mcpEvsReadExtension{name: name}
	return func(method string, params json.RawMessage) bool {
		_, offers := mcpEvsReadHandshake(method, params)
		return extension.offered(offers)
	}, nil
}

// The handshake's own protocol version and client extensions.
func mcpEvsReadHandshake(method string, params json.RawMessage) (string, map[string]any) {
	switch method {
	case "initialize":
		var init gomcp.InitializeParams
		if json.Unmarshal(params, &init) == nil && init.Capabilities != nil {
			return init.ProtocolVersion, init.Capabilities.Extensions
		}
	case "server/discover":
		var discover gomcp.DiscoverParams
		if json.Unmarshal(params, &discover) == nil {
			return mcpEvsReadMeta(discover.Meta)
		}
	}
	return "", nil
}

// A check of a successful handshake result against the offered identifier
// and terms. Returns nil without an exact client offer.
// A relay uses this only to end unsafe replays when it reached a daemon that
// someone else started. The reader still needs to validate the schema.
func NewMcpEvsReadAckCheck(method string, params json.RawMessage) func(json.RawMessage) bool {
	version, offers := mcpEvsReadHandshake(method, params)
	var names []string
	for name, settings := range offers {
		if mcpEvsReadTerms(settings) && validateMcpEvsReadExtensionName(name) == nil {
			names = append(names, name)
		}
	}
	if len(names) == 0 || method == "server/discover" && version == "" {
		return nil
	}
	return func(result json.RawMessage) bool {
		var caps *gomcp.ServerCapabilities
		if method == "initialize" {
			var reply gomcp.InitializeResult
			if json.Unmarshal(result, &reply) != nil || reply.ProtocolVersion == "" {
				return false
			}
			caps = reply.Capabilities
		} else {
			var reply gomcp.DiscoverResult
			if json.Unmarshal(result, &reply) != nil || !slices.Contains(reply.SupportedVersions, version) {
				return false
			}
			caps = reply.Capabilities
		}
		if caps != nil {
			for _, name := range names {
				if mcpEvsReadTerms(caps.Extensions[name]) {
					return true
				}
			}
		}
		return false
	}
}

type mcpEvsReadChoice struct {
	enabled bool
	// Empty for initialize. Discovery clients repeat the exact offer on
	// relevant requests, including the version used for discovery.
	discoveredVersion string
}

type mcpEvsReadAgreement struct {
	pending, bound bool
	choice         mcpEvsReadChoice
}

func (self *mcpEvsReadExtension) offered(extensions map[string]any) bool {
	return mcpEvsReadTerms(extensions[self.name])
}

// Whether this extension specifies both terms and no others.
func mcpEvsReadTerms(settings any) bool {
	fields, _ := settings.(map[string]any)
	unit, _ := fields["unit"].(string)
	nullable, _ := fields["requiredNullable"].(bool)
	return len(fields) == 2 && nullable && unit == mcpEvsReadUnit
}

// Read this request alone. The SDK's ClientCapabilities accessor can fall
// back to the last discovery and silently hide a missing offer.
func (self *mcpEvsReadExtension) current(req gomcp.Request) (string, bool) {
	if !gomcp.HasParams(req) {
		return "", false
	}
	return self.fromMeta(req.GetParams().GetMeta())
}

func (self *mcpEvsReadExtension) fromMeta(meta gomcp.Meta) (string, bool) {
	version, extensions := mcpEvsReadMeta(meta)
	return version, self.offered(extensions)
}

// Discovery and subsequent direct requests carry capabilities in metadata.
func mcpEvsReadMeta(meta gomcp.Meta) (string, map[string]any) {
	version, _ := meta[gomcp.MetaKeyProtocolVersion].(string)
	caps, _ := meta[gomcp.MetaKeyClientCapabilities].(map[string]any)
	extensions, _ := caps["extensions"].(map[string]any)
	return version, extensions
}

func errMcpEvsReadAgreement() error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "inconsistent read agreement"}
}

// Reserve the exchange without holding the session lock over SDK work. A
// concurrent request cannot observe the proposed profile or silently choose
// legacy while negotiation is pending. A failed exchange binds nothing.
func (self *mcpEvsReadExtension) exchange(ctx context.Context, session *McpSession, method string, req gomcp.Request, next gomcp.MethodHandler) (gomcp.Result, error) {
	var choice mcpEvsReadChoice
	if method == "initialize" {
		init, _ := req.GetParams().(*gomcp.InitializeParams)
		choice.enabled = init != nil && init.Capabilities != nil && self.offered(init.Capabilities.Extensions)
	} else if version, offered := self.current(req); offered {
		if version == "" {
			return nil, errMcpEvsReadAgreement()
		}
		choice = mcpEvsReadChoice{enabled: true, discoveredVersion: version}
	}
	session.stateLock.Lock()
	state := &session.evsRead
	if state.pending || state.bound && state.choice != choice {
		session.stateLock.Unlock()
		return nil, errMcpEvsReadAgreement()
	}
	state.pending = true
	session.stateLock.Unlock()
	accepted := false
	defer func() {
		session.stateLock.Lock()
		defer session.stateLock.Unlock()
		state.pending = false
		if accepted {
			state.bound, state.choice = true, choice
		}
	}()
	answer, err := next(ctx, method, req)
	if err != nil {
		return nil, err
	}
	if choice.enabled {
		// The pinned SDK returns a new capability set for each exchange.
		var caps *gomcp.ServerCapabilities
		switch out := answer.(type) {
		case *gomcp.InitializeResult:
			caps = out.Capabilities
		case *gomcp.DiscoverResult:
			if !slices.Contains(out.SupportedVersions, choice.discoveredVersion) {
				return nil, errMcpEvsReadAgreement()
			}
			caps = out.Capabilities
			out.Cacheable = gomcp.Cacheable{CacheScope: "private"}
		}
		if caps == nil {
			return nil, errMcpEvsReadAgreement()
		}
		caps.AddExtension(self.name, map[string]any{"unit": mcpEvsReadUnit, "requiredNullable": true})
	}
	accepted = true
	return answer, nil
}

func (self *McpSession) evsReadChoice() (mcpEvsReadChoice, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.evsRead.pending {
		return mcpEvsReadChoice{}, false
	}
	// A first direct list or read permanently selects the legacy profile.
	self.evsRead.bound = true
	return self.evsRead.choice, true
}

// The same middleware selects the schema and both read handlers. Every
// accepted request still passes through the normal session and access checks.
func (self *mcpEvsReadExtension) middleware(next gomcp.MethodHandler) gomcp.MethodHandler {
	return func(ctx context.Context, method string, req gomcp.Request) (gomcp.Result, error) {
		switch method {
		case "initialize", "server/discover", "tools/list":
		case mcpMethodToolsCall:
			tool, _ := req.GetParams().(*gomcp.CallToolParamsRaw)
			if tool == nil || tool.Name != "evs_read" {
				return next(ctx, method, req)
			}
		case mcpMethodResourcesRead:
			resource, _ := req.GetParams().(*gomcp.ReadResourceParams)
			if resource == nil || !strings.HasPrefix(resource.URI, mcpEvsUriPrefix) {
				return next(ctx, method, req)
			}
		default:
			return next(ctx, method, req)
		}
		serverSession, _ := req.GetSession().(*gomcp.ServerSession)
		session := self.server.sessionOf(serverSession)
		if session == nil {
			return next(ctx, method, req)
		}
		if method == "initialize" || method == "server/discover" {
			return self.exchange(ctx, session, method, req, next)
		}
		choice, ready := session.evsReadChoice()
		version, offered := self.current(req)
		if !ready || !choice.enabled && offered {
			return nil, errMcpEvsReadAgreement()
		}
		if !choice.enabled {
			return next(ctx, method, req)
		}
		if version != choice.discoveredVersion || offered != (choice.discoveredVersion != "") {
			return nil, errMcpEvsReadAgreement()
		}
		ctx = context.WithValue(ctx, mcpEvsReadProfileKey{}, self.profile)
		answer, err := next(ctx, method, req)
		if err != nil {
			return nil, err
		}
		switch out := answer.(type) {
		case *gomcp.ListToolsResult:
			for i, tool := range out.Tools {
				if tool == self.legacy {
					out.Tools = slices.Clone(out.Tools)
					out.Tools[i] = self.compatible
					break
				}
			}
			out.Cacheable = gomcp.Cacheable{CacheScope: "private"}
		case *gomcp.ReadResourceResult:
			out.Cacheable = gomcp.Cacheable{CacheScope: "private"}
		}
		return answer, nil
	}
}
