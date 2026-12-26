//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The share page's views (DESIGN-COMPUTE §29.11; PROG-M13-16's ProgramSharePage): what /<id> shows anyone with the
// link, and what /<id>/graph shows a signed-in visitor, from a frozen archive bound to its share record
// (readProgramShareFrozenPreview). The page is the sidecar's own, an html/template embedded from programpage/ with its
// own style and script, which the share host serves under the share's own path (programPageAssets), since the page's
// CSP admits 'self' alone. Every name, role, model, description and goal is the person's or an import's text: the
// template escapes it, writes it as text and never as a link or an attribute that loads anything. The graph's data
// goes to the script as JSON in a data element, which the template escapes for its script context; the script draws
// it with text nodes alone. The look is plain and the UI developer's to set (DESIGN-UI's shared program's page,
// QD-1481).

package sidecar

import (
	_ "embed"
	"html/template"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

//go:embed programpage/share.html
var programSharePageHtml string

//go:embed programpage/share.css
var programSharePageCss string

//go:embed programpage/share.js
var programSharePageJs string

//go:embed programpage/declared_steps.css
var programShareDeclaredStepsCss string

//go:embed programpage/declared_steps.js
var programShareDeclaredStepsJs string

var programSharePageTemplate = template.Must(template.New("program-share-page").Parse(programSharePageHtml))

// One of the page's own files.
type programPageAsset struct {
	mediaType string
	content   string
}

// The page's own files by the name they are served at under /<id>/.
var programPageAssets = map[string]programPageAsset{
	"share.css":          {mediaType: "text/css; charset=utf-8", content: programSharePageCss},
	"share.js":           {mediaType: "text/javascript; charset=utf-8", content: programSharePageJs},
	"declared_steps.css": {mediaType: "text/css; charset=utf-8", content: programShareDeclaredStepsCss},
	"declared_steps.js":  {mediaType: "text/javascript; charset=utf-8", content: programShareDeclaredStepsJs},
}

// What /<id> shows (§29.11): the name, the description, the agent count, when it was shared, the sharing network's
// name, who may sign in, and Sign in with URnetwork.
type programSharePublicView struct {
	// The share id as the link writes it, for the page's own paths.
	Id          string
	Name        string
	Description string
	// 0 for a shared import, whose agents are the source's.
	AgentCount int
	// The share's creation day, UTC, as YYYY-MM-DD; "" where the record holds none.
	SharedAt    string
	NetworkName string
	// Only the sharing network's members may sign in here.
	MembersOnly bool
	// The skill or program that a shared import names, nil for the person's own.
	Import *programShareImportView
}

// What a shared import names: the receiver's app fetches this commit and checks its files before it shows them (§43.5).
type programShareImportView struct {
	Source string
	Commit string
}

// One agent of the graph: a node with its name, role and model.
type programShareGraphAgent struct {
	Name  string `json:"name"`
	Role  string `json:"role"`
	Model string `json:"model"`
	Entry bool   `json:"entry"`
	// Its column, left to right: the entry agent's 0, each other the fewest edges from it, one the entry agent never
	// reaches after every reached one.
	Column int `json:"column"`
}

// One edge of the graph: a launch or a message thread.
type programShareGraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	// ProgramEdgeLaunches or ProgramEdgeMessages, as the program's definition checked it.
	Kind string `json:"kind"`
	// How often the share's sessions saw it, where the share carries history; 0 for none or no history.
	Seen uint64 `json:"seen,omitempty"`
}

// The graph as the page's script draws it.
type programShareGraph struct {
	Agents []programShareGraphAgent `json:"agents"`
	Edges  []programShareGraphEdge  `json:"edges"`
}

// What /<id>/graph shows a signed-in visitor: the public part, the graph, the declared steps, Import and Download. A
// shared import has its source and commit in place of the graph and the steps.
type programShareGraphView struct {
	programSharePublicView
	Graph   programShareGraph
	History bool
	// The declared steps as program_share_page.go's renderer writes them, "" for a program that declares none.
	Steps template.HTML
}

// The public view of share's bound preview, under the audience that its host signs in.
func programSharePublicViewOf(share *programShareServed, audience protocol.AclAudience, preview *agentxWorkPreview, networkName string) *programSharePublicView {
	view := &programSharePublicView{
		Id:          share.id,
		Description: share.body.GetDescription(),
		NetworkName: networkName,
		MembersOnly: audience != protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS,
	}
	if reference := preview.archive.reference; reference != nil {
		view.Name = reference.Name
		view.Import = &programShareImportView{Source: reference.Fields.GetSource(), Commit: reference.Fields.GetCommit()}
	} else {
		view.Name = preview.archive.definition.Name
		view.AgentCount = len(preview.archive.definition.Agents)
	}
	if created := share.body.GetCreatedMillis(); created > 0 {
		view.SharedAt = time.UnixMilli(created).UTC().Format(time.DateOnly)
	}
	return view
}

// The graph view of share's bound preview, its declared steps rendered by the one renderer.
func programShareGraphViewOf(share *programShareServed, audience protocol.AclAudience, preview *agentxWorkPreview, networkName string, settings *ProgramSettings) (*programShareGraphView, error) {
	if preview.archive.reference != nil {
		return &programShareGraphView{programSharePublicView: *programSharePublicViewOf(share, audience, preview, networkName)}, nil
	}
	var steps strings.Builder
	if err := renderProgramShareDeclaredStepsOf(&steps, preview, settings); err != nil {
		return nil, err
	}
	history := share.body.GetHistory()
	return &programShareGraphView{
		programSharePublicView: *programSharePublicViewOf(share, audience, preview, networkName),
		Graph:                  programShareGraphOf(preview.archive, history),
		History:                history,
		// the renderer's own template escaped every text it wrote
		Steps: template.HTML(steps.String()),
	}, nil
}

// archive's graph: its agents ordered by column from the entry agent, then by name, and its edges in the archive's
// order, each with its seen count where the share carries history.
func programShareGraphOf(archive *agentxArchive, history bool) programShareGraph {
	definition := archive.definition
	columns := map[string]int{definition.Entry: 0}
	frontier := []string{definition.Entry}
	for len(frontier) != 0 {
		next := []string{}
		for _, from := range frontier {
			for _, edge := range definition.Edges {
				if edge.From != from {
					continue
				}
				if _, ok := columns[edge.To]; !ok {
					columns[edge.To] = columns[from] + 1
					next = append(next, edge.To)
				}
			}
		}
		frontier = next
	}
	unreached := 0
	for _, column := range columns {
		unreached = max(unreached, column+1)
	}
	graph := programShareGraph{Agents: []programShareGraphAgent{}, Edges: []programShareGraphEdge{}}
	for _, agent := range definition.Agents {
		column, ok := columns[agent.Spec.Name]
		if !ok {
			column = unreached
		}
		graph.Agents = append(graph.Agents, programShareGraphAgent{
			Name: agent.Spec.Name, Role: agent.Role, Model: agent.Spec.Model,
			Entry: agent.Spec.Name == definition.Entry, Column: column,
		})
	}
	slices.SortStableFunc(graph.Agents, func(a programShareGraphAgent, b programShareGraphAgent) int {
		if a.Column != b.Column {
			return a.Column - b.Column
		}
		return strings.Compare(a.Name, b.Name)
	})
	for _, edge := range archive.graph.edges {
		shown := programShareGraphEdge{From: edge.From, To: edge.To, Kind: edge.Kind}
		if history {
			shown.Seen = edge.Seen
		}
		graph.Edges = append(graph.Edges, shown)
	}
	return graph
}
