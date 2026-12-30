//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The share page's views (DESIGN-COMPUTE §29.11; PROG-M13-16's ProgramSharePage): what /<id> shows anyone with the
// link, and what /<id>/graph shows a signed-in visitor, from a frozen archive bound to its share record
// (readProgramShareFrozenPreview). The page is the sidecar's own (html_page.go), with its own style and script from
// programpage/, which the share host serves under the share's own path (programPageAssets), since the page's CSP
// admits 'self' alone. Every name, role, model, description and goal is the person's or an import's text: the page
// holds it escaped, as text and never as a link or an attribute that loads anything. The graph's data goes to the
// script as JSON in a data element, whose encoder leaves no <, > or & in it, so no text there can end the element; the
// script draws it with text nodes alone. The look is plain and the UI developer's to set (DESIGN-UI's shared program's page,
// QD-1481).

package sidecar

import (
	_ "embed"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

//go:embed programpage/share.css
var programSharePageCss string

//go:embed programpage/share.js
var programSharePageJs string

//go:embed programpage/declared_steps.css
var programShareDeclaredStepsCss string

//go:embed programpage/declared_steps.js
var programShareDeclaredStepsJs string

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
	Steps htmlMarkup
}

// The whole of /<id>.
func programSharePublicPage(view *programSharePublicView) string {
	page := &htmlPage{}
	page.programShareHead(view)
	page.markup("</head>\n<body class=\"program-share\">\n<main class=\"program-share__main\">\n")
	page.programShareSummary(view)
	page.markup(`<p class="program-share__sign-in"><a href="`)
	page.programSharePath(view, "/graph")
	page.markup(`">Sign in with URnetwork</a> to see `)
	if view.Import != nil {
		page.markup("where it comes from")
	} else {
		page.markup("how its agents work together")
	}
	page.markup(" and to import it.</p>\n")
	if view.MembersOnly {
		page.markup(`<p class="program-share__members">Members only. The account must belong to `)
		if view.NetworkName == "" {
			page.markup("the network that shared this")
		} else {
			page.textIn("<bdi>", view.NetworkName, "</bdi>")
		}
		page.markup(".</p>\n")
	}
	page.markup(programShareSees)
	page.markup("</main>\n</body>\n</html>\n")
	return page.String()
}

// The whole of /<id>/graph.
func programShareGraphPage(view *programShareGraphView) (string, error) {
	page := &htmlPage{}
	page.programShareHead(&view.programSharePublicView)
	if view.Import == nil {
		page.markup(`<link rel="stylesheet" href="`)
		page.programSharePath(&view.programSharePublicView, "/declared_steps.css")
		page.markup("\">\n<script src=\"")
		page.programSharePath(&view.programSharePublicView, "/share.js")
		page.markup("\" defer></script>\n<script src=\"")
		page.programSharePath(&view.programSharePublicView, "/declared_steps.js")
		page.markup("\" defer></script>\n")
	}
	page.markup("</head>\n<body class=\"program-share\">\n<main class=\"program-share__main\">\n")
	page.programShareSummary(&view.programSharePublicView)
	if view.Import != nil {
		page.programShareSource(view.Import)
	} else {
		if err := page.programShareAgents(&view.Graph); err != nil {
			return "", err
		}
		page.markup(view.Steps)
	}
	page.markup("<p class=\"program-share__actions\">\n  <a class=\"program-share__import\" href=\"")
	page.programSharePath(&view.programSharePublicView, "/program.agentx")
	page.markup("\">Import</a>\n  <a class=\"program-share__download\" href=\"")
	page.programSharePath(&view.programSharePublicView, "/program.agentx?download=1")
	page.markup("\" download>Download</a>\n</p>\n")
	page.markup(programShareSees)
	page.markup("</main>\n</body>\n</html>\n")
	return page.String(), nil
}

// What both pages say of what URnetwork learns from a visit.
const programShareSees = htmlMarkup(`<p class="program-share__sees">URnetwork carries this site encrypted and never sees this page or the program. It does see your network address, when you connect, how much data passes and which account signs in.</p>
`)

// A path of the share's own, for a quoted attribute; rest is this program's.
func (self *htmlPage) programSharePath(view *programSharePublicView, rest htmlMarkup) {
	self.markup("/")
	self.text(url.PathEscape(view.Id))
	self.markup(rest)
}

// The start of both pages, up to what only one of them has in its head.
func (self *htmlPage) programShareHead(view *programSharePublicView) {
	self.markup(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>`)
	self.text(view.Name)
	self.markup("</title>\n<link rel=\"stylesheet\" href=\"")
	self.programSharePath(view, "/share.css")
	self.markup("\">\n")
}

// The name, the description and the facts that anyone with the link may see.
func (self *htmlPage) programShareSummary(view *programSharePublicView) {
	self.markup(`<h1 class="program-share__name"><bdi>`)
	self.text(view.Name)
	self.markup("</bdi></h1>\n")
	self.textIn(`<p class="program-share__description"><bdi>`, view.Description, "</bdi></p>\n")
	self.markup("<dl class=\"program-share__facts\">\n")
	if view.Import == nil {
		self.textIn("  <dt>Agents</dt><dd>", strconv.Itoa(view.AgentCount), "</dd>\n")
	}
	if view.SharedAt != "" {
		self.textIn(`  <dt>Shared</dt><dd><time datetime="`, view.SharedAt, `">`)
		self.textIn("", view.SharedAt, "</time></dd>\n")
	}
	self.textIn("  <dt>Shared from</dt><dd><bdi>", view.NetworkName, "</bdi></dd>\n")
	self.markup("</dl>\n")
}

// Where a shared import comes from.
func (self *htmlPage) programShareSource(source *programShareImportView) {
	self.markup(`<section class="program-share-import" aria-labelledby="program-share-import-heading">
  <h2 id="program-share-import-heading">Where it comes from</h2>
  <dl class="program-share__facts">
    <dt>Source</dt><dd><bdi>`)
	self.text(source.Source)
	self.markup("</bdi></dd>\n    <dt>Commit</dt><dd><code>")
	self.text(source.Commit)
	self.markup(`</code></dd>
  </dl>
  <p>Your app gets this commit and checks its files before it shows them. If they don’t match, the import stops.</p>
</section>
`)
}

// The agents: the data that the page's script draws, and the same as lists for whoever sees no drawing.
func (self *htmlPage) programShareAgents(graph *programShareGraph) error {
	// the encoder writes <, > and & as \u escapes, so the element ends only at its own end tag
	data, err := json.Marshal(graph)
	if err != nil {
		return err
	}
	self.markup(`<section class="program-share-graph" aria-labelledby="program-share-graph-heading">
  <h2 id="program-share-graph-heading">Agents</h2>
  <script type="application/json" id="program-share-graph-data">`)
	self.markup(htmlMarkup(data))
	self.markup(`</script>
  <div class="program-share-graph__drawing" aria-hidden="true"></div>
  <ol class="program-share-graph__agents">
`)
	for _, agent := range graph.Agents {
		if agent.Entry {
			self.markup(`    <li class="program-share-graph__agent program-share-graph__agent--entry">`)
		} else {
			self.markup(`    <li class="program-share-graph__agent">`)
		}
		self.markup(`<bdi class="program-share-graph__agent-name">`)
		self.text(agent.Name)
		self.markup("</bdi>")
		self.textIn(` <span class="program-share-graph__agent-role"><bdi>`, agent.Role, "</bdi></span>")
		self.textIn(` <span class="program-share-graph__agent-model"><bdi>`, agent.Model, "</bdi></span>")
		self.markup("</li>\n")
	}
	self.markup("  </ol>\n")
	if len(graph.Edges) != 0 {
		self.markup("  <ul class=\"program-share-graph__edges\">\n")
		for _, edge := range graph.Edges {
			self.markup(`    <li class="program-share-graph__edge"><bdi>`)
			self.text(edge.From)
			self.markup("</bdi> ")
			self.text(edge.Kind)
			self.markup(" <bdi>")
			self.text(edge.To)
			self.markup("</bdi>")
			if edge.Seen != 0 {
				self.markup(` <span class="program-share-graph__seen">(`)
				self.text(strconv.FormatUint(edge.Seen, 10))
				self.markup(" times)</span>")
			}
			self.markup("</li>\n")
		}
		self.markup("  </ul>\n")
	}
	self.markup("</section>\n")
	return nil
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
		// the renderer escaped every text it wrote
		Steps: htmlMarkup(steps.String()),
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
