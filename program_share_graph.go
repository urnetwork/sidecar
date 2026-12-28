//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The share page's views (DESIGN-COMPUTE §29.11; PROG-M13-16's ProgramSharePage): what /<id> shows anyone with the
// link, and what /<id>/graph shows a signed-in visitor, from a frozen archive bound to its share record
// (readProgramShareFrozenPreview). The page is the sidecar's own, written here (programPageMarkup) with its style and
// script embedded from programpage/, which the share host serves under the share's own path (programPageAssets), since
// the page's CSP admits 'self' alone. Every name, role, model, description and goal is the person's or an import's
// text: it is escaped, written as text and never as a link or an attribute that loads anything. The graph's data goes
// to the script as JSON in a data element, in which encoding/json writes <, > and & as \u escapes, so that no text
// ends the element; the script draws it with text nodes alone. The look is plain and the UI developer's to set (DESIGN-UI's shared program's page,
// QD-1481).

package sidecar

import (
	_ "embed"
	"encoding/json"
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
	// The declared steps' markup as program_share_page.go's renderer writes it, its texts escaped, "" for a program that
	// declares none.
	StepsMarkup string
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
		StepsMarkup:            steps.String(),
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

// The page that anyone with the link sees.
func renderProgramSharePublic(view *programSharePublicView) string {
	var markup programPageMarkup
	markup.putShareHead(view)
	markup.put("</head>\n<body class=\"program-share\">\n<main class=\"program-share__main\">\n")
	markup.putShareSummary(view)
	shows := "how its agents work together"
	if view.Import != nil {
		shows = "where it comes from"
	}
	markup.put("<p class=\"program-share__sign-in\"><a href=\"/%s/graph\">Sign in with URnetwork</a> to see %s and to import it.</p>\n", view.Id, shows)
	if view.MembersOnly {
		markup.put("<p class=\"program-share__members\">Members only. The account must belong to ")
		if view.NetworkName != "" {
			markup.put("<bdi>%s</bdi>", view.NetworkName)
		} else {
			markup.put("the network that shared this")
		}
		markup.put(".</p>\n")
	}
	markup.putShareEnd()
	return markup.String()
}

// The page that a signed-in visitor sees.
func renderProgramShareGraph(view *programShareGraphView) (string, error) {
	var markup programPageMarkup
	markup.putShareHead(&view.programSharePublicView)
	if view.Import == nil {
		markup.put(`<link rel="stylesheet" href="/%s/declared_steps.css">
<script src="/%s/share.js" defer></script>
<script src="/%s/declared_steps.js" defer></script>
`, view.Id, view.Id, view.Id)
	}
	markup.put("</head>\n<body class=\"program-share\">\n<main class=\"program-share__main\">\n")
	markup.putShareSummary(&view.programSharePublicView)
	if view.Import != nil {
		markup.put(`<section class="program-share-import" aria-labelledby="program-share-import-heading">
  <h2 id="program-share-import-heading">Where it comes from</h2>
  <dl class="program-share__facts">
    <dt>Source</dt><dd><bdi>%s</bdi></dd>
    <dt>Commit</dt><dd><code>%s</code></dd>
  </dl>
  <p>Your app gets this commit and checks its files before it shows them. If they don’t match, the import stops.</p>
</section>
`, view.Import.Source, view.Import.Commit)
	} else {
		if err := markup.putShareGraph(&view.Graph); err != nil {
			return "", err
		}
		markup.WriteString(view.StepsMarkup)
	}
	markup.put(`<p class="program-share__actions">
  <a class="program-share__import" href="/%s/program.agentx">Import</a>
  <a class="program-share__download" href="/%s/program.agentx?download=1" download>Download</a>
</p>
`, view.Id, view.Id)
	markup.putShareEnd()
	return markup.String(), nil
}

// What each of the two pages starts with, its head still open.
func (self *programPageMarkup) putShareHead(view *programSharePublicView) {
	self.put(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>%s</title>
<link rel="stylesheet" href="/%s/share.css">
`, view.Name, view.Id)
}

// The name, the description and the facts that both pages show.
func (self *programPageMarkup) putShareSummary(view *programSharePublicView) {
	self.put("<h1 class=\"program-share__name\"><bdi>%s</bdi></h1>\n", view.Name)
	if view.Description != "" {
		self.put("<p class=\"program-share__description\"><bdi>%s</bdi></p>\n", view.Description)
	}
	self.put("<dl class=\"program-share__facts\">\n")
	if view.Import == nil {
		self.put("  <dt>Agents</dt><dd>%s</dd>\n", strconv.Itoa(view.AgentCount))
	}
	if view.SharedAt != "" {
		self.put("  <dt>Shared</dt><dd><time datetime=\"%s\">%s</time></dd>\n", view.SharedAt, view.SharedAt)
	}
	if view.NetworkName != "" {
		self.put("  <dt>Shared from</dt><dd><bdi>%s</bdi></dd>\n", view.NetworkName)
	}
	self.put("</dl>\n")
}

// The graph: its data for the script, and its agents and edges as lists.
func (self *programPageMarkup) putShareGraph(graph *programShareGraph) error {
	data, err := json.Marshal(graph)
	if err != nil {
		return err
	}
	self.put(`<section class="program-share-graph" aria-labelledby="program-share-graph-heading">
  <h2 id="program-share-graph-heading">Agents</h2>
  <script type="application/json" id="program-share-graph-data">`)
	// a script element's text has no escapes of markup's: json.Marshal left no < in it
	self.Write(data)
	self.put(`</script>
  <div class="program-share-graph__drawing" aria-hidden="true"></div>
  <ol class="program-share-graph__agents">
`)
	for _, agent := range graph.Agents {
		class := "program-share-graph__agent"
		if agent.Entry {
			class += " program-share-graph__agent--entry"
		}
		self.put("    <li class=\"%s\">\n      <bdi class=\"program-share-graph__agent-name\">%s</bdi>\n", class, agent.Name)
		if agent.Role != "" {
			self.put("      <span class=\"program-share-graph__agent-role\"><bdi>%s</bdi></span>\n", agent.Role)
		}
		if agent.Model != "" {
			self.put("      <span class=\"program-share-graph__agent-model\"><bdi>%s</bdi></span>\n", agent.Model)
		}
		self.put("    </li>\n")
	}
	self.put("  </ol>\n")
	if len(graph.Edges) != 0 {
		self.put("  <ul class=\"program-share-graph__edges\">\n")
		for _, edge := range graph.Edges {
			self.put("    <li class=\"program-share-graph__edge\"><bdi>%s</bdi> %s <bdi>%s</bdi>", edge.From, edge.Kind, edge.To)
			if edge.Seen != 0 {
				self.put(" <span class=\"program-share-graph__seen\">(%s times)</span>", strconv.FormatUint(edge.Seen, 10))
			}
			self.put("</li>\n")
		}
		self.put("  </ul>\n")
	}
	self.put("</section>\n")
	return nil
}

// What URnetwork sees of a share, and the end of each of the two pages.
func (self *programPageMarkup) putShareEnd() {
	self.put(`<p class="program-share__sees">URnetwork carries this site encrypted and never sees this page or the program. It does see your network address, when you connect, how much data passes and which account signs in.</p>
</main>
</body>
</html>
`)
}
