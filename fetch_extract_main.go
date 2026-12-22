//go:build !ios_extension && !sidecar_http

// The extractor's main text (fetch_extract.go's html row; DESIGN-COMPUTE §22.3's text, "as Mozilla's Readability scores
// a page"): which of the page's elements hold its main content. Unlikely elements go first, by tag (nav, aside, footer,
// forms), by role, and by class and id (navigation, ads, cookie and consent banners, comments, sharing, related links),
// unless their class or id also says content; then each paragraph scores by its length and commas, its parent taking
// the score and its grandparent half, each candidate weighted by its tag and by its class and id, and scaled down by
// its link density; the best candidate stands, with the siblings that score near it or read as paragraphs, in page
// order. A page where no candidate holds CandidateMinChars of text gives its body's whole readable text.

package sidecar

import (
	"regexp"
	"strings"
	"sync"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Readability's class and id patterns: magic strings of the scorer, not tunables. Compiled at the first page read, since
// every process links this file and few read a page.
var (
	fetchUnlikelyPattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?i)-ad-|ai2html|banner|breadcrumbs|combx|comment|community|cover-wrap|disqus|extra|footer|gdpr|header|legends|menu|related|remark|replies|rss|shoutbox|sidebar|skyscraper|social|sponsor|supplemental|ad-break|agegate|pagination|pager|popup|yom-remote|cookie|consent|newsletter|subscribe|modal|share`)
	})
	fetchMaybePattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?i)and|article|body|column|content|main|shadow`) })
	fetchAdPattern    = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?i)(^|[\s_-])(ad|ads|advert|advertisement|adsbygoogle)([\s_-]|$)`)
	})
	fetchPositivePattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?i)article|body|content|entry|hentry|h-entry|main|page|post|text|blog|story`)
	})
	fetchNegativePattern = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?i)-ad-|hidden|^hid$| hid$| hid |^hid |banner|combx|comment|com-|contact|footer|gdpr|masthead|media|meta|outbrain|promo|related|scroll|share|shoutbox|sidebar|skyscraper|sponsor|shopping|tags|widget|cookie|consent|newsletter|subscribe|popup|modal|nav|menu|breadcrumb|pagination|social|advert`)
	})
)

// The roles an element is dropped for, wherever it sits: identifiers of ARIA.
var fetchUnlikelyRoles = []string{"menu", "menubar", "complementary", "navigation", "alert", "alertdialog", "dialog", "banner", "contentinfo", "search"}

// Whether an element is unlikely to be content: a navigation, aside, footer or form; one of the roles above; or one
// whose class and id read as anything but content, an ad or a banner among them.
func (self *fetchHtmlDoc) unlikely(node *html.Node) bool {
	if node.Type != html.ElementNode {
		return false
	}
	switch node.DataAtom {
	case atom.Nav, atom.Aside, atom.Footer, atom.Form, atom.Menu:
		return true
	case atom.Body, atom.A, atom.Html, atom.Main, atom.Article:
		return false
	}
	role := strings.ToLower(strings.TrimSpace(self.attr(node, "role")))
	for _, unlikely := range fetchUnlikelyRoles {
		if role == unlikely {
			return true
		}
	}
	classId := self.attr(node, "class") + " " + self.attr(node, "id")
	if fetchAdPattern().MatchString(self.attr(node, "class")) || fetchAdPattern().MatchString(self.attr(node, "id")) {
		return true
	}
	return fetchUnlikelyPattern().MatchString(classId) && !fetchMaybePattern().MatchString(classId)
}

// The class and id weight Readability gives an element: ClassWeight for a content-like one, less ClassWeight for a
// negative one.
func (self *fetchHtmlDoc) classWeight(node *html.Node) float64 {
	weight := 0.0
	for _, value := range []string{self.attr(node, "class"), self.attr(node, "id")} {
		if value == "" {
			continue
		}
		if fetchNegativePattern().MatchString(value) {
			weight -= self.settings.ClassWeight
		}
		if fetchPositivePattern().MatchString(value) {
			weight += self.settings.ClassWeight
		}
	}
	return weight
}

// A candidate's starting score by its tag, Readability's table of them, then its class and id.
func (self *fetchHtmlDoc) initialScore(node *html.Node) float64 {
	score := 0.0
	switch node.DataAtom {
	case atom.Div:
		score = 5
	case atom.Pre, atom.Td, atom.Blockquote:
		score = 3
	case atom.Address, atom.Ol, atom.Ul, atom.Dl, atom.Dd, atom.Dt, atom.Li, atom.Form:
		score = -3
	case atom.H1, atom.H2, atom.H3, atom.H4, atom.H5, atom.H6, atom.Th:
		score = -5
	}
	return score + self.classWeight(node)
}

// Whether an element is a block one, which breaks the text around it.
func fetchBlockAtom(tag atom.Atom) bool {
	switch tag {
	case atom.Address, atom.Article, atom.Aside, atom.Blockquote, atom.Details, atom.Dialog, atom.Dd, atom.Div, atom.Dl,
		atom.Dt, atom.Fieldset, atom.Figcaption, atom.Figure, atom.Footer, atom.Form, atom.H1, atom.H2, atom.H3, atom.H4,
		atom.H5, atom.H6, atom.Header, atom.Hgroup, atom.Hr, atom.Li, atom.Main, atom.Nav, atom.Ol, atom.P, atom.Pre,
		atom.Section, atom.Summary, atom.Table, atom.Tbody, atom.Td, atom.Tfoot, atom.Th, atom.Thead, atom.Tr, atom.Ul,
		atom.Caption:
		return true
	}
	return false
}

// Whether an element holds no block element: a div that reads as a paragraph.
func fetchHoldsNoBlock(node *html.Node) bool {
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && fetchBlockAtom(child.DataAtom) {
			return false
		}
	}
	return true
}

// The share of an element's text inside its links, 0 to 1.
func (self *fetchHtmlDoc) linkDensity(node *html.Node, textChars int) float64 {
	if textChars == 0 {
		return 0
	}
	linkChars := 0
	self.walk(node, func(child *html.Node) bool {
		if child != node && fetchNeverRead(child) {
			return false
		}
		if child.Type == html.ElementNode && child.DataAtom == atom.A {
			linkChars += fetchChars(self.text(child, self.settings.TextMaxChars, nil))
			return false
		}
		return true
	})
	return min(1, float64(linkChars)/float64(textChars))
}

// The elements the main text is read from, in page order (the file header). A scorer past ScoreVisitMaxCount stops, and
// the body stands.
func (self *fetchHtmlDoc) mainNodes(body *html.Node) []*html.Node {
	settings := self.settings
	visitsBefore := self.visits
	spent := func() bool {
		return settings.ScoreVisitMaxCount < self.visits-visitsBefore
	}
	scores := map[*html.Node]float64{}
	candidates := []*html.Node{}
	addScore := func(node *html.Node, score float64) {
		if node == nil || node.Type != html.ElementNode {
			return
		}
		if _, held := scores[node]; !held {
			scores[node] = self.initialScore(node)
			candidates = append(candidates, node)
		}
		scores[node] += score
	}
	self.walk(body, func(node *html.Node) bool {
		if spent() {
			return false
		}
		if node != body && (fetchNeverRead(node) || self.unlikely(node)) {
			return false
		}
		if node.Type != html.ElementNode {
			return true
		}
		paragraph := false
		switch node.DataAtom {
		case atom.P, atom.Pre, atom.Td, atom.Blockquote:
			paragraph = true
		case atom.Div, atom.Section, atom.Article:
			paragraph = fetchHoldsNoBlock(node)
		}
		if !paragraph {
			return true
		}
		text := self.text(node, settings.TextMaxChars, nil)
		chars := fetchChars(text)
		if chars < settings.ParagraphMinChars {
			return true
		}
		score := 1 + float64(strings.Count(text, ",")) +
			float64(min(chars/settings.ParagraphCharsPerPoint, settings.ParagraphLengthPointsMax))
		addScore(node.Parent, score)
		if node.Parent != nil {
			addScore(node.Parent.Parent, score/2)
		}
		return node.DataAtom != atom.P
	})
	var top *html.Node
	topScore := 0.0
	for _, candidate := range candidates {
		if spent() {
			return []*html.Node{body}
		}
		chars := fetchChars(self.text(candidate, settings.TextMaxChars, nil))
		score := scores[candidate] * (1 - self.linkDensity(candidate, chars))
		scores[candidate] = score
		if top == nil || topScore < score {
			top, topScore = candidate, score
		}
	}
	if spent() || top == nil || fetchChars(self.text(top, settings.TextMaxChars, nil)) < settings.CandidateMinChars {
		return []*html.Node{body}
	}
	if top.Parent == nil {
		return []*html.Node{top}
	}
	// siblings that score near the top or read as paragraphs, in page order
	threshold := max(settings.SiblingScoreMin, topScore*settings.SiblingScoreRatio)
	nodes := []*html.Node{}
	for sibling := top.Parent.FirstChild; sibling != nil; sibling = sibling.NextSibling {
		if spent() {
			break
		}
		if sibling == top {
			nodes = append(nodes, sibling)
			continue
		}
		if sibling.Type != html.ElementNode || fetchNeverRead(sibling) || self.unlikely(sibling) {
			continue
		}
		bonus := 0.0
		if classes := self.attr(top, "class"); classes != "" && self.attr(sibling, "class") == classes {
			bonus = topScore * settings.SiblingScoreRatio
		}
		if score, held := scores[sibling]; held && threshold <= score+bonus {
			nodes = append(nodes, sibling)
			continue
		}
		if sibling.DataAtom == atom.P {
			text := self.text(sibling, settings.TextMaxChars, nil)
			chars := fetchChars(text)
			density := self.linkDensity(sibling, chars)
			if (settings.SiblingParagraphMinChars < chars && density < settings.LinkDensityMax/2) ||
				(0 < chars && chars <= settings.SiblingParagraphMinChars && density == 0 && strings.Contains(text, ". ")) {
				nodes = append(nodes, sibling)
			}
		}
	}
	return nodes
}

// The main text as markdown with its outline (fetch_extract_markdown.go), from the body, or the whole document where it
// has none.
func (self *fetchHtmlDoc) mainText() (string, []*FetchHeading) {
	body := self.first(func(node *html.Node) bool { return node.DataAtom == atom.Body })
	if body == nil {
		body = self.root
	}
	markdown := newFetchMarkdown(self)
	for _, node := range self.mainNodes(body) {
		markdown.blocks(node)
	}
	return markdown.result()
}
