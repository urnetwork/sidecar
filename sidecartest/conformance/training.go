// Per-release comparison of the training settings underlying the disclosure texts (FL-9).
// The release runner supplies the visible page text. Tests provide only local fixtures.
package conformance

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// One lab page, its dependent disclosures and the wording last recorded in §47.4.
// Review names an unresolved K-136 point even when the known wording still matches.
type TrainingPage struct {
	Url     string
	TextIds []string
	Words   []string
	Review  string
}

// The signed policy remains a separate input. Updating a check here cannot sign or
// silently widen the meaning of a disclosure.
func DefaultTrainingPages() []TrainingPage {
	return []TrainingPage{
		{
			Url:     "https://privacy.claude.com/en/articles/12109829-how-do-i-change-my-model-improvement-privacy-settings",
			TextIds: []string{"harness:claude"},
			Words:   []string{"Help Improve our AI models", "Privacy"},
		},
		{
			Url:     "https://code.claude.com/docs/en/data-usage",
			TextIds: []string{"harness:claude"},
			Words:   []string{"Free, Pro, Max, and Ultra", "when this setting is on", "5-year retention period"},
		},
		{
			Url:     "https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt",
			TextIds: []string{"harness:codex", "plan:chatgpt"},
			Words:   []string{"Improve the model for everyone", "Data controls", "ChatGPT Free, Plus, or Pro, data sharing is enabled by default"},
		},
		{
			Url:     "https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance",
			TextIds: []string{"harness:codex"},
			Words:   []string{"your ChatGPT model-training preference applies to your Codex conversations"},
		},
		{
			Url:     "https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites",
			TextIds: []string{"plan:chatgpt"},
			Words:   []string{"ChatGPT plan"},
			Review:  "Check whether OpenAI now says the setting applies to apps using Sign in with ChatGPT.",
		},
		{
			Url:     "https://spacexsi.com/legal/faq",
			TextIds: []string{"harness:grok", "plan:grok"},
			Words:   []string{"Improve the model", "Data Controls", "train our models"},
			Review:  "Check whether the default or the location of Grok Build's choice is now stated.",
		},
		{
			Url:     "https://antigravity.google/docs/settings/",
			TextIds: []string{"harness:agy", "plan:google"},
			Words:   []string{"Enable Telemetry", "Settings panel under the Account section", "always off for business accounts"},
			Review:  "Check whether Google now states the telemetry default for an individual account.",
		},
		{
			Url:     "https://antigravity.google/terms",
			TextIds: []string{"harness:agy", "plan:google"},
			Words:   []string{"Google employees and contractors", "evaluate, develop, and improve"},
		},
		{
			Url:     "https://ai.google.dev/gemini-api/terms",
			TextIds: []string{"harness:gemini"},
			Words:   []string{"Unpaid Services", "human reviewers may read", "Paid Services", "Google doesn't use your prompts"},
		},
		{
			Url:     "https://docs.github.com/en/copilot/how-tos/manage-your-account/manage-policies",
			TextIds: []string{"harness:copilot"},
			Words:   []string{"Allow GitHub to use my data for AI model training", "Disabled", "Copilot Max", "GitHub does not use Copilot Business or Copilot Enterprise customer data to train AI models"},
		},
	}
}

// Return the manual checks separately from missing text. A missing page cannot count as
// evidence for any text that relies on it. Continue through failures to report every affected id.
func CheckTrainingPages(ctx context.Context, pages []TrainingPage, read func(context.Context, string) (string, error)) ([]TrainingPage, error) {
	if len(pages) == 0 || read == nil {
		return nil, errors.New("training conformance needs pages and a page reader")
	}
	var review []TrainingPage
	var failures []error
	for _, page := range pages {
		if err := ctx.Err(); err != nil {
			return review, err
		}
		if page.Url == "" || len(page.TextIds) == 0 || len(page.Words) == 0 {
			return review, errors.New("training check needs a page, text ids and expected words")
		}
		if page.Review != "" {
			review = append(review, page)
		}
		content, err := read(ctx, page.Url)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s at %s: %w", strings.Join(page.TextIds, ", "), page.Url, err))
			continue
		}
		text := strings.Join(strings.Fields(content), " ")
		for _, words := range page.Words {
			if words == "" || !strings.Contains(text, words) {
				failures = append(failures, fmt.Errorf("%s at %s: missing %q", strings.Join(page.TextIds, ", "), page.Url, words))
			}
		}
	}
	return review, errors.Join(failures...)
}
