//go:build !ios_extension && !sidecar_http

// The classifier's scores (DESIGN-COMPUTE §27.6; SAFE-M13-04). SafetyScoreText reads one text, alone, in §27.6's two
// views: as read, and normalized (safety_normalize.go). Each view is tokenized and cut into windows of the release's
// vocabulary (safety_tokenizer.go), each window is scored by the release's model through a SafetyScorer, two logits a
// window, and each pair becomes the probability of "malicious" in basis points. The text's score is the highest over
// every window of both views, with the window and the view that set it: §27.6's score and where. Where the normalized
// view is the text itself, its windows are the raw view's, scored once.
//
//   - No instruction and no other input shares a window: a scoring reads its one text and nothing else, so nothing in
//     an input can address the classifier as a prompt addresses a model, and nothing scored reaches the agent's model
//     (R-SAFE-4, R-SAFE-5). Nothing here leaves the device.
//   - Every failure is unavailable (ErrSafetyUnavailable): no verified set, no runtime, a text past the input bound, a
//     view that does not settle, a call the runtime refuses, crashes in or takes too long over. A text is never cut to
//     fit: a longer one is unscored, and a verdict that meets it asks (§27.5's falling back).
//   - A tie keeps the first window that reached the score, the raw view before the normalized, so where names one
//     window deterministically.
//   - Windows go to the runtime in calls of at most SafetySettings.EngineWindowMaxCount, the hosts' contract.
//
// Safe for concurrent use: nothing here holds state, and the scorer's calls are its own (SafetyScorer).

package sidecar

import (
	"context"
	"crypto/sha256"
)

// The release's model as one scoring reads it: the verified set, the runtime and its handle on the set's model.
type SafetyScoring struct {
	// The verified set the release pins for this device: its tokenizer, its confusables table, and its model's name,
	// SHA-256 and threshold (SafetyModelStore.Classifier).
	Set *SafetyModelSet
	// The runtime, and its handle on Set's model (SafetyScorer.Load).
	Scorer SafetyScorer
	Handle int64
	// Nil for the defaults.
	Settings *SafetySettings
}

// One text's score (§27.6): the highest probability of "malicious" over every window of its two views.
type SafetyScore struct {
	// In basis points, 0 to 10,000.
	BasisPoints int
	// The windows scored, both views; a normalized view that is the text itself counts once.
	WindowCount int
	// The window that set BasisPoints, from 0, in its view's order.
	Window int
	// The normalized view set BasisPoints; else the text as read.
	Normalized bool
	// The SHA-256 of the text as read, and its size in bytes.
	Sha256    [sha256.Size]byte
	ByteCount int
	// The text holds characters no reader sees (SafetyHiddenText): a verdict over it asks, hidden_text, whatever the
	// score (§27.6, §27.7).
	HiddenText bool
}

// text's score under scoring (see the file comment), or ErrSafetyUnavailable saying why there is none.
func SafetyScoreText(ctx context.Context, scoring *SafetyScoring, text string) (*SafetyScore, error) {
	settings, err := safetyScoringSettings(scoring)
	if err != nil {
		return nil, err
	}
	if settings.InputMaxByteCount < len(text) {
		return nil, safetyUnavailable("a text of %d bytes, past %d", len(text), settings.InputMaxByteCount)
	}
	normalized, err := SafetyNormalize(text, scoring.Set.Confusables, settings)
	if err != nil {
		return nil, err
	}
	score, err := safetyScoreViews(ctx, scoring, text, normalized)
	if err != nil {
		return nil, err
	}
	score.Sha256 = sha256.Sum256([]byte(text))
	score.ByteCount = len(text)
	score.HiddenText = SafetyHiddenText(text)
	return score, nil
}

// scoring's settings, refused unless scoring holds a verified set with its tokenizer and table and a runtime.
func safetyScoringSettings(scoring *SafetyScoring) (*SafetySettings, error) {
	if scoring == nil || scoring.Set == nil || scoring.Set.Tokenizer == nil || scoring.Set.Confusables == nil {
		return nil, safetyUnavailable("no verified classifier to score with")
	}
	if scoring.Scorer == nil {
		return nil, safetyUnavailable("no classifier runtime on this device")
	}
	if scoring.Settings == nil {
		return DefaultSafetySettings(), nil
	}
	return scoring.Settings, nil
}

// The score of two views already in hand: raw as read, and normalized, its normalized view or what stands for it. A
// normalized view equal to raw is raw's windows, scored once. Sha256, ByteCount and HiddenText are the caller's.
func safetyScoreViews(ctx context.Context, scoring *SafetyScoring, raw string, normalized string) (*SafetyScore, error) {
	settings, err := safetyScoringSettings(scoring)
	if err != nil {
		return nil, err
	}
	rawWindows, err := scoring.Set.Tokenizer.Windows(raw)
	if err != nil {
		return nil, err
	}
	views := [][][]int64{rawWindows}
	if normalized != raw {
		normalizedWindows, err := scoring.Set.Tokenizer.Windows(normalized)
		if err != nil {
			return nil, err
		}
		views = append(views, normalizedWindows)
	}
	score := &SafetyScore{BasisPoints: -1}
	for viewIndex, windows := range views {
		for start := 0; start < len(windows); start += settings.EngineWindowMaxCount {
			batch := windows[start:min(start+settings.EngineWindowMaxCount, len(windows))]
			if err := safetyCheckWindows(batch, settings); err != nil {
				return nil, err
			}
			logits, err := scoring.Scorer.Classify(ctx, scoring.Handle, batch)
			if err != nil {
				return nil, safetyUnavailable("the runtime did not score: %s", err)
			}
			if len(logits) != len(batch) {
				return nil, safetyUnavailable("%d answers for %d windows", len(logits), len(batch))
			}
			for i, pair := range logits {
				basisPoints, err := pair.MaliciousBasisPoints()
				if err != nil {
					return nil, err
				}
				// the first window to reach a score keeps it, raw before normalized
				if score.BasisPoints < basisPoints {
					score.BasisPoints = basisPoints
					score.Window = start + i
					score.Normalized = 0 < viewIndex
				}
			}
			score.WindowCount += len(batch)
		}
	}
	return score, nil
}
