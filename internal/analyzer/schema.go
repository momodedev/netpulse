package analyzer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	maxHighlightsCount = 6
	maxHighlightChars  = 240
)

// LLMOutput is the strict JSON schema expected from the optional LLM endpoint.
type LLMOutput struct {
	Summary       string   `json:"summary"`
	Highlights    []string `json:"highlights"`
	SuggestionIDs []string `json:"suggestion_ids"`
}

// ParseAndValidateLLMOutput strictly parses JSON output with no unknown fields,
// no extra trailing prose, bounded summary length, and allow-listed suggestion IDs only.
func ParseAndValidateLLMOutput(raw []byte, allowedSuggestionIDs []string, maxSummaryChars int) (LLMOutput, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return LLMOutput{}, fmt.Errorf("%w: empty model output", domain.ErrLLMInvalidOutput)
	}
	// Reject markdown fences or surrounding prose explicitly.
	if trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return LLMOutput{}, fmt.Errorf("%w: model output must be a single JSON object without prose", domain.ErrLLMInvalidOutput)
	}

	var out LLMOutput
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return LLMOutput{}, fmt.Errorf("%w: invalid json schema", domain.ErrLLMInvalidOutput)
	}
	// Ensure no extra trailing JSON values or prose exist after the object.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return LLMOutput{}, fmt.Errorf("%w: trailing tokens after json object", domain.ErrLLMInvalidOutput)
	}

	out.Summary = strings.TrimSpace(out.Summary)
	if out.Summary == "" {
		return LLMOutput{}, fmt.Errorf("%w: summary is required", domain.ErrLLMInvalidOutput)
	}
	if maxSummaryChars > 0 && utf8.RuneCountInString(out.Summary) > maxSummaryChars {
		return LLMOutput{}, fmt.Errorf("%w: summary exceeds max length %d", domain.ErrLLMInvalidOutput, maxSummaryChars)
	}

	if len(out.Highlights) > maxHighlightsCount {
		return LLMOutput{}, fmt.Errorf("%w: too many highlights", domain.ErrLLMInvalidOutput)
	}
	cleanHighlights := make([]string, 0, len(out.Highlights))
	for _, h := range out.Highlights {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if utf8.RuneCountInString(h) > maxHighlightChars {
			return LLMOutput{}, fmt.Errorf("%w: highlight exceeds max length", domain.ErrLLMInvalidOutput)
		}
		cleanHighlights = append(cleanHighlights, h)
	}
	out.Highlights = cleanHighlights

	allowedSet := make(map[string]struct{}, len(allowedSuggestionIDs))
	for _, id := range allowedSuggestionIDs {
		allowedSet[id] = struct{}{}
	}
	if len(out.SuggestionIDs) == 0 && len(allowedSuggestionIDs) > 0 {
		return LLMOutput{}, fmt.Errorf("%w: suggestion_ids must not be empty", domain.ErrLLMInvalidOutput)
	}
	seen := make(map[string]struct{}, len(out.SuggestionIDs))
	cleanIDs := make([]string, 0, len(out.SuggestionIDs))
	for _, id := range out.SuggestionIDs {
		if _, ok := allowedSet[id]; !ok {
			return LLMOutput{}, fmt.Errorf("%w: unknown suggestion_id %q", domain.ErrLLMInvalidOutput, id)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		cleanIDs = append(cleanIDs, id)
	}
	out.SuggestionIDs = cleanIDs
	return out, nil
}
