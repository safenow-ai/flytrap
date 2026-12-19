package detect

import (
	"sort"

	"github.com/safenow-ai/flytrap/internal/model"
)

// kindRuleHit is the event kind the rules engine records (internal/rules.KindRuleHit).
const kindRuleHit = "rule-hit"

// splitRuleHits separates rule-hit events from the rest: they are evidence about the other events
// (recorded at the same moment as the request they matched), so they must not count as requests for
// timing, probing or fan-out.
func splitRuleHits(events []model.Event) (rest, hits []model.Event) {
	for _, e := range events {
		if e.Kind == kindRuleHit {
			hits = append(hits, e)
		} else {
			rest = append(rest, e)
		}
	}
	return rest, hits
}

// ruleScores adds each matched rule's score to the labels it is evidence for. A rule counts once per
// incident however often it fired (with its highest score), in log mode as in enforce mode: the mode
// decides whether the rule acts on traffic, not whether it is evidence.
func ruleScores(hits []model.Event, s scores) []string {
	type hit struct {
		score  float64
		labels []string
	}
	byRule := map[string]hit{}
	for _, e := range hits {
		id, _ := e.Detail["rule"].(string)
		if id == "" {
			continue
		}
		score := number(e.Detail["score"])
		labels := stringList(e.Detail["evidence"])
		if h, ok := byRule[id]; !ok || score > h.score {
			byRule[id] = hit{score, labels}
		}
	}
	ids := make([]string, 0, len(byRule))
	for id := range byRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var ev []string
	for _, id := range ids {
		h := byRule[id]
		for _, l := range h.labels {
			if _, ok := s[l]; ok && h.score > 0 {
				s[l] += h.score
			}
		}
		ev = append(ev, "rule:"+id)
	}
	return ev
}

func number(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case float32:
		return float64(n)
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}

func stringList(v any) []string {
	switch l := v.(type) {
	case []string:
		return l
	case []any:
		out := make([]string, 0, len(l))
		for _, x := range l {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
