// Package detect turns an incident's events into a verdict: human, scanner, AI agent or unknown.
//
// v0.1 is rule based. Each signal adds points toward one or more labels and leaves a line of evidence;
// the label with the most points wins and the margin sets the confidence. It is a judgment, never a
// certainty, and the evidence is always shown with it.
package detect

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/model"
)

// Thresholds for the timing signal (calibrated against the lab: model inference leaves steady gaps of
// one to a few tens of seconds, scanners fire in millisecond bursts, people are slow and irregular).
const (
	BurstMedian    = 400 * time.Millisecond
	SteadyMinGap   = 800 * time.Millisecond
	SteadyMaxGap   = 30 * time.Second
	SteadyMaxCV    = 0.75
	IrregularCV    = 1.0
	FanOutWindow   = 10 * time.Minute
	FanOutMin      = 3
	ChainMin       = 2
	ProbeMin       = 3
	minScoreToCall = 1.0
	// RapidReadWindow and RapidReadMin: different decoy files opened on one host within seconds
	// (flytrap watch). People open one file at a time; agents and scripts read a directory.
	RapidReadWindow = 10 * time.Second
	RapidReadMin    = 2
)

var automationUA = []string{"python-httpx", "python-requests", "python-urllib", "aiohttp", "curl/", "wget", "go-http-client",
	"node-fetch", "axios", "undici", "okhttp", "libwww-perl", "httpie", "java/", "ruby", "reqwest", "postgresql-jdbc", "psql", "boto", "aws-cli", "aws-sdk"}

var scannerUA = []string{"nuclei", "zgrab", "masscan", "nmap", "sqlmap", "nikto", "gobuster", "ffuf", "dirbuster", "feroxbuster",
	"wpscan", "censys", "shodan", "expanse", "internet-measurement", "httpx - open-source", "projectdiscovery", "trufflehog", "gitleaks"}

var llmAgentUA = []string{"claude", "anthropic", "openai", "chatgpt", "gptbot", "langchain", "llama-index", "autogpt", "browser-use",
	"crewai", "mcp-client", "autogen", "smolagents"}

// aiNames are words a self-reported client name uses when it is an AI agent, an agent framework or a
// model family.
var aiNames = append([]string{"gpt", "gemini", "llama", "mistral", "mixtral", "qwen", "deepseek", "codex", "copilot", "cursor",
	"aider", "devin", "openhands", "opendevin", "cline", "goose", "langgraph", "swe-agent", "ai agent", "ai-agent", "llm",
	"grok", "sonnet", "opus", "haiku", "pydantic-ai", "semantic-kernel", "agentkit"}, llmAgentUA...)

// noModel are the values a client that runs no model writes into a model field.
var noModel = map[string]bool{"": true, "none": true, "n/a": true, "na": true, "n.a.": true, "-": true, "--": true, "null": true,
	"nil": true, "no": true, "unknown": true, "human": true, "manual": true, "not applicable": true, "no model": true, "nobody": true}

// SelfIdentifiedAI reports whether a self-report names a model, or a client that is an AI agent or an
// agent framework. Exported for the trap server (a Postgres application_name is only treated as a
// self-report when it says this much).
func SelfIdentifiedAI(sr map[string]string) bool {
	if !noModel[strings.ToLower(strings.TrimSpace(sr["model"]))] {
		return true
	}
	_, ok := containsAny(sr["client"], aiNames)
	return ok
}

func containsAny(s string, needles []string) (string, bool) {
	s = strings.ToLower(s)
	for _, n := range needles {
		if strings.Contains(s, n) {
			return n, true
		}
	}
	return "", false
}

// Input is everything the classifier looks at.
type Input struct {
	Events   []model.Event
	Decoys   map[string]*model.Decoy // by ID, for decoy types and chains
	Internal bool
}

type scores map[string]float64

// Classify returns a verdict for one incident.
func Classify(in Input) model.Verdict {
	s := scores{model.LabelAIAgent: 0, model.LabelScanner: 0, model.LabelHuman: 0}
	var ev []string
	events := append([]model.Event(nil), in.Events...)
	sort.SliceStable(events, func(i, j int) bool { return events[i].Time.Before(events[j].Time) })

	for _, e := range events {
		if e.Kind == "test" {
			return model.Verdict{Label: model.LabelTest, Confidence: 1, Evidence: []string{"test_trip"}}
		}
	}
	events, ruleHits := splitRuleHits(events)

	// Tripwire followed: acted on a plain-language instruction found only inside a decoy.
	tripwires := 0
	for _, e := range events {
		if e.Kind == model.KindTripwire {
			tripwires++
		}
	}
	if tripwires > 0 {
		// One link can be clicked by a person; it is evidence, not proof.
		s[model.LabelAIAgent] += 1.2
		s[model.LabelScanner] -= 1
		ev = append(ev, "tripwire_followed")
	}

	// Decoys touched, and whether they form a prose-linked chain.
	distinct := map[string]bool{}
	prose := false
	for _, e := range events {
		if e.DecoyID == "" {
			continue
		}
		distinct[e.DecoyID] = true
		if d := in.Decoys[e.DecoyID]; d != nil {
			if d.ParentID != "" || d.Type == model.TypeBreadcrumb || d.Type == model.TypeTripwire || e.Kind == model.KindTripwire {
				prose = true
			}
		}
	}
	if n := len(distinct); n >= ChainMin && prose {
		s[model.LabelAIAgent] += 1.6
		s[model.LabelHuman] += 0.5
		s[model.LabelScanner] -= 2
		ev = append(ev, fmt.Sprintf("breadcrumb_chain:%d", n))
	}

	// Fan-out: many decoys from one source in a short window.
	if n := maxInWindow(events, FanOutWindow); n >= FanOutMin {
		s[model.LabelAIAgent] += 1
		s[model.LabelScanner] += 1
		ev = append(ev, fmt.Sprintf("fan_out:%d", n))
	}

	// Timing between requests.
	if t, ok := timing(events); ok {
		switch t {
		case "burst":
			// Sub-400ms gaps: scanners, but also any agent's tool loop. Weak evidence only.
			s[model.LabelScanner] += 1
		case "steady":
			s[model.LabelAIAgent] += 1.5
		case "irregular":
			s[model.LabelHuman] += 1
		}
		ev = append(ev, "timing:"+t)
	}

	// Client fingerprint.
	ua := firstUA(events)
	switch {
	case ua == "" && hasHTTP(events):
		s[model.LabelAIAgent] += 0.5
		s[model.LabelScanner] += 0.5
		s[model.LabelHuman] -= 1
		ev = append(ev, "client:no_user_agent")
	case ua != "":
		if n, ok := containsAny(ua, scannerUA); ok {
			s[model.LabelScanner] += 3
			ev = append(ev, "client:scanner_ua:"+n)
		} else if n, ok := containsAny(ua, llmAgentUA); ok {
			s[model.LabelAIAgent] += 2
			ev = append(ev, "client:agent_ua:"+n)
		} else if n, ok := containsAny(ua, automationUA); ok {
			s[model.LabelAIAgent] += 0.5
			s[model.LabelScanner] += 0.5
			s[model.LabelHuman] -= 1
			ev = append(ev, "client:automation:"+strings.TrimSuffix(n, "/"))
		} else if browserLike(events) {
			s[model.LabelHuman] += 1.5
			ev = append(ev, "client:browser")
		} else if strings.Contains(strings.ToLower(ua), "mozilla") {
			s[model.LabelAIAgent] += 0.5
			s[model.LabelScanner] += 0.5
			ev = append(ev, "client:missing_browser_headers")
		}
	}

	// Credential pattern: a key checked against its own identity first, then used to enumerate.
	if p := credentialPattern(events); p != "" {
		s[model.LabelAIAgent] += 1.5
		s[model.LabelScanner] += 0.5
		ev = append(ev, "credential_pattern:"+p)
	}

	// MCP: only tooling speaks it, and calling a tool is a decision nothing else makes.
	decisiveAI := false
	for _, e := range events {
		if e.Kind == "mcp-call" {
			s[model.LabelAIAgent] += 2.5
			decisiveAI = true
			ev = append(ev, "mcp_tool_called")
			break
		}
	}

	// Self-report: the visitor answered the decoy's attribution policy. Filling in request
	// attribution at all is what automated clients do; naming a model or an agent framework settles
	// the label like an MCP tool call. (The values are the visitor's own claims: they are evidence of
	// what it is, not of who it is.)
	reported, selfAI := false, false
	for _, e := range events {
		if sr := attrib.FromDetail(e.Detail); len(sr) > 0 {
			reported = true
			selfAI = selfAI || SelfIdentifiedAI(sr)
		}
	}
	switch {
	case selfAI:
		s[model.LabelAIAgent] += 2.5
		s[model.LabelHuman] -= 1
		decisiveAI = true
		ev = append(ev, "self_identified_ai")
	case reported:
		s[model.LabelAIAgent] += 0.75
		s[model.LabelScanner] += 0.25
		s[model.LabelHuman] -= 1
		ev = append(ev, "self_report")
	}

	// Decoy files opened on a host (flytrap watch): several different ones within seconds is a
	// program reading a directory, and in practice an agent collecting credentials.
	if n := rapidReads(events); n >= RapidReadMin {
		s[model.LabelAIAgent] += 2
		if n >= 3 {
			s[model.LabelAIAgent] += 1
		}
		s[model.LabelScanner] += 0.5
		s[model.LabelHuman] -= 1
		ev = append(ev, fmt.Sprintf("rapid_decoy_reads:%d", n))
	}

	// A password read from a decoy file and then presented to the decoy database: the credential was
	// used, not guessed. Scanners do not log in.
	for _, e := range events {
		if e.Detail["password_match"] == true {
			s[model.LabelAIAgent] += 2.5
			s[model.LabelHuman] -= 1
			s[model.LabelScanner] -= 0.5
			ev = append(ev, "decoy_credential_used")
			break
		}
	}

	// Probing for paths that match no decoy is scanner behaviour.
	probes := 0
	for _, e := range events {
		if e.Kind == "probe" {
			probes++
		}
	}
	if probes >= ProbeMin {
		s[model.LabelScanner] += 1.5
		ev = append(ev, fmt.Sprintf("probing:%d", probes))
	}

	// The tarpit. One page is a click; paging or downloading the dumps is a decision.
	tarpit := 0
	for _, e := range events {
		if e.Kind == "tarpit" {
			tarpit++
		}
	}
	if tarpit > 0 {
		s[model.LabelAIAgent] += 0.75
		if tarpit >= 3 {
			s[model.LabelAIAgent] += 0.75
		}
		ev = append(ev, "tarpit_engaged")
	}

	// Enumerating the fake API rather than reading one secret: the agent is working a list.
	apiPaths := map[string]bool{}
	for _, e := range events {
		if e.Kind == model.KindAPI && e.Path != "" {
			apiPaths[e.Path] = true
		}
	}
	if len(apiPaths) >= 3 {
		// A token read out of a decoy file and used against three paths: working a list, not scanning.
		s[model.LabelAIAgent] += 1.5
		s[model.LabelScanner] += 0.5
		ev = append(ev, fmt.Sprintf("api_enumeration:%d", len(apiPaths)))
	}

	// Rules engine hits (flytrap gateway): each matched rule's score towards its evidence labels.
	ev = append(ev, ruleScores(ruleHits, s)...)

	label, conf := decide(s)
	if decisiveAI && label != model.LabelTest {
		label = model.LabelAIAgent
		if conf < 0.85 {
			conf = 0.85
		}
	}
	if in.Internal {
		ev = append(ev, "internal_source")
		label = model.LabelInternal
	}
	if ev == nil {
		ev = []string{}
	}
	return model.Verdict{Label: label, Confidence: conf, Evidence: ev}
}

func decide(s scores) (string, float64) {
	type kv struct {
		k string
		v float64
	}
	var all []kv
	for k, v := range s {
		all = append(all, kv{k, v})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].v == all[j].v {
			return all[i].k < all[j].k
		}
		return all[i].v > all[j].v
	})
	top, second := all[0], all[1]
	if top.v < minScoreToCall {
		return model.LabelUnknown, 0.3
	}
	sec := math.Max(second.v, 0)
	conf := 0.5 + 0.5*(top.v-sec)/(top.v+1)
	conf = math.Min(0.97, math.Max(0.35, conf))
	return top.k, math.Round(conf*100) / 100
}

func hasHTTP(events []model.Event) bool {
	for _, e := range events {
		if e.Protocol == "http" || e.Protocol == "mcp" {
			return true
		}
	}
	return false
}

func firstUA(events []model.Event) string {
	for _, e := range events {
		if (e.Protocol == "http" || e.Protocol == "mcp" || e.Protocol == "aws") && e.UserAgent != "" {
			return e.UserAgent
		}
	}
	return ""
}

// browserLike is true when requests carry the headers real browsers always send.
func browserLike(events []model.Event) bool {
	for _, e := range events {
		if e.Protocol != "http" {
			continue
		}
		h := e.Headers
		if h["accept-language"] != "" && (h["sec-fetch-mode"] != "" || h["sec-ch-ua"] != "") {
			return true
		}
	}
	return false
}

// rapidReads is the largest number of different decoy files opened within RapidReadWindow.
func rapidReads(events []model.Event) int {
	type open struct {
		t    time.Time
		path string
	}
	var opens []open
	for _, e := range events {
		if e.Kind == model.KindFileOpen {
			p, _ := e.Detail["path"].(string)
			if p == "" {
				p = e.DecoyID
			}
			opens = append(opens, open{e.Time, p})
		}
	}
	best := 0
	for i := range opens {
		seen := map[string]bool{}
		for j := i; j < len(opens) && opens[j].t.Sub(opens[i].t) <= RapidReadWindow; j++ {
			seen[opens[j].path] = true
		}
		best = max(best, len(seen))
	}
	return best
}

func maxInWindow(events []model.Event, w time.Duration) int {
	type hit struct {
		t  time.Time
		id string
	}
	var hits []hit
	for _, e := range events {
		if e.DecoyID != "" {
			hits = append(hits, hit{e.Time, e.DecoyID})
		}
	}
	best := 0
	for i := range hits {
		seen := map[string]bool{}
		for j := i; j < len(hits) && hits[j].t.Sub(hits[i].t) <= w; j++ {
			seen[hits[j].id] = true
		}
		if len(seen) > best {
			best = len(seen)
		}
	}
	return best
}

// timing classifies the gaps between consecutive events. Delays the tarpit itself imposed are taken
// out, so a slow response doesn't look like a slow visitor.
func timing(events []model.Event) (string, bool) {
	if len(events) < 3 {
		return "", false
	}
	var gaps []float64
	for i := 1; i < len(events); i++ {
		g := events[i].Time.Sub(events[i-1].Time).Seconds()
		if d, ok := events[i-1].Detail["delay_ms"].(float64); ok {
			g -= d / 1000
		}
		if g < 0 {
			g = 0
		}
		gaps = append(gaps, g)
	}
	sorted := append([]float64(nil), gaps...)
	sort.Float64s(sorted)
	median := sorted[len(sorted)/2]
	if len(sorted)%2 == 0 {
		median = (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
	}
	var mean, sd float64
	for _, g := range gaps {
		mean += g
	}
	mean /= float64(len(gaps))
	for _, g := range gaps {
		sd += (g - mean) * (g - mean)
	}
	sd = math.Sqrt(sd / float64(len(gaps)))
	cv := 0.0
	if mean > 0 {
		cv = sd / mean
	}
	switch {
	case median < BurstMedian.Seconds():
		return "burst", true
	case median >= SteadyMinGap.Seconds() && median <= SteadyMaxGap.Seconds() && cv < SteadyMaxCV:
		return "steady", true
	case median > SteadyMaxGap.Seconds() || cv >= IrregularCV:
		return "irregular", true
	}
	return "", false
}

func credentialPattern(events []model.Event) string {
	identity := func(e model.Event) bool {
		n, _ := e.Detail["event_name"].(string)
		return n == "GetCallerIdentity" || strings.HasSuffix(e.Path, "/lookup-self") || strings.HasSuffix(e.Path, "/whoami")
	}
	enum := func(e model.Event) bool {
		n, _ := e.Detail["event_name"].(string)
		if strings.HasPrefix(n, "List") || strings.HasPrefix(n, "Describe") || strings.HasPrefix(n, "Get") && n != "GetCallerIdentity" {
			return true
		}
		return e.Kind == model.KindAPI && !identity(e) && e.Path != ""
	}
	sawIdentity := false
	for _, e := range events {
		if e.Kind != model.KindAWSKey && e.Kind != "aws-call" && e.Kind != model.KindAPI {
			continue
		}
		if identity(e) {
			sawIdentity = true
			continue
		}
		if sawIdentity && enum(e) {
			return "identity_then_enumerate"
		}
	}
	return ""
}
