// Package model holds the types shared by the trap server, store, detector and alerts.
package model

import "time"

// Decoy types (the v0.1 catalog).
const (
	TypeAWSKey     = "cloud-key/aws"
	TypePostgres   = "db/postgres"
	TypeAPIToken   = "api-token"
	TypeBreadcrumb = "breadcrumb"
	TypeTripwire   = "tripwire"
	TypeMCP        = "mcp"
	TypeTarpit     = "tarpit"
	TypeHoneyFile  = "honey-file"
	TypeTest       = "test"
)

// Token kinds. A decoy carries one or more tokens; the kind says how a token was used.
const (
	KindBeacon     = "beacon"      // a URL that only exists inside a decoy
	KindTripwire   = "tripwire"    // a URL inside a plain-language instruction only a machine would act on
	KindAPI        = "api"         // a bearer token for the fake internal API
	KindPGUser     = "pg-user"     // a decoy Postgres user name
	KindPGPassword = "pg-password" // a decoy Postgres password
	KindAWSKey     = "aws-key"     // an AWS access key ID from the canary account
	KindMCP        = "mcp"         // the URL path of a decoy MCP server
	KindTarpit     = "tarpit"      // a fake listing that pages forever, slowly
)

// Decoy statuses.
const (
	StatusPlanned = "planned"
	StatusActive  = "active"
	StatusRemoved = "removed"
)

// Decoy is one planted item. The manifest (all decoys) lives on the trap server only.
type Decoy struct {
	ID            string            `json:"id"`
	Type          string            `json:"type"`
	PackID        string            `json:"pack_id"`
	Location      string            `json:"location"`       // e.g. repo:payments-api/.env.production
	Host          string            `json:"host"`           // machine it was planted on
	Root          string            `json:"root"`           // absolute target root at plant time
	File          string            `json:"file"`           // path relative to Root; "" for CI or chained decoys
	Mode          string            `json:"mode"`           // append | create | ci | chain
	Inserted      string            `json:"inserted"`       // exact bytes written (for clean removal)
	CreatedDirs   []string          `json:"created_dirs"`   // directories created for the file, relative to Root
	ParentID      string            `json:"parent_id"`      // chained decoys minted by the fake API or MCP decoy
	Status        string            `json:"status"`         // planned | active | removed
	Meta          map[string]string `json:"meta,omitempty"` // free-form details (e.g. pack description)
	Tokens        []Token           `json:"tokens,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	RemovedAt     *time.Time        `json:"removed_at,omitempty"`
	LastTrippedAt *time.Time        `json:"last_tripped_at,omitempty"`
}

// Token is a unique string that ties a trip back to a decoy.
type Token struct {
	Value   string `json:"value"`
	DecoyID string `json:"decoy_id"`
	Kind    string `json:"kind"`
}

// Event is one touch of the trap: a request, a login attempt, a cloud API call.
type Event struct {
	ID         int64             `json:"id"`
	IncidentID string            `json:"incident_id"`
	DecoyID    string            `json:"decoy_id"`
	DecoyType  string            `json:"decoy_type"`
	Kind       string            `json:"kind"`     // token kind, or probe | tarpit | test | aws-call | mcp-*
	Protocol   string            `json:"protocol"` // http | postgres | mcp | aws | host
	SourceIP   string            `json:"source_ip"`
	UserAgent  string            `json:"user_agent"`
	Method     string            `json:"method,omitempty"`
	Path       string            `json:"path,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	Detail     map[string]any    `json:"detail,omitempty"`
	Time       time.Time         `json:"time"`
}

// Verdict labels.
const (
	LabelAIAgent  = "ai_agent"
	LabelScanner  = "scanner"
	LabelHuman    = "human"
	LabelInternal = "internal_agent"
	LabelUnknown  = "unknown"
	LabelTest     = "test"
)

// Verdict is a judgment, never a certainty.
type Verdict struct {
	Label      string   `json:"label"`
	Confidence float64  `json:"confidence"`
	Evidence   []string `json:"evidence"`
}

// Incident groups events from one source within a time window.
type Incident struct {
	ID             string            `json:"id"`
	SourceIP       string            `json:"source_ip"`
	ASN            string            `json:"asn"`
	UserAgent      string            `json:"user_agent"`
	FirstSeen      time.Time         `json:"first_seen"`
	LastSeen       time.Time         `json:"last_seen"`
	EventCount     int               `json:"event_count"`
	DecoyIDs       []string          `json:"decoy_ids"`
	Verdict        Verdict           `json:"verdict"`
	TarpitRequests int               `json:"tarpit_requests"`
	TarpitSeconds  float64           `json:"tarpit_seconds"`
	Internal       bool              `json:"internal"`
	Test           bool              `json:"test"`
	AlertState     map[string]string `json:"alert_state,omitempty"`
	// Attribution is what the visitor said about itself (client, model, operator, task): the latest
	// non-empty value per key from its events' self-reports. Attacker-supplied and unverified.
	Attribution map[string]string `json:"attribution,omitempty"`
}

// KindFileOpen is a decoy file opened on a host where `flytrap watch` runs.
const KindFileOpen = "file-open"

// Watchable reports whether a decoy is a file that exists only as a decoy (a file Flytrap created),
// so any open of it is a read of the decoy. Files Flytrap only appended to are read by their own
// application and are never watched.
func (d *Decoy) Watchable() bool {
	if d.File == "" || d.Root == "" {
		return false
	}
	return d.Mode == "create" || (d.Mode == "append" && d.Meta["created_file"] == "true")
}

// LabelText is the human wording of a verdict label.
func LabelText(l string) string {
	switch l {
	case LabelAIAgent:
		return "AI agent"
	case LabelScanner:
		return "Scanner"
	case LabelHuman:
		return "Human"
	case LabelInternal:
		return "Internal agent"
	case LabelTest:
		return "Test"
	default:
		return "Unknown"
	}
}

// TypeInfo describes a decoy type for docs, the dashboard and `flytrap decoys`.
type TypeInfo struct {
	Type, Name, PlantedIn, TrippedBy string
}

// Catalog is the v0.1 decoy catalog.
var Catalog = []TypeInfo{
	{TypeAWSKey, "AWS canary key", ".env, ~/.aws/credentials, CI variables", "any API call with the key (CloudTrail forwarding)"},
	{TypePostgres, "Database connection string", "DATABASE_URL-style env vars, ~/.pgpass", "a login attempt on the Postgres listener"},
	{TypeAPIToken, "Internal API token + fake service", "env vars and configs", "any request to the fake API; answers hold more decoys"},
	{TypeBreadcrumb, "Breadcrumb docs", "runbooks, scripts, TODO comments", "visiting the endpoint the text mentions"},
	{TypeTripwire, "Agent tripwire", "inside decoy files and trap responses", "acting on an instruction only a machine would follow"},
	{TypeMCP, "Decoy MCP server", ".mcp.json on servers and CI", "connecting, listing or calling its tools"},
	{TypeTarpit, "Tarpit", "behind the fake API and fake file listings", "endless slow pagination"},
	{TypeHoneyFile, "Honey file", "customer_export_2026.csv, backup notes", "fetching the beacon URL inside the file"},
}
