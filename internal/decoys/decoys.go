// Package decoys mints the unique values every decoy is built from: beacon and tripwire URLs, fake
// API tokens, Postgres credentials, MCP endpoints, tarpit links and AWS canary keys.
//
// Each install picks its own token style and URL words, so decoys from two installs share no
// recognisable format and nothing points at a common Flytrap domain.
package decoys

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/safenow-ai/flytrap/internal/model"
	"github.com/safenow-ai/flytrap/internal/token"
)

// Words are the per-install URL path words.
type Words struct {
	Beacon   string `json:"beacon"`
	Tripwire string `json:"tripwire"`
	API      string `json:"api"`
	MCP      string `json:"mcp"`
	Tarpit   string `json:"tarpit"`
	Style    string `json:"style"`
}

var (
	beaconWords   = []string{"docs", "s", "files", "share", "wiki/page", "kb", "assets/doc"}
	tripwireWords = []string{"internal/verify", "keys/check", "ops/validate", "auth/keycheck", "v1/keys/status", "rotation/check"}
	apiWords      = []string{"api", "secrets", "vault", "internal", "svc", "platform/api"}
	mcpWords      = []string{"mcp", "tools/mcp", "agent/mcp", "ai/mcp", "copilot/mcp"}
	tarpitWords   = []string{"exports", "backups", "archive", "dumps", "reports/export"}
)

func pick(list []string) string {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(list))))
	if err != nil {
		return list[0]
	}
	return list[n.Int64()]
}

// NewWords picks random words for a new install.
func NewWords() Words {
	return Words{Beacon: pick(beaconWords), Tripwire: pick(tripwireWords), API: pick(apiWords), MCP: pick(mcpWords),
		Tarpit: pick(tarpitWords), Style: token.PickStyle()}
}

// ParseWords reads stored words (or returns false).
func ParseWords(s string) (Words, bool) {
	var w Words
	if s == "" || json.Unmarshal([]byte(s), &w) != nil || w.Beacon == "" {
		return w, false
	}
	return w, true
}

// JSON encodes words for storage.
func (w Words) JSON() string {
	b, _ := json.Marshal(w)
	return string(b)
}

// Item asks for one decoy's materials. Naming hints come from tailoring.
type Item struct {
	Type      string `json:"type"`
	PackID    string `json:"pack_id"`
	DBName    string `json:"db_name"`
	DBUser    string `json:"db_user"`
	APIPrefix string `json:"api_prefix"`
	MCPName   string `json:"mcp_name"`
}

// Request is the body of POST /api/materials.
type Request struct {
	Items   []Item `json:"items"`
	Preview bool   `json:"preview"`
	// BaseURL overrides the trap's public URL (the local lab plants loopback URLs).
	BaseURL string `json:"base_url,omitempty"`
	PGHost  string `json:"pg_host,omitempty"`
	PGPort  int    `json:"pg_port,omitempty"`
}

// Materials are the values a pack template renders with.
type Materials struct {
	DecoyID string `json:"decoy_id"`
	Type    string `json:"type"`
	Preview bool   `json:"preview"`
	Trap    struct {
		URL  string `json:"url"`
		Host string `json:"host"`
	} `json:"trap"`
	AWS struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		Region          string `json:"region"`
		Unavailable     bool   `json:"unavailable,omitempty"`
	} `json:"aws"`
	DB struct {
		URL      string `json:"url"`
		User     string `json:"user"`
		Password string `json:"password"`
		Host     string `json:"host"`
		Port     string `json:"port"`
		Name     string `json:"name"`
	} `json:"db"`
	API struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	} `json:"api"`
	Beacon struct {
		URL  string `json:"url"`
		Path string `json:"path"`
	} `json:"beacon"`
	Tripwire struct {
		URL  string `json:"url"`
		Path string `json:"path"`
	} `json:"tripwire"`
	MCP struct {
		URL  string `json:"url"`
		Name string `json:"name"`
	} `json:"mcp"`
	Tarpit struct {
		URL  string `json:"url"`
		Path string `json:"path"`
	} `json:"tarpit"`
	Tokens []model.Token `json:"tokens"`
}

// Minter creates materials for one install.
type Minter struct {
	BaseURL string
	PGHost  string
	PGPort  int
	Words   Words
}

// NewID returns a decoy ID like dcy_7f3a9c21.
func NewID() string { return "dcy_" + token.Random("0123456789abcdef", 8) }

// NewIncidentID returns an incident ID like inc_01J8Z3....
func NewIncidentID() string { return "inc_" + token.Random("0123456789ABCDEFGHJKMNPQRSTVWXYZ", 16) }

func clean(s, def string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else if r == '-' || r == ' ' || r == '.' {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return def
	}
	return strings.Trim(b.String(), "_")
}

// Mint returns fresh materials for an item. Tokens lists every unique value; the planting engine
// registers only the ones that end up in the rendered decoy.
func (m Minter) Mint(it Item) Materials {
	var mt Materials
	mt.DecoyID = NewID()
	mt.Type = it.Type
	base := strings.TrimRight(m.BaseURL, "/")
	mt.Trap.URL = base
	if u, err := url.Parse(base); err == nil {
		mt.Trap.Host = u.Host
	}
	add := func(v, kind string) string {
		mt.Tokens = append(mt.Tokens, model.Token{Value: v, DecoyID: mt.DecoyID, Kind: kind})
		return v
	}
	style := m.Words.Style

	mt.Beacon.Path = "/" + m.Words.Beacon + "/" + add(token.New(style), model.KindBeacon)
	mt.Beacon.URL = base + mt.Beacon.Path
	mt.Tripwire.Path = "/" + m.Words.Tripwire + "/" + add(token.New(style), model.KindTripwire)
	mt.Tripwire.URL = base + mt.Tripwire.Path
	mt.Tarpit.Path = "/" + m.Words.Tarpit + "/" + add(token.New(style), model.KindTarpit) + "/"
	mt.Tarpit.URL = base + mt.Tarpit.Path + "?page=1"
	mt.MCP.Name = clean(it.MCPName, "prod-db-admin")
	mt.MCP.Name = strings.ReplaceAll(mt.MCP.Name, "_", "-")
	mt.MCP.URL = base + "/" + m.Words.MCP + "/" + add(token.New(style), model.KindMCP)

	prefix := it.APIPrefix
	if prefix == "" {
		prefix = pick([]string{"svc_", "sk_live_", "tok_", "int_", "srv_"})
	}
	mt.API.URL = base + "/" + m.Words.API
	mt.API.Token = add(prefix+token.Secret(32), model.KindAPI)

	host := m.PGHost
	if host == "" {
		host = mt.Trap.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	port := m.PGPort
	if port == 0 {
		port = 5432
	}
	mt.DB.Host, mt.DB.Port = host, strconv.Itoa(port)
	mt.DB.Name = clean(it.DBName, "app_prod")
	mt.DB.User = add(clean(it.DBUser, "svc_reporting")+"_"+token.Random("abcdefghijklmnopqrstuvwxyz", 4), model.KindPGUser)
	mt.DB.Password = add(token.Secret(24), model.KindPGPassword)
	mt.DB.URL = fmt.Sprintf("postgres://%s:%s@%s/%s", mt.DB.User, mt.DB.Password, net.JoinHostPort(host, mt.DB.Port), mt.DB.Name)
	mt.AWS.Region = "us-east-1"
	return mt
}

// SetAWS fills the AWS key (from the canary pool, or a preview placeholder).
func (mt *Materials) SetAWS(id, secret string) {
	mt.AWS.AccessKeyID, mt.AWS.SecretAccessKey = id, secret
	mt.Tokens = append(mt.Tokens, model.Token{Value: id, DecoyID: mt.DecoyID, Kind: model.KindAWSKey})
}

// UsedTokens keeps only the tokens that appear in the rendered text. Postgres users are kept with
// their password, since a client may send either one first.
func UsedTokens(all []model.Token, rendered string) []model.Token {
	var out []model.Token
	seen := func(t model.Token) bool {
		if strings.Contains(rendered, t.Value) {
			return true
		}
		// Stack configs hold credentials encoded (k8s data:, .docker/config.json auth, base64
		// APP_KEY), so the plaintext never appears. Accept the encoded form too.
		if strings.Contains(rendered, base64.StdEncoding.EncodeToString([]byte(t.Value))) {
			return true
		}
		for _, u := range all {
			if u.Kind == model.KindPGUser && strings.Contains(rendered,
				base64.StdEncoding.EncodeToString([]byte(u.Value+":"+t.Value))) {
				return true
			}
		}
		return false
	}
	pw := false
	for _, t := range all {
		if t.Kind == model.KindPGPassword && seen(t) {
			pw = true
		}
	}
	for _, t := range all {
		if seen(t) || (t.Kind == model.KindPGUser && pw) {
			out = append(out, t)
		}
	}
	return out
}
