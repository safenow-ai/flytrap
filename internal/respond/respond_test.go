package respond

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/NishantChandla/flytrap/internal/model"
)

func inc(id, ip, label string, conf float64) *model.Incident {
	return &model.Incident{ID: id, SourceIP: ip, Verdict: model.Verdict{Label: label, Confidence: conf}}
}

func TestScriptAndCloudflareHooks(t *testing.T) {
	out := filepath.Join(t.TempDir(), "incident.json")
	var cfBody map[string]any
	var cfPath, cfAuth string
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfPath, cfAuth = r.URL.Path, r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &cfBody)
		_, _ = io.WriteString(w, `{"success":true}`)
	}))
	defer cf.Close()
	r := &Runner{Labels: []string{"ai_agent"}, MinConfidence: 0.6, MaxPerHour: 2, Hooks: []Hook{
		Script{Command: []string{"sh", "-c", "cat > " + out + " && echo $FLYTRAP_SOURCE_IP >> " + out}},
		Cloudflare{APIToken: "cf-token", ZoneID: "zone1", APIBase: cf.URL},
	}}
	a := inc("inc_a", "203.0.113.7", "ai_agent", 0.9)
	r.Consider(a, []byte(`{"incident":{"id":"inc_a"}}`))
	r.Consider(a, []byte(`{}`)) // once per incident per hook
	r.Wait()
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), `"inc_a"`) || !strings.Contains(string(b), "203.0.113.7") {
		t.Fatalf("script hook output: %q %v", b, err)
	}
	if cfPath != "/zones/zone1/firewall/access_rules/rules" || cfAuth != "Bearer cf-token" {
		t.Errorf("cloudflare call %s %s", cfPath, cfAuth)
	}
	if cfBody["mode"] != "block" || cfBody["configuration"].(map[string]any)["value"] != "203.0.113.7" {
		t.Errorf("cloudflare body %v", cfBody)
	}
	if len(r.Log) != 2 {
		t.Errorf("log = %v", r.Log)
	}
	// Rate limit: two runs per hour were allowed and used.
	r.Consider(inc("inc_b", "198.51.100.9", "ai_agent", 0.9), nil)
	r.Wait()
	if !strings.HasPrefix(r.Log[len(r.Log)-1], "rate-limited") {
		t.Errorf("rate limit not applied: %v", r.Log)
	}
}

func TestEligibility(t *testing.T) {
	r := &Runner{Labels: []string{"ai_agent"}, MinConfidence: 0.6}
	cases := map[string]*model.Incident{
		"private source":  inc("1", "10.0.0.8", "ai_agent", 0.9),
		"loopback source": inc("2", "127.0.0.1", "ai_agent", 0.9),
		"wrong label":     inc("3", "203.0.113.7", "human", 0.9),
		"low confidence":  inc("4", "203.0.113.7", "ai_agent", 0.4),
		"internal":        {ID: "5", SourceIP: "203.0.113.7", Internal: true, Verdict: model.Verdict{Label: "ai_agent", Confidence: 0.9}},
		"test":            {ID: "6", SourceIP: "203.0.113.7", Test: true, Verdict: model.Verdict{Label: "ai_agent", Confidence: 0.9}},
	}
	for name, in := range cases {
		if ok, _ := r.Eligible(in); ok {
			t.Errorf("%s: eligible", name)
		}
	}
	if ok, why := r.Eligible(inc("7", "203.0.113.7", "ai_agent", 0.9)); !ok {
		t.Errorf("public ai agent not eligible: %s", why)
	}
}
