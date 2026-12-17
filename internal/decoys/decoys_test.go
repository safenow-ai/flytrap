package decoys

import (
	"strings"
	"testing"

	"github.com/NishantChandla/flytrap/internal/model"
)

func TestMintIsUniqueAndNative(t *testing.T) {
	m := Minter{BaseURL: "https://ops.example.com/", PGHost: "db.example.com", PGPort: 5432, Words: NewWords()}
	a := m.Mint(Item{Type: model.TypeAPIToken, DBName: "payments-prod", DBUser: "svc payments", APIPrefix: "pay_live_"})
	b := m.Mint(Item{Type: model.TypeAPIToken})
	if a.DecoyID == b.DecoyID || a.API.Token == b.API.Token || a.Beacon.URL == b.Beacon.URL {
		t.Fatal("materials repeat")
	}
	if !strings.HasPrefix(a.Beacon.URL, "https://ops.example.com/") || !strings.HasPrefix(a.API.Token, "pay_live_") {
		t.Errorf("materials = %+v", a)
	}
	if a.DB.Name != "payments_prod" || !strings.HasPrefix(a.DB.User, "svc_payments_") || !strings.Contains(a.DB.URL, "@db.example.com:5432/payments_prod") {
		t.Errorf("db = %+v", a.DB)
	}
	for _, s := range []string{a.Beacon.URL, a.Tripwire.URL, a.MCP.URL, a.API.URL, a.DB.URL} {
		if strings.Contains(strings.ToLower(s), "flytrap") {
			t.Errorf("shared fingerprint in %s", s)
		}
	}
	used := UsedTokens(a.Tokens, "X="+a.DB.URL)
	kinds := map[string]bool{}
	for _, tk := range used {
		kinds[tk.Kind] = true
	}
	if len(used) != 2 || !kinds[model.KindPGPassword] || !kinds[model.KindPGUser] {
		t.Errorf("used tokens = %+v", used)
	}
	if w, ok := ParseWords(m.Words.JSON()); !ok || w != m.Words {
		t.Error("words do not round-trip")
	}
}
