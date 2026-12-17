package awscanary

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "canary")
	if err := Write(dir, Vars{IngestURL: "https://trap.example.com/hooks/cloudtrail", IngestSecret: "sek\"ret", KeyCount: 3, Region: "eu-west-1"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"main.tf", "variables.tf", "outputs.tf", "versions.tf", "lambda/forwarder.py", ".gitignore"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "terraform.tfvars"))
	if !strings.Contains(string(b), `ingest_secret = "sek\"ret"`) || !strings.Contains(string(b), "key_count     = 3") {
		t.Errorf("tfvars:\n%s", b)
	}
	st, _ := os.Stat(filepath.Join(dir, "terraform.tfvars"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("tfvars mode %v", st.Mode())
	}
	main, _ := os.ReadFile(filepath.Join(dir, "main.tf"))
	if !strings.Contains(string(main), `Effect = "Deny", Action = "*", Resource = "*"`) {
		t.Error("deny-all policy missing")
	}
}
