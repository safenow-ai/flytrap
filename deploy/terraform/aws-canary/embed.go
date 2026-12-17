// Package awscanary embeds the Terraform module that builds the isolated AWS canary account, so
// `flytrap aws init` can write it out.
package awscanary

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

//go:embed *.tf lambda/forwarder.py
var files embed.FS

// Vars fill terraform.tfvars.
type Vars struct {
	IngestURL    string
	IngestSecret string
	KeyCount     int
	Region       string
}

// Write copies the module into dir and writes terraform.tfvars (mode 0600: it holds the ingest secret).
func Write(dir string, v Vars) error {
	if err := fs.WalkDir(files, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := files.ReadFile(p)
		if err != nil {
			return err
		}
		out := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		return os.WriteFile(out, b, 0o644)
	}); err != nil {
		return err
	}
	tfvars := fmt.Sprintf("ingest_url    = %s\ningest_secret = %s\nkey_count     = %d\nregion        = %s\n",
		strconv.Quote(v.IngestURL), strconv.Quote(v.IngestSecret), v.KeyCount, strconv.Quote(v.Region))
	if err := os.WriteFile(filepath.Join(dir, "terraform.tfvars"), []byte(tfvars), 0o600); err != nil {
		return err
	}
	ignore := "# state holds the canary secret keys\n*.tfstate*\n.terraform/\n.build/\nterraform.tfvars\n"
	return os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(ignore), 0o644)
}
