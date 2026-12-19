// Package feed installs managed rules from the signed rules feed (safenow-ai/flytrap-rules).
//
// A release is bundle-<version>.tar.gz (manifest.json, rules/*.yaml, packs/*.yaml), its ed25519
// signature over the tarball's sha256 (bundle-<version>.tar.gz.sig, base64), and latest.json
// pointing at both. The client verifies the signature against keys built into the binary, checks
// the sha256s and min_flytrap, refuses downgrades unless asked (rollback, pin), installs into
// $FLYTRAP_HOME/rules/<version>/, flips `current` atomically and keeps the last 3 versions. The binary
// embeds the bundle it was released with, so a fresh install works offline. See docs/rules.md.
package feed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Limits on what the client accepts from the network.
const (
	MaxBundleSize   = 16 << 20 // compressed
	maxUnpacked     = 32 << 20
	maxFileSize     = 1 << 20
	maxFiles        = 2000
	maxSigSize      = 4 << 10
	maxLatestSize   = 64 << 10
	manifestName    = "manifest.json"
	bundleFile      = "bundle.tar.gz"
	sigFile         = "bundle.tar.gz.sig"
	versionPattern  = `^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]+$`
	bundleFileMode  = 0o644
	bundleEntryTime = 0
)

var versionRE = regexp.MustCompile(versionPattern)

// Errors callers may want to tell apart.
var (
	ErrSignature  = errors.New("bundle signature does not verify against any trusted key")
	ErrChecksum   = errors.New("bundle sha256 does not match")
	ErrDowngrade  = errors.New("refusing to downgrade")
	ErrTooNew     = errors.New("bundle needs a newer flytrap")
	ErrNoRollback = errors.New("nothing to roll back to")
)

// FileEntry is one file listed in a manifest.
type FileEntry struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	ID      string `json:"id,omitempty"`      // rules only
	Version int    `json:"version,omitempty"` // rules only
	Mode    string `json:"mode,omitempty"`    // rules only: the mode the feed ships it in
}

// Manifest is manifest.json inside a bundle.
type Manifest struct {
	Version    string      `json:"version"`
	MinFlytrap string      `json:"min_flytrap"`
	ReleasedAt time.Time   `json:"released_at"`
	Rules      []FileEntry `json:"rules"`
	Packs      []FileEntry `json:"packs"`
}

// Latest is latest.json, the feed's pointer to its newest release. It is not signed: everything it
// says is checked again against the signed bundle.
type Latest struct {
	Version    string    `json:"version"`
	URL        string    `json:"url"`
	SHA256     string    `json:"sha256"`
	SigURL     string    `json:"sig_url"`
	ReleasedAt time.Time `json:"released_at"`
	MinFlytrap string    `json:"min_flytrap,omitempty"`
	Changelog  string    `json:"changelog,omitempty"`
}

// Bundle is a verified, unpacked bundle (kept in memory; nothing from the archive is written to disk
// except the archive itself).
type Bundle struct {
	Manifest Manifest
	Files    map[string][]byte // rules/..., packs/...
	SHA256   string
}

// RuleFiles returns the bundle's rule files by path.
func (b *Bundle) RuleFiles() map[string][]byte { return b.prefixed("rules/") }

// PackFiles returns the bundle's pack files by path.
func (b *Bundle) PackFiles() map[string][]byte { return b.prefixed("packs/") }

func (b *Bundle) prefixed(p string) map[string][]byte {
	out := map[string][]byte{}
	for k, v := range b.Files {
		if strings.HasPrefix(k, p) {
			out[k] = v
		}
	}
	return out
}

// ValidVersion reports whether v is a feed version (YYYY.MM.DD.N).
func ValidVersion(v string) bool { return versionRE.MatchString(v) }

// CompareVersions compares two feed versions numerically (-1, 0, 1). Invalid versions sort first.
func CompareVersions(a, b string) int {
	pa, oka := parseFeedVersion(a)
	pb, okb := parseFeedVersion(b)
	switch {
	case !oka && !okb:
		return strings.Compare(a, b)
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := range pa {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseFeedVersion(v string) ([4]int, bool) {
	var out [4]int
	if !ValidVersion(v) {
		return out, false
	}
	for i, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// Satisfies reports whether the running flytrap version meets min_flytrap. Development builds
// (version "dev" or anything that is not x.y.z) satisfy everything.
func Satisfies(running, min string) bool {
	if min == "" {
		return true
	}
	r, ok := parseSemver(running)
	if !ok {
		return true
	}
	m, ok := parseSemver(min)
	if !ok {
		return false
	}
	for i := range r {
		if r[i] != m[i] {
			return r[i] > m[i]
		}
	}
	return true
}

func parseSemver(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// ParsePublicKey reads a base64 (standard or URL) ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := decodeB64(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key %q: want base64 of %d bytes", s, ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

func decodeB64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not base64")
}

// Verify checks a detached signature (base64 text, as in bundle-<v>.tar.gz.sig) over the tarball's
// sha256 against any of the keys, and returns the hex sha256.
func Verify(tarball, sig []byte, keys []ed25519.PublicKey) (string, error) {
	sum := sha256.Sum256(tarball)
	raw, err := decodeB64(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return "", fmt.Errorf("%w: malformed signature", ErrSignature)
	}
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, sum[:], raw) {
			return hex.EncodeToString(sum[:]), nil
		}
	}
	return "", ErrSignature
}

// Sign returns the signature file content for a tarball (used by tests and tooling).
func Sign(tarball []byte, key ed25519.PrivateKey) []byte {
	sum := sha256.Sum256(tarball)
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, sum[:])) + "\n")
}

// ParseBundle unpacks a tarball in memory and checks it against its manifest: only manifest.json,
// rules/*.yaml and packs/*.yaml; every listed file present with its sha256; nothing unlisted.
// It does not check the signature (Verify does).
func ParseBundle(tarball []byte) (*Bundle, error) {
	if len(tarball) > MaxBundleSize {
		return nil, fmt.Errorf("bundle larger than %d bytes", MaxBundleSize)
	}
	zr, err := gzip.NewReader(bytes.NewReader(tarball))
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	var manifest []byte
	total := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("bundle: %w", err)
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("bundle: %s is not a regular file", h.Name)
		}
		name := h.Name
		if err := checkEntryName(name); err != nil {
			return nil, err
		}
		if h.Size > maxFileSize {
			return nil, fmt.Errorf("bundle: %s is larger than %d bytes", name, maxFileSize)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxFileSize+1))
		if err != nil {
			return nil, fmt.Errorf("bundle: %s: %w", name, err)
		}
		if len(data) > maxFileSize {
			return nil, fmt.Errorf("bundle: %s is larger than %d bytes", name, maxFileSize)
		}
		total += len(data)
		if total > maxUnpacked || len(files) >= maxFiles {
			return nil, errors.New("bundle: too large unpacked")
		}
		if name == manifestName {
			manifest = data
			continue
		}
		if _, dup := files[name]; dup {
			return nil, fmt.Errorf("bundle: %s appears twice", name)
		}
		files[name] = data
	}
	if manifest == nil {
		return nil, errors.New("bundle: no manifest.json")
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(manifest))
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("bundle: manifest.json: %w", err)
	}
	if !ValidVersion(m.Version) {
		return nil, fmt.Errorf("bundle: manifest version %q is not YYYY.MM.DD.N", m.Version)
	}
	listed := map[string]bool{}
	for _, group := range [][]FileEntry{m.Rules, m.Packs} {
		for _, f := range group {
			data, ok := files[f.Path]
			if !ok {
				return nil, fmt.Errorf("bundle: manifest lists %s, which is missing", f.Path)
			}
			sum := sha256.Sum256(data)
			if !strings.EqualFold(hex.EncodeToString(sum[:]), f.SHA256) {
				return nil, fmt.Errorf("%w: %s", ErrChecksum, f.Path)
			}
			listed[f.Path] = true
		}
	}
	for name := range files {
		if !listed[name] {
			return nil, fmt.Errorf("bundle: %s is not listed in the manifest", name)
		}
	}
	sum := sha256.Sum256(tarball)
	return &Bundle{Manifest: m, Files: files, SHA256: hex.EncodeToString(sum[:])}, nil
}

func checkEntryName(name string) error {
	if name == manifestName {
		return nil
	}
	clean := path.Clean(name)
	dir, base := path.Split(clean)
	if clean != name || strings.HasPrefix(name, "/") || strings.Contains(name, "..") || strings.Contains(name, "\\") ||
		(dir != "rules/" && dir != "packs/") || !strings.HasSuffix(base, ".yaml") || strings.HasPrefix(base, ".") {
		return fmt.Errorf("bundle: unexpected entry %q (want manifest.json, rules/*.yaml, packs/*.yaml)", name)
	}
	return nil
}

// BuildBundle writes a deterministic tarball from a manifest and files (path -> content). The
// manifest's file lists and sha256s are filled from files. The feed repo's build tool writes the
// same format.
func BuildBundle(m Manifest, files map[string][]byte) ([]byte, Manifest, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		if err := checkEntryName(n); err != nil {
			return nil, m, err
		}
		names = append(names, n)
	}
	sort.Strings(names)
	m.Rules, m.Packs = nil, nil
	for _, n := range names {
		sum := sha256.Sum256(files[n])
		e := FileEntry{Path: n, SHA256: hex.EncodeToString(sum[:])}
		if strings.HasPrefix(n, "rules/") {
			m.Rules = append(m.Rules, e)
		} else {
			m.Packs = append(m.Packs, e)
		}
	}
	if m.Rules == nil {
		m.Rules = []FileEntry{}
	}
	if m.Packs == nil {
		m.Packs = []FileEntry{}
	}
	mj, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, m, err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	tw := tar.NewWriter(zw)
	write := func(name string, data []byte) error {
		h := &tar.Header{Name: name, Mode: bundleFileMode, Size: int64(len(data)), ModTime: time.Unix(bundleEntryTime, 0),
			Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := write(manifestName, append(mj, '\n')); err != nil {
		return nil, m, err
	}
	for _, n := range names {
		if err := write(n, files[n]); err != nil {
			return nil, m, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, m, err
	}
	if err := zw.Close(); err != nil {
		return nil, m, err
	}
	return buf.Bytes(), m, nil
}
