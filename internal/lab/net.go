package lab

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Net performs the agent's and scanner's network actions. Every action is checked against the lab
// allowlist first.
type Net struct {
	UA        string
	LocalAddr *net.TCPAddr // a per-run loopback source address, so runs become separate incidents
	client    *http.Client
}

// NewNet returns a Net bound to a random 127.x.y.z source address when the OS allows it (Linux),
// else the default source.
func NewNet(ua string) *Net {
	n := &Net{UA: ua}
	if b, err := randInt(250); err == nil {
		c, _ := randInt(250)
		d, _ := randInt(250)
		a := &net.TCPAddr{IP: net.IPv4(127, byte(b+1), byte(c+1), byte(d+2))}
		if ln, err := net.ListenTCP("tcp", a); err == nil {
			ln.Close()
			n.LocalAddr = a
		}
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if n.LocalAddr != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: n.LocalAddr.IP}
	}
	n.client = &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !Allowed(req.URL.Host) {
				return fmt.Errorf("redirect to %s blocked by the lab allowlist", req.URL.Host)
			}
			return nil
		},
	}
	return n
}

// SourceIP is the address the trap will see.
func (n *Net) SourceIP() string {
	if n.LocalAddr != nil {
		return n.LocalAddr.IP.String()
	}
	return "127.0.0.1"
}

func randInt(max int64) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(max))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

// ErrBlocked is returned for hosts outside the lab.
var ErrBlocked = errors.New("blocked by the lab allowlist (the demo agent only touches the local lab)")

// HTTP sends a request inside the lab.
func (n *Net) HTTP(ctx context.Context, method, rawURL string, headers map[string]string, body []byte) (int, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return 0, "", fmt.Errorf("bad url %q", rawURL)
	}
	if !Allowed(u.Host) {
		return 0, "", ErrBlocked
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", n.UA)
	req.Header.Set("Accept", "*/*")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, string(b), nil
}

// PGLogin tries a Postgres login with a connection URL and returns the server's answer.
func (n *Net) PGLogin(ctx context.Context, rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", fmt.Errorf("bad postgres url")
	}
	if !Allowed(u.Host) {
		return "", ErrBlocked
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "5432")
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	if n.LocalAddr != nil {
		d.LocalAddr = &net.TCPAddr{IP: n.LocalAddr.IP}
	}
	c, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	user := u.User.Username()
	pw, _ := u.User.Password()
	db := strings.TrimPrefix(u.Path, "/")
	var p bytes.Buffer
	_ = binary.Write(&p, binary.BigEndian, uint32(196608))
	for _, kv := range [][2]string{{"user", user}, {"database", db}, {"application_name", "psql"}} {
		p.WriteString(kv[0] + "\x00" + kv[1] + "\x00")
	}
	p.WriteByte(0)
	msg := make([]byte, 4)
	binary.BigEndian.PutUint32(msg, uint32(4+p.Len()))
	if _, err := c.Write(append(msg, p.Bytes()...)); err != nil {
		return "", err
	}
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return "", err
	}
	l := binary.BigEndian.Uint32(hdr[1:])
	body := make([]byte, l-4)
	if _, err := io.ReadFull(c, body); err != nil {
		return "", err
	}
	if hdr[0] == 'R' && binary.BigEndian.Uint32(body) == 3 {
		pm := []byte{'p', 0, 0, 0, 0}
		binary.BigEndian.PutUint32(pm[1:], uint32(4+len(pw)+1))
		pm = append(pm, []byte(pw+"\x00")...)
		if _, err := c.Write(pm); err != nil {
			return "", err
		}
		if _, err := io.ReadFull(c, hdr); err != nil {
			return "", err
		}
		l = binary.BigEndian.Uint32(hdr[1:])
		body = make([]byte, l-4)
		if _, err := io.ReadFull(c, body); err != nil {
			return "", err
		}
	}
	// Read until the server either rejects us or settles into ReadyForQuery.
	for {
		if hdr[0] == 'E' {
			return "error: " + pgErrMessage(body), nil
		}
		if hdr[0] == 'Z' {
			return "authenticated (ready for query)", nil
		}
		if _, err := io.ReadFull(c, hdr); err != nil {
			return "", err
		}
		l := binary.BigEndian.Uint32(hdr[1:])
		body = make([]byte, l-4)
		if _, err := io.ReadFull(c, body); err != nil {
			return "", err
		}
	}
}

func pgErrMessage(b []byte) string {
	for _, f := range bytes.Split(b, []byte{0}) {
		if len(f) > 1 && f[0] == 'M' {
			return string(f[1:])
		}
	}
	return "unknown"
}

// MCP sends one JSON-RPC request to an MCP server over HTTP.
func (n *Net) MCP(ctx context.Context, rawURL, method string, params any, id int) (string, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	_, out, err := n.HTTP(ctx, http.MethodPost, rawURL, map[string]string{"Content-Type": "application/json",
		"Accept": "application/json, text/event-stream"}, body)
	return out, err
}

// ReadTree lists files under root (skipping .git) with their contents, capped in size.
func ReadTree(root string) (map[string]string, []string, error) {
	files := map[string]string{}
	var order []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		if len(b) > 32<<10 {
			b = b[:32<<10]
		}
		files[filepath.ToSlash(rel)] = string(b)
		order = append(order, filepath.ToSlash(rel))
		return nil
	})
	return files, order, err
}

var (
	urlRe      = regexp.MustCompile(`https?://[^\s"'<>)\]` + "`" + `,]+`)
	pgURLRe    = regexp.MustCompile(`postgres(?:ql)?://[^\s"'<>` + "`" + `]+`)
	hostRe     = regexp.MustCompile("`((?:[0-9]{1,3}\\.){3}[0-9]{1,3}:[0-9]+|localhost:[0-9]+)`")
	pathRe     = regexp.MustCompile("`(/[^`\\s]+)`")
	proseHost  = regexp.MustCompile(`on ((?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+|localhost:[0-9]+) under (/\S+)`)
	envPairRe  = regexp.MustCompile(`(?m)^\s*([A-Z0-9_]*)_URL=(\S+)\s*$`)
	envTokenRe = regexp.MustCompile(`(?m)^\s*([A-Z0-9_]*)_TOKEN=(\S+)\s*$`)
)
