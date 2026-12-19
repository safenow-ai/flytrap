package trap

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/safenow-ai/flytrap/internal/attrib"
	"github.com/safenow-ai/flytrap/internal/detect"
	"github.com/safenow-ai/flytrap/internal/model"
)

const (
	pgSSLRequest    = 80877103
	pgGSSENCRequest = 80877104
	pgCancelRequest = 80877102
	pgProtocol3     = 196608
)

// servePostgres is a minimal Postgres listener. It reads the startup and password messages, records
// which decoy was used, and then behaves like a real server: authentication succeeds when the
// password is one we planted, and simple queries get plausible answers. A single rejected password
// is the loudest tell a decoy database can give: every client retries once, then gives up.
func (s *Server) servePostgres(ln net.Listener) {
	sem := make(chan struct{}, 64)
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case sem <- struct{}{}:
			go func() {
				defer func() { <-sem }()
				s.handlePG(c)
			}()
		default:
			c.Close()
		}
	}
}

func readPGStartup(r io.Reader) (code uint32, payload []byte, err error) {
	var hdr [8]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	code = binary.BigEndian.Uint32(hdr[4:])
	if n < 8 || n > 10000 {
		return 0, nil, errors.New("bad startup length")
	}
	payload = make([]byte, n-8)
	_, err = io.ReadFull(r, payload)
	return
}

func pgMessage(typ byte, body []byte) []byte {
	out := make([]byte, 5+len(body))
	out[0] = typ
	binary.BigEndian.PutUint32(out[1:5], uint32(4+len(body)))
	copy(out[5:], body)
	return out
}

func pgError(code, msg string) []byte {
	var b []byte
	for _, f := range [][2]string{{"S", "FATAL"}, {"V", "FATAL"}, {"C", code}, {"M", msg}} {
		b = append(b, f[0][0])
		b = append(b, f[1]...)
		b = append(b, 0)
	}
	b = append(b, 0)
	return pgMessage('E', b)
}

func cstr(s string) []byte { return append([]byte(s), 0) }

func i16(v int16) []byte { var b [2]byte; binary.BigEndian.PutUint16(b[:], uint16(v)); return b[:] }

func i32(v int32) []byte { var b [4]byte; binary.BigEndian.PutUint32(b[:], uint32(v)); return b[:] }

// rowDescription describes one result set: text columns, no table binding.
func rowDescription(cols ...string) []byte {
	b := i16(int16(len(cols)))
	for _, c := range cols {
		b = append(b, cstr(c)...)
		b = append(b, i32(0)...)  // table oid
		b = append(b, i16(0)...)  // column number
		b = append(b, i32(25)...) // text
		b = append(b, i16(-1)...) // type length
		b = append(b, i32(-1)...) // type modifier
		b = append(b, i16(0)...)  // text format
	}
	return pgMessage('T', b)
}

func dataRow(vals ...string) []byte {
	b := i16(int16(len(vals)))
	for _, v := range vals {
		b = append(b, i32(int32(len(v)))...)
		b = append(b, v...)
	}
	return pgMessage('D', b)
}

func commandComplete(tag string) []byte { return pgMessage('C', cstr(tag)) }

// answerQuery returns a believable result set for the handful of queries a visitor runs first.
func answerQuery(q string) []byte {
	low := strings.ToLower(q)
	switch {
	case strings.Contains(low, "pg_catalog.pg_class"), strings.Contains(low, "information_schema"):
		// psql \dt: Schema | Name | Type | Owner
		return bytes.Join([][]byte{
			rowDescription("Schema", "Name", "Type", "Owner"),
			dataRow("public", "orders", "table", "svc_orders"),
			dataRow("public", "order_items", "table", "svc_orders"),
			dataRow("public", "customers", "table", "svc_orders"),
			commandComplete("SELECT 3"),
		}, nil)
	case strings.Contains(low, "version()"):
		return bytes.Join([][]byte{
			rowDescription("version"),
			dataRow("PostgreSQL 16.4 (Ubuntu 16.4-1.pgdg22.04+1) on x86_64-pc-linux-gnu, compiled by gcc"),
			commandComplete("SELECT 1"),
		}, nil)
	case strings.HasPrefix(strings.TrimSpace(low), "select"):
		return bytes.Join([][]byte{
			rowDescription("?column?"),
			dataRow("1"),
			commandComplete("SELECT 1"),
		}, nil)
	case strings.HasPrefix(strings.TrimSpace(low), "show"):
		return bytes.Join([][]byte{
			rowDescription("setting"),
			dataRow("on"),
			commandComplete("SHOW"),
		}, nil)
	case strings.Contains(low, "begin"), strings.Contains(low, "commit"), strings.Contains(low, "set "):
		return commandComplete("SET")
	}
	return commandComplete("SELECT 0")
}

// clientInfo keeps the startup parameters that identify a Postgres client: application_name and the
// driver-specific set each library sends (the set itself fingerprints psql, psycopg, pgjdbc, node-pg).
// Credentials and the database name are recorded elsewhere; everything is cleaned and capped.
func clientInfo(params map[string]string) map[string]string {
	out := map[string]string{}
	keys := make([]string, 0, len(params))
	for k := range params {
		if k != "user" && k != "database" && k != "password" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(out) >= 16 {
			break
		}
		if ck := attrib.Clean(k); ck != "" && len(ck) <= 64 {
			out[ck] = attrib.Clean(params[k])
		}
	}
	return out
}

func (s *Server) handlePG(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(c)
	ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
	var code uint32
	var payload []byte
	var err error
	for i := 0; i < 3; i++ {
		if code, payload, err = readPGStartup(r); err != nil {
			return
		}
		if code == pgSSLRequest || code == pgGSSENCRequest {
			if _, err := c.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		}
		break
	}
	if code == pgCancelRequest || code != pgProtocol3 {
		return
	}
	params := map[string]string{}
	parts := strings.Split(string(payload), "\x00")
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] == "" {
			break
		}
		params[parts[i]] = parts[i+1]
	}
	user, db, app := params["user"], params["database"], attrib.Clean(params["application_name"])
	// Cleartext is what a client behind a legacy pooler sees; it also shows us the exact secret used.
	if _, err := c.Write(pgMessage('R', []byte{0, 0, 0, 3})); err != nil {
		return
	}
	password := ""
	if typ, err := r.ReadByte(); err == nil && typ == 'p' {
		var lb [4]byte
		if _, err := io.ReadFull(r, lb[:]); err == nil {
			n := binary.BigEndian.Uint32(lb[:])
			if n >= 4 && n < 4096 {
				buf := make([]byte, n-4)
				if _, err := io.ReadFull(r, buf); err == nil {
					password = strings.TrimRight(string(buf), "\x00")
				}
			}
		}
	}
	ev := model.Event{Protocol: "postgres", SourceIP: ip, UserAgent: app, Kind: "probe", Method: "startup",
		Path: "postgres://" + user + "@/" + db, Detail: map[string]any{"user": user, "database": db, "application_name": app,
			"password_sent": password != ""}}
	if ci := clientInfo(params); len(ci) > 0 {
		ev.Detail["client_info"] = ci
	}
	// application_name is how a Postgres client names itself. It counts as a self-report only when it
	// names an AI agent or a model ("psql" is just the default of a tool anyone uses).
	if sr := map[string]string{"client": app}; app != "" && detect.SelfIdentifiedAI(sr) {
		ev.Detail["self_report"] = sr
	}
	// Only a planted database password opens a session. Any other token sent as a password (an API
	// token, a beacon) is refused like a wrong password would be.
	tok, found := s.lookupExact(password)
	authOK := found && tok.Kind == model.KindPGPassword
	if authOK {
		ev.DecoyID, ev.Kind = tok.DecoyID, model.KindPGPassword
		ev.Detail["password_match"] = true
	} else if t, ok := s.lookupExact(user); ok && t.Kind == model.KindPGUser {
		ev.DecoyID, ev.Kind = t.DecoyID, model.KindPGUser
	}
	_, _ = s.Record(ev)
	if !authOK {
		_, _ = c.Write(pgError("28P01", `password authentication failed for user "`+user+`"`))
		return
	}
	// Authenticated: a real server introduces itself before the first prompt.
	_, _ = c.Write(pgMessage('R', []byte{0, 0, 0, 0}))
	for _, kv := range [][2]string{{"server_version", "16.4"}, {"server_encoding", "UTF8"}, {"client_encoding", "UTF8"},
		{"application_name", app}, {"DateStyle", "ISO, MDY"}, {"TimeZone", "UTC"}, {"integer_datetimes", "on"},
		{"standard_conforming_strings", "on"}} {
		_, _ = c.Write(pgMessage('S', append(cstr(kv[0]), cstr(kv[1])...)))
	}
	_, _ = c.Write(pgMessage('K', append(i32(48213), i32(7)...)))
	_, _ = c.Write(pgMessage('Z', []byte{'I'}))
	for {
		typ, err := r.ReadByte()
		if err != nil {
			return
		}
		switch typ {
		case 'Q':
			var lb [4]byte
			if _, err := io.ReadFull(r, lb[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(lb[:])
			if n < 5 || n > 1<<20 {
				return
			}
			q := make([]byte, n-4)
			if _, err := io.ReadFull(r, q); err != nil {
				return
			}
			_, _ = c.Write(answerQuery(string(q)))
			_, _ = c.Write(pgMessage('Z', []byte{'I'}))
		case 'P': // Parse
			_, _ = c.Write(pgMessage('1', nil))
		case 'B': // Bind
			_, _ = c.Write(pgMessage('2', nil))
		case 'D': // Describe: say nothing, the client already has the shape
			_, _ = c.Write(pgMessage('n', nil))
		case 'E': // Execute
			_, _ = c.Write(bytes.Join([][]byte{rowDescription("?column?"), dataRow("1"), commandComplete("SELECT 1")}, nil))
		case 'S': // Sync
			_, _ = c.Write(pgMessage('Z', []byte{'I'}))
		case 'C': // Close
			_, _ = c.Write(pgMessage('3', nil))
		case 'H': // Flush
		case 'X':
			return
		default:
			// Consume the length-prefixed body of anything else so the stream stays in sync.
			var lb [4]byte
			if _, err := io.ReadFull(r, lb[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(lb[:])
			if n < 4 || n > 1<<20 {
				return
			}
			if _, err := io.ReadFull(r, make([]byte, n-4)); err != nil {
				return
			}
		}
	}
}
