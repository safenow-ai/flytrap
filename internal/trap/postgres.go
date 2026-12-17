package trap

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/NishantChandla/flytrap/internal/model"
)

const (
	pgSSLRequest    = 80877103
	pgGSSENCRequest = 80877104
	pgCancelRequest = 80877102
	pgProtocol3     = 196608
)

// servePostgres is a minimal Postgres listener: it reads the startup and password messages, records
// the attempt, and always answers with an authentication failure. It never runs a query.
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

func (s *Server) handlePG(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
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
	user, db, app := params["user"], params["database"], params["application_name"]
	// Ask for a cleartext password so the attempt shows exactly which decoy was used.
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
	if t, ok := s.lookupExact(password); ok && t.Kind == model.KindPGPassword {
		ev.DecoyID, ev.Kind = t.DecoyID, model.KindPGPassword
	} else if t, ok := s.lookupExact(user); ok && t.Kind == model.KindPGUser {
		ev.DecoyID, ev.Kind = t.DecoyID, model.KindPGUser
	}
	_, _ = s.Record(ev)
	_, _ = c.Write(pgError("28P01", `password authentication failed for user "`+user+`"`))
}
