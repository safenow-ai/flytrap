package gateway

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"sync"
	"time"
)

// rewrite routes the outgoing request: same Host, X-Forwarded-* set from what the gateway saw (or
// extended, when the peer is a trusted proxy).
func (g *Gateway) rewrite(pr *httputil.ProxyRequest) {
	st := stateFrom(pr.In.Context())
	pr.SetURL(st.route.target)
	pr.Out.Host = pr.In.Host
	if st.trusted {
		xff := st.peer
		if prior := strings.Join(pr.In.Header.Values("X-Forwarded-For"), ", "); prior != "" {
			xff = prior + ", " + st.peer
		}
		pr.Out.Header.Set("X-Forwarded-For", xff)
		proto := pr.In.Header.Get("X-Forwarded-Proto")
		if proto == "" {
			proto = scheme(pr.In)
		}
		pr.Out.Header.Set("X-Forwarded-Proto", proto)
		host := pr.In.Header.Get("X-Forwarded-Host")
		if host == "" {
			host = pr.In.Host
		}
		pr.Out.Header.Set("X-Forwarded-Host", host)
	} else {
		pr.SetXForwarded()
	}
	if st.stripEnc {
		pr.Out.Header.Del("Accept-Encoding")
	}
}

func scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

// timedTransport records when the upstream round trip started and when its headers arrived.
type timedTransport struct{ rt http.RoundTripper }

func (t timedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	st := stateFrom(r.Context())
	if st != nil {
		st.upStart = time.Now()
	}
	resp, err := t.rt.RoundTrip(r)
	if st != nil {
		st.upEnd = time.Now()
	}
	return resp, err
}

type bufferPool struct{}

var bufPool = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func (bufferPool) Get() []byte  { return *(bufPool.Get().(*[]byte)) }
func (bufferPool) Put(b []byte) { bufPool.Put(&b) }

func (g *Gateway) observe(st *reqState, now time.Time) {
	if st.upStart.IsZero() || st.upEnd.IsZero() {
		return
	}
	pre := st.upStart.Sub(st.start) - st.tarpit
	post := now.Sub(st.upEnd)
	if pre < 0 {
		pre = 0
	}
	g.m.observe(st.upEnd.Sub(st.upStart), pre+post, now)
}

const maxRobots = 512 << 10

func (g *Gateway) modifyResponse(resp *http.Response) error {
	st := stateFrom(resp.Request.Context())
	if st == nil {
		return nil
	}
	if st.vd != nil && resp.StatusCode == http.StatusNotFound {
		return errServeDecoy
	}
	if st.robots {
		switch {
		case resp.StatusCode == http.StatusNotFound:
			return errServeRobots
		case resp.StatusCode == http.StatusOK && identity(resp):
			g.appendRobots(resp)
		}
	}
	if st.html && resp.StatusCode == http.StatusOK && identity(resp) && isHTML(resp) {
		if c := g.breadcrumbs.Load(); c != nil && c.html != "" {
			add := "\n" + c.html + "\n"
			resp.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(resp.Body, strings.NewReader(add)), resp.Body}
			if resp.ContentLength >= 0 {
				resp.ContentLength += int64(len(add))
				resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
			}
		}
	}
	now := time.Now()
	st.defer_(resp.StatusCode, nil)
	g.count(st, actPass, now)
	g.observe(st, now)
	return nil
}

func identity(resp *http.Response) bool {
	ce := resp.Header.Get("Content-Encoding")
	return ce == "" || strings.EqualFold(ce, "identity")
}

func isHTML(resp *http.Response) bool {
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return mt == "text/html"
}

func (g *Gateway) robotsLines() string {
	c := g.breadcrumbs.Load()
	if c == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("User-agent: *\n")
	for _, p := range c.robots {
		b.WriteString("Disallow: " + p + "\n")
	}
	return b.String()
}

// appendRobots adds the breadcrumb group to the app's own robots.txt (small, uncompressed ones only).
func (g *Gateway) appendRobots(resp *http.Response) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRobots+1))
	if err != nil || len(body) > maxRobots {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), resp.Body), resp.Body}
		return
	}
	resp.Body.Close()
	if len(body) > 0 && body[len(body)-1] != '\n' {
		body = append(body, '\n')
	}
	body = append(body, "\n"+g.robotsLines()...)
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Content-MD5")
}

func (g *Gateway) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	st := stateFrom(r.Context())
	now := time.Now()
	var mbe *http.MaxBytesError
	switch {
	case st != nil && errors.Is(err, errServeDecoy):
		g.count(st, actDecoy, now)
		g.observe(st, now)
		g.serveDecoy(w, r, st, st.vd, "upstream_404", now)
	case st != nil && errors.Is(err, errServeRobots):
		g.count(st, actPass, now)
		g.observe(st, now)
		body := g.robotsLines()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, body)
		}
		st.defer_(http.StatusNotFound, nil)
	case errors.As(err, &mbe):
		if st != nil {
			g.count(st, actPass, now)
		}
		plainText(w, http.StatusRequestEntityTooLarge, "Request Entity Too Large\n")
	default:
		if st != nil {
			g.count(st, actPass, now)
		}
		if r.Context().Err() == nil {
			g.logf("gateway: upstream error (502): %v", err)
		}
		plainText(w, http.StatusBadGateway, "Bad Gateway\n")
	}
}
