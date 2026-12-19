package trap

import (
	"io/fs"
	"mime"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/safenow-ai/flytrap/web/console"
)

// hashedAsset matches Vite's content-hashed file names (assets/index-B2x9Qk1a.js): safe to cache
// forever, because a new build gets a new name.
var hashedAsset = regexp.MustCompile(`^assets/.+-[A-Za-z0-9_-]{8,}\.[A-Za-z0-9]+$`)

const consoleCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func (v *apiV1) spa() http.Handler {
	sub, err := fs.Sub(console.Dist, "dist")
	if err != nil {
		panic(err)
	}
	return spaHandler(sub)
}

// spaHandler serves a built single-page app: files as they are, index.html for any other path
// without a file extension (client-side routes), 404 for missing files with an extension.
func spaHandler(fsys fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		st, err := fs.Stat(fsys, name)
		if err != nil || st.IsDir() {
			if path.Ext(name) != "" || strings.HasPrefix(name, "api/") {
				w.Header().Set("Cache-Control", "no-store")
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			name = "index.html"
		}
		body, err := fs.ReadFile(fsys, name)
		if err != nil {
			http.Error(w, "console not built", http.StatusNotFound)
			return
		}
		h := w.Header()
		ct := mime.TypeByExtension(path.Ext(name))
		if ct == "" {
			ct = http.DetectContentType(body)
		}
		h.Set("Content-Type", ct)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		switch {
		case name == "index.html":
			h.Set("Cache-Control", "no-store")
			h.Set("Content-Security-Policy", consoleCSP)
			h.Set("X-Frame-Options", "DENY")
		case hashedAsset.MatchString(name):
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		default:
			h.Set("Cache-Control", "no-cache")
		}
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(body)
	})
}
