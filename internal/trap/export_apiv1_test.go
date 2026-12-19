package trap

import (
	"io/fs"
	"net/http"
)

// SPAHandler exposes the console file server for tests.
func SPAHandler(fsys fs.FS) http.Handler { return spaHandler(fsys) }
