package web

import (
	"context"
	"fmt"
	"io"
	"net/http"
)

// Stdio runs one API call without a web server, for a host that brings its own
// (the Unraid plugin). It writes the HTTP status on the first line, then the
// body, and returns a process exit code.
func (s *Server) Stdio(ctx context.Context, op string, in io.Reader, out io.Writer) int {
	h := map[string]http.HandlerFunc{"info": s.info, "scan": s.scan, "fixes": s.fixes}[op]
	if h == nil {
		return 2
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "/", in)
	if err != nil {
		return 2
	}
	w := &stdioWriter{out: out, header: http.Header{}}
	h(w, r)
	if w.status >= 300 {
		return 1
	}
	return 0
}

type stdioWriter struct {
	out    io.Writer
	header http.Header
	status int
}

func (w *stdioWriter) Header() http.Header { return w.header }

func (w *stdioWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		fmt.Fprintln(w.out, code)
	}
}

func (w *stdioWriter) Write(b []byte) (int, error) {
	w.WriteHeader(http.StatusOK)
	return w.out.Write(b)
}
