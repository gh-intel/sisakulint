package upstreampins

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// fake answers each request whose path and query are a key of routes with
// the body; any other request is 404. It records the requests.
type fake struct {
	srv    *httptest.Server
	routes map[string]string
	asked  []string
}

func newFake(t *testing.T, routes map[string]string) (*fake, *Client) {
	f := &fake{routes: routes}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		f.asked = append(f.asked, key)
		body, ok := f.routes[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(f.srv.Close)
	return f, newClient(f.srv.URL, f.srv.URL+"/changelog/feed/", f.srv.URL+"/advisories/feed.xml", "")
}
