package feed

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNPMChanges(t *testing.T) {
	recent := time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339)
	old := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			fmt.Fprint(w, `{"update_seq": 100}`)
		case r.URL.Path == "/registry/_changes":
			if r.URL.Query().Get("since") != "100" {
				fmt.Fprint(w, `{"results": [], "last_seq": 105}`)
				return
			}
			fmt.Fprint(w, `{"results": [{"seq":101,"id":"left-pad"},{"seq":102,"id":"unwatched"},
				{"seq":103,"id":"@acme/colors"},{"seq":104,"id":"@acme/colors"},{"seq":105,"id":"gone","deleted":true}],
				"last_seq": 105}`)
		case r.URL.Path == "/left-pad":
			fmt.Fprintf(w, `{"versions": {
				"1.0.0": {"_npmUser": {"name": "alice"}, "dist": {"unpackedSize": 10, "attestations": {"url": "x"}}},
				"1.0.1": {"_npmUser": {"name": "mallory"}, "scripts": {"postinstall": "node x.js"},
					"dist": {"tarball": "https://r/left-pad-1.0.1.tgz", "unpackedSize": 50}},
				"2.0.0-rc.1": {"dist": {}}},
				"time": {"1.0.0": %q, "1.0.1": %q, "2.0.0-rc.1": %q}}`, old, recent, recent)
		case r.URL.Path == "/@acme%2fcolors" || r.URL.RawPath == "/@acme%2fcolors" || strings.HasPrefix(r.URL.Path, "/@acme"):
			fmt.Fprintf(w, `{"versions": {"3.0.0": {"dist": {}}}, "time": {"3.0.0": %q}}`, old)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	watch := map[string]bool{"left-pad": true, "@acme/colors": true, "gone": true}
	f := &NPMChanges{Replicate: srv.URL + "/registry", Registry: srv.URL, Watch: func(n string) bool { return watch[n] }}
	ctx := context.Background()
	if err := f.Resume(ctx, ""); err != nil || f.Checkpoint() != "100" {
		t.Fatalf("resume from the feed's end: %v %s", err, f.Checkpoint())
	}
	rs, err := f.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("want only left-pad 1.0.1 (recent, not a pre-release), got %+v", rs)
	}
	r := rs[0]
	if r.Name != "left-pad" || r.Version != "1.0.1" || r.Publisher != "mallory" || !r.InstallScript ||
		r.Prev == nil || r.Prev.Version != "1.0.0" || r.Prev.Publisher != "alice" || !r.Prev.HasProv || r.HasProv {
		t.Fatalf("release %+v prev %+v", r, r.Prev)
	}
	if f.Checkpoint() != "105" || f.Changes != 5 || f.Watched != 2 {
		t.Fatalf("checkpoint %s changes %d watched %d", f.Checkpoint(), f.Changes, f.Watched)
	}
}

func TestPyPIRSS(t *testing.T) {
	now := time.Now().UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rss":
			fmt.Fprintf(w, `<?xml version="1.0"?><rss><channel>
<item><title>Requests 2.33.0</title><pubDate>%s</pubDate></item>
<item><title>other 1.0</title><pubDate>%s</pubDate></item>
<item><title>requests 2.34.0rc1</title><pubDate>%s</pubDate></item>
<item><title>requests 2.32.0</title><pubDate>%s</pubDate></item>
</channel></rss>`, now.Format(http.TimeFormat), now.Format(http.TimeFormat), now.Format(http.TimeFormat),
				now.Add(-2*time.Hour).Format(http.TimeFormat))
		case "/json/requests/json":
			fmt.Fprintf(w, `{"info": {"name": "requests"}, "releases": {
"2.32.0": [{"packagetype": "bdist_wheel", "size": 60000, "upload_time_iso_8601": "2026-01-01T00:00:00Z", "url": "u1", "digests": {"sha256": "aa"}}],
"2.33.0": [{"packagetype": "sdist", "size": 500000, "upload_time_iso_8601": %q, "url": "u2", "digests": {"sha256": "bb"}}],
"2.34.0rc1": []}}`, now.Format(time.RFC3339))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := &PyPIRSS{RSS: srv.URL + "/rss", JSON: srv.URL + "/json", Watch: func(n string) bool { return n == "requests" },
		Interval: time.Millisecond}
	f.Resume(now.Add(-time.Hour).Format(time.RFC3339) + "|" + now.Format(time.RFC3339))
	rs, err := f.Next(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 {
		t.Fatalf("want requests 2.33.0 only, got %+v", rs)
	}
	r := rs[0]
	if r.Version != "2.33.0" || !r.InstallScript || r.Prev == nil || r.Prev.Version != "2.32.0" || r.Prev.InstallScript ||
		r.Integrity != "sha256-bb" {
		t.Fatalf("release %+v prev %+v", r, r.Prev)
	}
	if !strings.HasPrefix(f.Checkpoint(), now.Format(time.RFC3339)) {
		t.Fatalf("checkpoint %s", f.Checkpoint())
	}
	if rs, _ := f.Next(context.Background()); len(rs) != 0 {
		t.Fatalf("items already seen came back: %+v", rs)
	}
}
