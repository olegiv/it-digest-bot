package claudecode

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/olegiv/it-digest-bot/internal/httpx"
)

func nopSleep(_ context.Context, _ time.Duration) error { return nil }

func testHTTP() *httpx.Client {
	return httpx.New(httpx.WithSleep(nopSleep), httpx.WithMaxRetries(0))
}

// writeBody writes a stub response. A failed write surfaces as an error in
// the client under test, so the write error itself is not checked.
func writeBody(w http.ResponseWriter, body string) {
	_, _ = io.WriteString(w, body)
}

func TestChannelClientDefaults(t *testing.T) {
	t.Parallel()
	if got := NewChannelClient(testHTTP()).baseURL; got != DefaultChannelBaseURL {
		t.Errorf("baseURL = %q, want %q", got, DefaultChannelBaseURL)
	}
	if DefaultChannelBaseURL != "https://downloads.claude.ai/claude-code-releases" || LatestChannel != "latest" {
		t.Errorf("channel = %s/%s", DefaultChannelBaseURL, LatestChannel)
	}
}

func TestChannelFetchLatest(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/claude-code-releases/latest" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("Authorization header sent: %q", got)
		}
		writeBody(w, "2.1.340\n")
	}))
	defer srv.Close()

	// A trailing slash on the base URL does not double the separator.
	c := NewChannelClient(testHTTP()).WithBaseURL(srv.URL + "/claude-code-releases/")
	v, err := c.FetchLatest(context.Background())
	if err != nil {
		t.Fatalf("FetchLatest: %v", err)
	}
	if v != "2.1.340" {
		t.Errorf("version = %q, want 2.1.340", v)
	}
}

func TestChannelFetchLatestRejects(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		status  int
		body    string
		wantErr string
	}{
		{"http 500", http.StatusInternalServerError, "boom", "http 500"},
		{"http 404", http.StatusNotFound, "", "http 404"},
		{"empty", http.StatusOK, "", `not a version: ""`},
		{"whitespace only", http.StatusOK, " \n", `not a version: ""`},
		{"leading v", http.StatusOK, "v2.1.340", `not a version: "v2.1.340"`},
		{"two parts", http.StatusOK, "2.1", `not a version: "2.1"`},
		{"prerelease", http.StatusOK, "2.1.340-beta.1", `not a version: "2.1.340-beta.1"`},
		{"two lines", http.StatusOK, "2.1.340\n2.1.341\n", `not a version: "2.1.340\n2.1.341"`},
		{"control characters", http.StatusOK, "2.1.340\x1b[2J", `not a version: "2.1.340\x1b[2J"`},
		{"html", http.StatusOK, "<html><body>2.1.340 is the latest release</body></html>", `not a version: "<html><body>2.1.340 is the lates"…`},
		{"over the cap", http.StatusOK, strings.Repeat("9", maxChannelBody+1), "response exceeds 256 bytes"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				writeBody(w, tc.body)
			}))
			defer srv.Close()

			v, err := NewChannelClient(testHTTP()).WithBaseURL(srv.URL).FetchLatest(context.Background())
			if err == nil {
				t.Fatalf("FetchLatest = %q, want an error containing %q", v, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %q, want it to contain %q", err, tc.wantErr)
			}
			if strings.ContainsAny(err.Error(), "\x1b\n") {
				t.Errorf("error carries raw control characters: %q", err)
			}
		})
	}
}
