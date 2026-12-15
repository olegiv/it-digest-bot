package suryphp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/ulikunitz/xz"

	"github.com/olegiv/it-digest-bot/internal/httpx"
	"github.com/olegiv/it-digest-bot/internal/releasewatch"
	"github.com/olegiv/it-digest-bot/internal/store"
	"github.com/olegiv/it-digest-bot/internal/telegram"
)

func gzipIndex(t *testing.T, text string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := io.WriteString(w, text); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func archive(t *testing.T, name, log string) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := xz.NewWriter(&b)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(w)
	if err := tw.WriteHeader(&tar.Header{Name: name, Size: int64(len(log)), Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, log); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func stanza(name, version string, data []byte) string {
	filename := version
	if _, v, ok := strings.Cut(version, ":"); ok {
		filename = v
	}
	return fmt.Sprintf("Package: %s\nVersion: %s\nDirectory: pool/main/p/%s\nChecksums-Sha256: \n %x %d %s_%s.debian.tar.xz\n\n",
		name, version, name, sha256.Sum256(data), len(data), name, filename)
}

func TestIndex(t *testing.T) {
	t.Parallel()
	a := stanza("php8.4", "8.4.28-10+debsuryorg13.1+1", []byte("a"))
	b := stanza("php8.4", "8.4.28-9+debsuryorg13.1+1", []byte("b"))
	c := stanza("php7.4", "1:7.4.33-42+debsuryorg13.1+1", []byte("c"))
	out, err := parseIndex(gzipIndex(t, a+b+c+stanza("php8.7", "8.7.0~RC1-1", []byte("d"))+"Package: php-common\nVersion: 1\n"))
	if err != nil || len(out) != 2 || out[0].version != "1:7.4.33-42+debsuryorg13.1+1" ||
		out[0].url != repository+"pool/main/p/php7.4/php7.4_7.4.33-42+debsuryorg13.1+1.debian.tar.xz" ||
		out[1].version != "8.4.28-10+debsuryorg13.1+1" {
		t.Fatalf("index = %+v, %v", out, err)
	}
	for name, body := range map[string]string{
		"empty": "Package: php-common\n", "directory": strings.Replace(a, "pool/", "../", 1),
		"filename":     strings.Replace(a, "php8.4_", "../", 1),
		"wrong branch": strings.Replace(a, "8.4.28", "8.3.28", 1),
		"too large":    strings.Replace(a, " 1 php", " 99999999 php", 1),
		"missing SHA":  strings.Replace(a, "Sha256", "Sha1", 1),
	} {
		if _, err := parseIndex(gzipIndex(t, body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := parseIndex([]byte("invalid gzip")); err == nil {
		t.Error("invalid gzip accepted")
	}
}

const (
	old84 = "8.4.28-3+debsuryorg13.1+1"
	new84 = "8.4.28-5+debsuryorg13.1+1"
	old85 = "8.5.13-4+debsuryorg13.1+1"
	new85 = "8.5.13-5+debsuryorg13.1+1"
	log84 = `php8.4 (8.4.28-5+debsuryorg13.1+1) trixie; urgency=medium

  * No-change backport to trixie.

 -- Maintainer <test@example.org>  Sun, 13 Dec 2026 18:15:35 +0100

php8.4 (8.4.28-5) unstable; urgency=medium

  * Fix build options

php8.4 (8.4.28-4) unstable; urgency=medium

  * Fix security vulnerability
    [CVE-2026-12345] in *SOAP* https://bad.example/link
   + CVE-2026-12345 followup

php8.4 (8.4.28-3) unstable; urgency=medium

  * Historical CVE-2025-99999
`
	log85 = "php8.5 (" + new85 + ") trixie; urgency=high\n  * Fix a SOAP regression\n"
)

func TestChanges(t *testing.T) {
	t.Parallel()
	p := release{name: "php8.4", version: new84}
	u, err := changes(p, old84, log84)
	if err != nil || u.Kind != security || !slices.Equal(u.IDs, []string{"CVE-2026-12345"}) ||
		strings.Contains(u.Summary, "bad.example") || strings.Contains(u.Summary, "Historical") {
		t.Fatalf("%+v %v", u, err)
	}
	for _, previous := range []string{"", "8.4.28-4+debsuryorg13.1+1"} {
		u, err := changes(p, previous, log84)
		if err != nil || u.Kind != packaging || len(u.IDs) != 0 || u.Summary != "Fix build options" {
			t.Errorf("%q = %+v %v", previous, u, err)
		}
	}
	for _, log := range []string{"", log85, "html error page"} {
		if _, err := changes(p, old84, log); err == nil {
			t.Error("accepted missing or mismatched changelog")
		}
	}
	for text, want := range map[string]string{
		"Fix a regression": regression, "Sync the SOAP DTD node fix patch with the upstream branch": fixes, "Refresh packaging": packaging,
		"Security backport": security, "https://example.test/CVE-2026-12345": security, "Fix GHSA-abcd-1234-5678": security,
	} {
		u, err := changes(p, old84, "php8.4 ("+new84+") trixie; urgency=critical\n  * "+text)
		if err != nil || u.Kind != want {
			t.Errorf("%s = %+v, %v", text, u, err)
		}
	}
}

func TestFormatBounds(t *testing.T) {
	t.Parallel()
	var updates []update
	for i := range maxBranches {
		updates = append(updates, update{
			Version: fmt.Sprintf("%02d", i) + strings.Repeat("1", maxVersion-2),
			Kind:    regression, Summary: fmt.Sprint(i) + strings.Repeat("☃ *_[x]\\!", 1000), IDs: []string{"CVE-2026-12345"},
		})
	}
	text := formatUpdates(updates)
	if len(text) > telegram.MaxMessageBytes || !utf8.ValidString(text) || !strings.Contains(text, updates[len(updates)-1].Version) ||
		!telegram.WellFormedMarkdownV2(strings.ReplaceAll(strings.ReplaceAll(text, "*Regression fix*", ""), "*SURY PHP updates for Debian 13*", "")) {
		t.Fatalf("bad message (%d bytes): %s", len(text), text)
	}
}

type fixture struct {
	data     map[string][]byte
	archives int
}

func (f *fixture) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != indexURL {
		f.archives++
	}
	data, ok := f.data[r.URL.String()]
	if !ok {
		return nil, fmt.Errorf("unexpected URL %s", r.URL)
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
}

type sender struct {
	messages []string
	fail     bool
}

func (s *sender) SendMessage(_ context.Context, _ string, text string, _ telegram.ParseMode) (int64, error) {
	if s.fail {
		return 0, errors.New("send failed")
	}
	s.messages = append(s.messages, text)
	return int64(len(s.messages)), nil
}

func TestGroupedWatch(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	f := &fixture{data: map[string][]byte{}}
	h := httpx.New(httpx.WithHTTPClient(&http.Client{Transport: f}), httpx.WithMaxRetries(0))
	log := slog.New(slog.DiscardHandler)
	src := NewSource(h, log)
	bot := &sender{}
	var out bytes.Buffer
	r := releasewatch.Runner{Sources: []releasewatch.Source{src}, Releases: st.Releases, Posts: st.Posts, Bot: bot, DryRun: true, DryOut: &out, Logger: log}
	run := func(want releasewatch.Outcome, n int) {
		t.Helper()
		result, err := r.Run(ctx)
		if err != nil || result.Count(want) != n {
			t.Fatalf("want %d %s, got %+v %v", n, want, result, err)
		}
	}
	check := func(versions, posts int) {
		t.Helper()
		history, err := st.Releases.Versions(ctx, PackageKey)
		if err != nil || len(history) != versions {
			t.Fatalf("history=%v %v", history, err)
		}
		count, err := st.Posts.Count(ctx, store.KindRelease)
		if err != nil || count != posts {
			t.Fatalf("posts=%d %v", count, err)
		}
	}
	f.data[indexURL] = gzipIndex(t, stanza("php8.4", old84, []byte("a"))+stanza("php8.5", old85, []byte("b")))
	run(releasewatch.OutcomeSeeded, 2)
	check(0, 0)
	if !strings.Contains(out.String(), "SEED sury-php") || len(bot.messages) != 0 {
		t.Fatal("bad dry seed")
	}
	r.DryRun = false
	run(releasewatch.OutcomeSeeded, 2)
	run(releasewatch.OutcomeSeen, 2)
	check(2, 0)
	if f.archives != 0 || len(bot.messages) != 1 {
		t.Fatal("seed/seen performed extra I/O")
	}

	a, b := archive(t, "debian/changelog", log84), archive(t, "./debian/changelog", log85)
	f.data[indexURL] = gzipIndex(t, stanza("php8.4", new84, a)+stanza("php8.5", new85, b))
	f.data[repository+"pool/main/p/php8.4/php8.4_"+new84+".debian.tar.xz"] = a
	url85 := repository + "pool/main/p/php8.5/php8.5_" + new85 + ".debian.tar.xz"
	f.data[url85] = make([]byte, len(b))
	if _, err := r.Run(ctx); err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("checksum failure: %v", err)
	}
	check(2, 0)
	// An invalid second branch must not post or record the first one.
	badLog := log85 + "\nphp8.5 (" + strings.Repeat("1", maxVersion+1) + ") unstable; urgency=low\n"
	invalid := archive(t, "debian/changelog", badLog)
	f.data[indexURL] = gzipIndex(t, stanza("php8.4", new84, a)+stanza("php8.5", new85, invalid))
	f.data[url85] = invalid
	if _, err := r.Run(ctx); err == nil || !strings.Contains(err.Error(), "oversized historical version") {
		t.Fatalf("invalid second changelog: %v", err)
	}
	check(2, 0)
	f.data[indexURL] = gzipIndex(t, stanza("php8.4", new84, a)+stanza("php8.5", new85, b))
	f.data[url85] = b
	r.DryRun = true
	run(releasewatch.OutcomeRendered, 1)
	check(2, 0)
	if len(bot.messages) != 1 {
		t.Fatal("dry run sent a message")
	}
	r.DryRun = false
	bot.fail = true
	if _, err := r.Run(ctx); err == nil || !strings.Contains(err.Error(), "send failed") {
		t.Fatalf("send failure: %v", err)
	}
	check(2, 0)
	bot.fail = false
	run(releasewatch.OutcomePosted, 1)
	check(4, 1)
	if len(bot.messages) != 2 {
		t.Fatal("expected a single grouped post")
	}
	for _, want := range []string{old84, old85, new84, new85, "Security", "Regression fix", `CVE\-2026\-12345`, `\*SOAP\*`} {
		if !strings.Contains(bot.messages[1], want) {
			t.Errorf("missing %s: %s", want, bot.messages[1])
		}
	}
	var n int
	if err := st.DB().QueryRowContext(ctx, "SELECT count(*) FROM releases_seen WHERE package=? AND tg_message_id=2", PackageKey).Scan(&n); err != nil || n != 2 {
		t.Fatalf("batch message IDs: %d %v", n, err)
	}
	hits := f.archives
	run(releasewatch.OutcomeSeen, 2)
	if f.archives != hits || len(bot.messages) != 2 {
		t.Fatal("duplicate fetch or post")
	}
}

func TestChangelogHighlightsRuntimeFixes(t *testing.T) {
	t.Parallel()
	p := release{name: "php8.4", version: new84}
	log := strings.Replace(log84, "Fix build options", "Fix build options\n  * Install notice\n  * Refresh docs\n  * Sync SOAP DTD node fix", 1)
	u, err := changes(p, "8.4.28-4+debsuryorg13.1+1", log)
	if err != nil || u.Kind != fixes || !strings.HasPrefix(u.Summary, "Sync SOAP") || len(u.IDs) != 0 {
		t.Fatalf("changes = %+v, %v", u, err)
	}
}

func TestEquivalentBackports(t *testing.T) {
	t.Parallel()
	text := formatUpdates([]update{
		{Version: old84, Kind: packaging, Summary: "Build fix"},
		{Version: old85, Kind: packaging, Summary: "Build fix"},
		{Version: "8.6.0-8", Kind: security, Summary: "Security backport"},
	})
	if strings.Count(text, "Build fix") != 1 || !strings.Contains(text, old84) || !strings.Contains(text, old85) ||
		strings.Index(text, "Security backport") > strings.Index(text, "Build fix") {
		t.Fatal(text)
	}
}

func TestArchiveRejectsMissingOrOversizedChangelog(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"../debian/changelog", "ignore"},
		{"debian/changelog", strings.Repeat("x", (2<<20)+1)},
	} {
		data := archive(t, tc.name, tc.body)
		p, err := parseStanza(stanza("php8.4", new84, data))
		if err != nil {
			t.Fatal(err)
		}
		f := &fixture{data: map[string][]byte{p.url: data}}
		s := NewSource(httpx.New(httpx.WithHTTPClient(&http.Client{Transport: f})), slog.New(slog.DiscardHandler))
		if _, err := s.changelog(t.Context(), p); err == nil {
			t.Errorf("accepted %s size %d", tc.name, len(tc.body))
		}
	}
}

func TestChangelogMetadataLimits(t *testing.T) {
	t.Parallel()
	p := release{name: "php8.4", version: new84}
	header := "php8.4 (" + new84 + ") trixie; urgency=medium\n"
	longVersion := strings.Repeat("1", maxVersion+1)
	log := header + "  * Refresh build\nphp8.4 (" + longVersion + ") unstable; urgency=low\n"
	if _, err := changes(p, old84, log); err == nil || strings.Contains(err.Error(), longVersion) {
		t.Errorf("expected a bounded error for a long historical version, got %v", err)
	}

	var b strings.Builder
	b.WriteString(header)
	for i := range 512 {
		fmt.Fprintf(&b, "  * CVE-2026-%04d\n", 1000+i)
	}
	b.WriteString("  * CVE-2026-1000\n")
	u, err := changes(p, old84, b.String())
	if err != nil || len(u.IDs) != 512 {
		t.Fatalf("valid boundary with duplicate: %d IDs, %v", len(u.IDs), err)
	}
	b.WriteString("  * CVE-2026-9999\n")
	if _, err := changes(p, old84, b.String()); err == nil {
		t.Error("accepted excessive unique advisory IDs")
	}
}
