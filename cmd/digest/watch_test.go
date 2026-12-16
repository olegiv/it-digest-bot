package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/spf13/cobra"

	"github.com/olegiv/it-digest-bot/internal/claudecode"
	"github.com/olegiv/it-digest-bot/internal/config"
	"github.com/olegiv/it-digest-bot/internal/gorelease"
	"github.com/olegiv/it-digest-bot/internal/httpx"
	"github.com/olegiv/it-digest-bot/internal/releasewatch"
	"github.com/olegiv/it-digest-bot/internal/store"
)

// upstream is a local test server and the number of requests it received.
type upstream struct {
	url  string
	hits *atomic.Int64
}

// countingServer serves body on every path and counts the requests.
func countingServer(t *testing.T, body []byte) upstream {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return upstream{url: srv.URL, hits: &hits}
}

func readDistroFixture(t *testing.T, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "internal", "distrosec", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func fixtureServer(t *testing.T, name string) string {
	t.Helper()
	return countingServer(t, readDistroFixture(t, name)).url
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// writeTestConfig writes a minimal valid config, with its database in a
// temp dir, followed by the extra TOML sections, and returns both paths.
func writeTestConfig(t *testing.T, extra string) (cfgPath, dbPath string) {
	t.Helper()
	dir := t.TempDir()
	dbPath = filepath.Join(dir, "state.db")
	cfgPath = filepath.Join(dir, "config.toml")
	writeFile(t, cfgPath, `
[telegram]
channel = "@test_channel"
admin_chat = "@test_admin"

[database]
path = "`+dbPath+`"

[claudecode]
npm_package = "@anthropic-ai/claude-code"
github_repo = "anthropics/claude-code"
`+extra)
	return cfgPath, dbPath
}

// excludeTOML renders a [watch] section excluding the given sources.
func excludeTOML(ids ...string) string {
	quoted := make([]string, 0, len(ids))
	for _, id := range ids {
		quoted = append(quoted, strconv.Quote(id))
	}
	return "\n[watch]\nexclude = [" + strings.Join(quoted, ", ") + "]\n"
}

// TestDistroSecuritySources pins the wiring of the opt-in distro sources:
// each runs only with a package list, the release reaches the Ubuntu
// client, each URL override reaches its own client, and the logger is set.
func TestDistroSecuritySources(t *testing.T) {
	t.Parallel()
	usn := fixtureServer(t, "ubuntu-notices-noble.json")
	dsa := fixtureServer(t, "debian-dsa-long.rdf")
	ubuntu := func(release string) config.UbuntuSecurityConfig {
		return config.UbuntuSecurityConfig{Release: release, Packages: []string{"nginx"}, NoticesURL: usn}
	}
	debian := config.DebianSecurityConfig{Packages: []string{"nginx"}, FeedURL: dsa}

	for name, tc := range map[string]struct {
		cfg   config.Config
		want  string // name/package key of each source
		fetch bool   // run Candidates against the fixtures
	}{
		"no package lists":       {config.Config{UbuntuSecurity: config.UbuntuSecurityConfig{Release: "noble", NoticesURL: usn}, DebianSecurity: config.DebianSecurityConfig{FeedURL: dsa}}, "", false},
		"ubuntu only, release":   {config.Config{UbuntuSecurity: ubuntu("jammy")}, "ubuntu-security/usn-jammy", false},
		"debian only":            {config.Config{DebianSecurity: debian}, "debian-security/dsa", true},
		"both, urls not swapped": {config.Config{UbuntuSecurity: ubuntu("noble"), DebianSecurity: debian}, "ubuntu-security/usn-noble,debian-security/dsa", true},
	} {
		var logs strings.Builder
		log := slog.New(slog.NewTextHandler(&logs, nil))
		var sources []releasewatch.Source
		for _, build := range []sourceBuilder{ubuntuSecuritySource, debianSecuritySource} {
			if s := build(&tc.cfg, httpx.New(), log); s != nil {
				sources = append(sources, s)
			}
		}
		if got := sourcePairs(t, sources); strings.Join(got, ",") != tc.want {
			t.Errorf("%s: sources = %v, want %q", name, got, tc.want)
			continue
		}
		if !tc.fetch {
			continue
		}
		for _, s := range sources {
			// A swapped URL feeds the other distro's format to the parser
			// and fails; the summary line proves the logger is wired.
			if _, err := s.Candidates(context.Background()); err != nil {
				t.Errorf("%s: %s: %v", name, s.Name(), err)
			}
			if !strings.Contains(logs.String(), `msg="security advisories" source=`+s.Name()) {
				t.Errorf("%s: %s did not log through the given logger:\n%s", name, s.Name(), logs.String())
			}
		}
	}
}

// packageKey returns the releases_seen package a source records under.
func packageKey(t *testing.T, s releasewatch.Source) string {
	t.Helper()
	switch v := s.(type) {
	case *claudecode.Source:
		return v.Package
	case *gorelease.Source:
		return gorelease.PackageKey
	case releasewatch.Seeder:
		return v.SeedPackage()
	case interface{ PackageKey() string }:
		return v.PackageKey()
	}
	t.Fatalf("%T: no known releases_seen package key", s)
	return ""
}

// allSourcesConfig configures every watch source, the opt-in distro ones
// included.
func allSourcesConfig() config.Config {
	return config.Config{
		ClaudeCode:     config.ClaudeCodeConfig{NPMPackage: "@anthropic-ai/claude-code", GitHubRepo: "anthropics/claude-code"},
		UbuntuSecurity: config.UbuntuSecurityConfig{Release: "noble", Packages: []string{"nginx"}},
		DebianSecurity: config.DebianSecurityConfig{Packages: []string{"nginx"}},
	}
}

// wantWatchSources is the run order with every source configured, as
// name/releases_seen package key. It is written out independently of
// watchSourceDefs so that a reordered or renamed source fails the test.
var wantWatchSources = []string{
	"claude-code/@anthropic-ai/claude-code",
	"go/go",
	"php/php",
	"php-security/php-security",
	"sury-php/sury-php",
	"drupal-security/drupal-security",
	"ios/ios",
	"macos/macos",
	"ubuntu-security/usn-noble",
	"debian-security/dsa",
}

func sourcePairs(t *testing.T, sources []releasewatch.Source) []string {
	t.Helper()
	pairs := make([]string, 0, len(sources))
	for _, s := range sources {
		pairs = append(pairs, s.Name()+"/"+packageKey(t, s))
	}
	return pairs
}

func TestWatchSources(t *testing.T) {
	t.Parallel()
	cfg := allSourcesConfig()
	got := sourcePairs(t, watchSources(&cfg, httpx.New(), slog.New(slog.DiscardHandler)))
	if !slices.Equal(got, wantWatchSources) {
		t.Fatalf("sources =\n  %v\nwant\n  %v", got, wantWatchSources)
	}

	// Names and package keys must be unique: two sources sharing a
	// releases_seen key would suppress each other's posts.
	names, keys := map[string]bool{}, map[string]bool{}
	for _, pair := range got {
		name, key, _ := strings.Cut(pair, "/")
		if names[name] || keys[key] {
			t.Errorf("duplicate source name or package key in %q", pair)
		}
		names[name], keys[key] = true, true
	}

	// The list's IDs are the built sources' names, in the same order.
	var wantNames []string
	for _, pair := range wantWatchSources {
		name, _, _ := strings.Cut(pair, "/")
		wantNames = append(wantNames, name)
	}
	if defNames := watchSourceNames(); !slices.Equal(defNames, wantNames) {
		t.Errorf("watchSourceNames() = %v, want %v", defNames, wantNames)
	}

	// Without package lists the opt-in distro sources do not run.
	var plain config.Config
	plain.ClaudeCode = cfg.ClaudeCode
	if got := sourcePairs(t, watchSources(&plain, httpx.New(), slog.New(slog.DiscardHandler))); !slices.Equal(got, wantWatchSources[:8]) {
		t.Errorf("default sources = %v, want %v", got, wantWatchSources[:8])
	}
}

func TestWatchSourcesExcluded(t *testing.T) {
	t.Parallel()
	// An empty exclusion list changes nothing.
	cfg := allSourcesConfig()
	cfg.Watch.Exclude = []string{}
	if got := sourcePairs(t, watchSources(&cfg, httpx.New(), slog.New(slog.DiscardHandler))); !slices.Equal(got, wantWatchSources) {
		t.Errorf("empty exclude: sources = %v, want %v", got, wantWatchSources)
	}

	for i, pair := range wantWatchSources {
		name, _, _ := strings.Cut(pair, "/")
		cfg := allSourcesConfig()
		cfg.Watch.Exclude = []string{name}
		var logs strings.Builder
		got := sourcePairs(t, watchSources(&cfg, httpx.New(), slog.New(slog.NewTextHandler(&logs, nil))))
		want := slices.Delete(slices.Clone(wantWatchSources), i, i+1)
		if !slices.Equal(got, want) {
			t.Errorf("excluded %s: sources = %v, want %v", name, got, want)
		}
		// A security source is logged at Warn: its advisories stop.
		level := "INFO"
		if strings.HasSuffix(name, "-security") {
			level = "WARN"
		}
		if line := `level=` + level + ` msg="watch source excluded" source=` + name; strings.Count(logs.String(), line) != 1 {
			t.Errorf("excluded %s: want one %q log line, got:\n%s", name, line, logs.String())
		}
	}

	// Excluding a distro source that has no package list changes nothing,
	// but is still logged.
	var plain config.Config
	plain.ClaudeCode = cfg.ClaudeCode
	plain.Watch.Exclude = []string{ubuntuSecurityID}
	var logs strings.Builder
	got := sourcePairs(t, watchSources(&plain, httpx.New(), slog.New(slog.NewTextHandler(&logs, nil))))
	if !slices.Equal(got, wantWatchSources[:8]) {
		t.Errorf("sources = %v, want %v", got, wantWatchSources[:8])
	}
	if !strings.Contains(logs.String(), `level=WARN msg="watch source excluded" source=ubuntu-security`) {
		t.Errorf("no excluded log line:\n%s", logs.String())
	}
}

func TestValidateExcludedSources(t *testing.T) {
	t.Parallel()
	for _, ok := range [][]string{nil, {}, watchSourceNames()} {
		if err := validateExcludedSources(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}

	long := strings.Repeat("x", 500)
	tooMany := make([]string, maxExcludedSources+1)
	for i := range tooMany {
		tooMany[i] = "php"
	}
	for name, tc := range map[string]struct {
		list []string
		want string
	}{
		"unknown":   {[]string{"php", "pyhton", "Go"}, `watch.exclude: unknown source ID "pyhton", "Go" (known: claude-code, go, php,`},
		"empty":     {[]string{"php", ""}, "watch.exclude: entry 2 is empty"},
		"over-long": {[]string{long}, "watch.exclude: entry 1 is longer than 64 bytes"},
		"duplicate": {[]string{"php", "go", "php"}, `watch.exclude: "php" is listed twice`},
		"too many":  {tooMany, "watch.exclude lists 65 sources (max 64)"},
		"several":   {[]string{"", "php", "php", "nope"}, `watch.exclude: entry 1 is empty; "php" is listed twice; unknown source ID "nope"`},
		// At the limits the entries pass the size checks and fail only
		// as unknown or repeated.
		"64 bytes":   {[]string{strings.Repeat("y", maxSourceIDBytes)}, `unknown source ID "` + strings.Repeat("y", maxSourceIDBytes) + `"`},
		"64 entries": {tooMany[:maxExcludedSources], `"php" is listed twice`},
		// A Cyrillic "о" is quoted in ASCII, so the error does not show
		// two identical-looking IDs.
		"look-alike": {[]string{"g\u043e"}, `unknown source ID "g\u043e"`},
	} {
		err := validateExcludedSources(tc.list)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), long) {
			t.Errorf("%s: the over-long entry is quoted back", name)
		}
	}
}

// keepDefaultLogger restores slog's default logger, which the commands
// replace through loadConfigAndLogger, and the standard log package's
// output, flags and prefix, which slog.SetDefault redirects and does not
// put back.
func keepDefaultLogger(t *testing.T) {
	t.Helper()
	prev := slog.Default()
	w, flags, prefix := log.Writer(), log.Flags(), log.Prefix()
	t.Cleanup(func() {
		slog.SetDefault(prev)
		log.SetOutput(w)
		log.SetFlags(flags)
		log.SetPrefix(prefix)
	})
}

// captureStderr runs fn with os.Stderr redirected and returns what was
// written there; the commands' loggers write to os.Stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() {
		os.Stderr = orig
	}()
	fn()
	os.Stderr = orig
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return <-done
}

// runCmd runs a subcommand and returns its stdout and stderr. args is never
// nil, so cobra does not fall back to the test binary's os.Args.
func runCmd(t *testing.T, cmd *cobra.Command, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd.SetArgs(append([]string{}, args...))
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	err = cmd.ExecuteContext(context.Background())
	return out.String(), errOut.String(), err
}

// outsideCalls records requests that tried to leave the test machine.
type outsideCalls struct {
	mu       sync.Mutex
	hosts    []string // every host except Telegram
	telegram int      // sendMessage calls answered with a fake success
}

func (o *outsideCalls) list() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.hosts)
}

func (o *outsideCalls) sends() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.telegram
}

// guardNetwork replaces http.DefaultTransport, which every httpx client
// uses, for the rest of the test. Loopback requests go through. Telegram
// gets a fake successful sendMessage reply, so a real run can post. Any
// other host is recorded and answered 404 locally (an error would be
// retried). Tests that call it must not run in parallel.
func guardNetwork(t *testing.T) *outsideCalls {
	t.Helper()
	orig := http.DefaultTransport
	calls := &outsideCalls{}
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if ip := net.ParseIP(r.URL.Hostname()); ip != nil && ip.IsLoopback() {
			return orig.RoundTrip(r)
		}
		calls.mu.Lock()
		defer calls.mu.Unlock()
		if r.URL.Host == "api.telegram.org" {
			calls.telegram++
			body := `{"ok":true,"result":{"message_id":` + strconv.Itoa(calls.telegram) + `}}`
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
		}
		calls.hosts = append(calls.hosts, r.URL.Host)
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	t.Cleanup(func() { http.DefaultTransport = orig })
	return calls
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Minimal valid upstream responses, so that a source that is not excluded
// produces output and its absence from the output means something.
const (
	phpActiveJSON = `{"8":{"8.5":{"announcement":true,"tags":["security"],"date":"19 Nov 2026","version":"8.5.13"}}}`

	phpAdvisoriesJSON = `[{"ghsa_id":"GHSA-4w77-75f9-2c8w","summary":"Test advisory","severity":"high","state":"published","published_at":"2026-11-20T08:00:00Z"}]`

	drupalFeedXML = `<?xml version="1.0" encoding="utf-8"?><rss version="2.0"><channel><title>Security advisories</title>
<item>
<title>Example Module - Moderately critical - Access bypass - SA-CONTRIB-2026-950</title>
<link>https://www.drupal.org/sa-contrib-2026-950</link>
<description>Example advisory</description>
<pubDate>Thu, 01 Oct 2026 10:00:00 +0000</pubDate>
<guid isPermaLink="false">9000050 at https://www.drupal.org</guid>
</item>
</channel></rss>`

	appleFeedXML = `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>Releases - Apple Developer</title>
<item><title>iOS 27.0.1 (24A446)</title><link>https://developer.apple.com/news/releases/?id=09282026b</link><guid>https://developer.apple.com/news/releases/?id=09282026b</guid><pubDate>Mon, 28 Sep 2026 10:00:00 PDT</pubDate><content:encoded><![CDATA[<ul><li><a href=/go/?id=ios-27_0_1-rn class=more>View release notes</a></li></ul>]]></content:encoded></item>
<item><title>macOS 27.0.1 (26A434)</title><link>https://developer.apple.com/news/releases/?id=09282026d</link><guid>https://developer.apple.com/news/releases/?id=09282026d</guid><pubDate>Mon, 28 Sep 2026 10:00:00 PDT</pubDate><content:encoded><![CDATA[<ul><li><a href=/go/?id=macos-27_0_1-rn class=more>View release notes</a></li></ul>]]></content:encoded></item>
</channel></rss>`
)

// TestWatchDryRunSkipsExcludedSource runs `digest watch --dry-run` against
// local servers for every source with a URL override. An excluded source
// must not request its upstream, the others must, and the dry run must
// write nothing. claude-code and go have no URL override, so the first two
// subtests exclude them and the network guard proves they are never
// contacted; the last subtest leaves go running as a control for the guard.
func TestWatchDryRunSkipsExcludedSource(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	t.Setenv(config.EnvGitHubToken, "")
	keepDefaultLogger(t)
	outside := guardNetwork(t)

	servers := map[string]upstream{
		"php":             countingServer(t, []byte(phpActiveJSON)),
		"php-security":    countingServer(t, []byte(phpAdvisoriesJSON)),
		"drupal-security": countingServer(t, []byte(drupalFeedXML)),
		"apple":           countingServer(t, []byte(appleFeedXML)),
		ubuntuSecurityID:  countingServer(t, readDistroFixture(t, "ubuntu-notices-noble.json")),
		debianSecurityID:  countingServer(t, readDistroFixture(t, "debian-dsa-long.rdf")),
	}
	urls := `
[drupal_security]
feed_url = "` + servers["drupal-security"].url + `"

[apple_releases]
feed_url = "` + servers["apple"].url + `"

[php]
releases_url = "` + servers["php"].url + `"
advisories_url = "` + servers["php-security"].url + `"

[ubuntu_security]
packages = ["nginx"]
notices_url = "` + servers[ubuntuSecurityID].url + `"

[debian_security]
packages = ["nginx"]
feed_url = "` + servers[debianSecurityID].url + `"
`
	run := func(t *testing.T, exclude ...string) (string, string, error) {
		t.Helper()
		for _, s := range servers {
			s.hits.Store(0)
		}
		cfgPath, db := writeTestConfig(t, excludeTOML(exclude...)+urls)
		out, _, err := runCmd(t, newWatchCmd(&rootFlags{configPath: cfgPath}), "--dry-run")
		return out, db, err
	}
	assertEmptyStore := func(t *testing.T, db string) {
		t.Helper()
		ctx := context.Background()
		st, err := store.Open(ctx, "file:"+db)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		for _, table := range []string{"releases_seen", "posts_log"} {
			var n int
			if err := st.DB().QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
				t.Fatalf("count %s: %v", table, err)
			}
			if n != 0 {
				t.Errorf("dry run wrote %d rows to %s", n, table)
			}
		}
	}

	t.Run("php-security excluded", func(t *testing.T) {
		out, db, err := run(t, "claude-code", "go", "php-security", "sury-php")
		// Not fatal: the checks below show what an exclusion bug did.
		if err != nil {
			t.Errorf("watch --dry-run: %v", err)
		}
		for name, s := range servers {
			if got := s.hits.Load(); name == "php-security" && got != 0 {
				t.Errorf("php-security is excluded but got %d requests", got)
			} else if name != "php-security" && got == 0 {
				t.Errorf("%s is not excluded but got no request", name)
			}
		}
		for _, want := range []string{"SEED php ", "SEED drupal-security ", "SEED ios ", "SEED macos "} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "php-security") {
			t.Errorf("excluded php-security appears in the output:\n%s", out)
		}
		assertEmptyStore(t, db)
		if hosts := outside.list(); len(hosts) != 0 {
			t.Errorf("requests left the machine: %v", hosts)
		}
		if n := outside.sends(); n != 0 {
			t.Errorf("a dry run sent %d Telegram messages", n)
		}
	})

	t.Run("every source excluded", func(t *testing.T) {
		var out, db string
		var err error
		logs := captureStderr(t, func() { out, db, err = run(t, watchSourceNames()...) })
		if err != nil {
			t.Errorf("watch --dry-run: %v", err)
		}
		if !strings.Contains(logs, `"level":"WARN","msg":"no watch source runs`) {
			t.Errorf("no zero-source warning in the log:\n%s", logs)
		}
		for name, s := range servers {
			if got := s.hits.Load(); got != 0 {
				t.Errorf("%s got %d requests with every source excluded", name, got)
			}
		}
		if out != "" {
			t.Errorf("output with every source excluded:\n%s", out)
		}
		assertEmptyStore(t, db)
		if hosts := outside.list(); len(hosts) != 0 {
			t.Errorf("requests left the machine: %v", hosts)
		}
		if n := outside.sends(); n != 0 {
			t.Errorf("a dry run sent %d Telegram messages", n)
		}
	})

	// Control for the guard: with go not excluded, its request to go.dev
	// is caught and answered 404, which fails the run.
	t.Run("guard catches an outside request", func(t *testing.T) {
		ids := slices.DeleteFunc(watchSourceNames(), func(id string) bool { return id == "go" })
		_, _, err := run(t, ids...)
		if err == nil {
			t.Error("watch succeeded although go.dev was unreachable")
		}
		if hosts := outside.list(); !slices.Contains(hosts, "go.dev") {
			t.Errorf("outside requests = %v, want go.dev among them", hosts)
		}
	})
}

// TestWatchExcludeRealRuns runs `digest watch` for real (not a dry run),
// with Telegram answered by the network guard, against one database twice.
// The first run excludes seven sources: only the three that ran may record
// anything, in releases_seen and posts_log. The second run drops
// php-security from the list: it resumes with its first-run notice, and
// nothing that ran before is posted again.
func TestWatchExcludeRealRuns(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	t.Setenv(config.EnvGitHubToken, "")
	keepDefaultLogger(t)
	outside := guardNetwork(t)

	// The excluded sources that have a URL override get working local
	// upstreams too, so a broken exclusion would record their rows;
	// claude-code and go would show up in the network guard instead.
	excluded := []string{claudeCodeID, "go", "php-security", "sury-php", "drupal-security", "ios", "macos"}
	urls := `
[php]
releases_url = "` + countingServer(t, []byte(phpActiveJSON)).url + `"
advisories_url = "` + countingServer(t, []byte(phpAdvisoriesJSON)).url + `"

[drupal_security]
feed_url = "` + countingServer(t, []byte(drupalFeedXML)).url + `"

[apple_releases]
feed_url = "` + countingServer(t, []byte(appleFeedXML)).url + `"

[ubuntu_security]
packages = ["nginx"]
notices_url = "` + fixtureServer(t, "ubuntu-notices-noble.json") + `"

[debian_security]
packages = ["nginx"]
feed_url = "` + fixtureServer(t, "debian-dsa-long.rdf") + `"
`
	cfgPath, db := writeTestConfig(t, excludeTOML(excluded...)+urls)
	watch := func() {
		t.Helper()
		// Not fatal: the checks below show what an exclusion bug recorded.
		if _, _, err := runCmd(t, newWatchCmd(&rootFlags{configPath: cfgPath})); err != nil {
			t.Errorf("watch: %v", err)
		}
	}
	query := func(q string) []string {
		t.Helper()
		ctx := context.Background()
		st, err := store.Open(ctx, "file:"+db)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		rows, err := st.DB().QueryContext(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var out []string
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	recorded := func() []string {
		t.Helper()
		return query("SELECT DISTINCT package FROM releases_seen ORDER BY package")
	}
	posted := func(pkg string) bool {
		t.Helper()
		for _, payload := range query("SELECT payload_json FROM posts_log") {
			if strings.Contains(payload, `"package":"`+pkg+`"`) {
				return true
			}
		}
		return false
	}

	watch()
	// The distro fixtures' nginx advisories are older than seven days, so
	// they are recorded without a post.
	if got, want := recorded(), []string{"dsa", "php", "usn-noble"}; !slices.Equal(got, want) {
		t.Errorf("first run recorded %v, want %v", got, want)
	}
	if !posted("php") {
		t.Error("the php seed notice is not in posts_log")
	}
	for _, id := range excluded {
		if posted(id) {
			t.Errorf("posts_log has a post for %q, which was excluded", id)
		}
	}
	if n := outside.sends(); n != 1 {
		t.Errorf("first run sent %d Telegram messages, want 1 (the php seed notice)", n)
	}

	// Resume php-security.
	body, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	resumed := slices.DeleteFunc(slices.Clone(excluded), func(id string) bool { return id == "php-security" })
	writeFile(t, cfgPath, strings.Replace(string(body), excludeTOML(excluded...), excludeTOML(resumed...), 1))
	watch()
	if got, want := recorded(), []string{"dsa", "php", "php-security", "usn-noble"}; !slices.Equal(got, want) {
		t.Errorf("second run recorded %v, want %v", got, want)
	}
	if !posted("php-security") {
		t.Error("the php-security seed notice is not in posts_log")
	}
	if n := outside.sends(); n != 2 {
		t.Errorf("Telegram messages after the second run = %d, want 2 (one new seed notice)", n)
	}
	if hosts := outside.list(); len(hosts) != 0 {
		t.Errorf("requests left the machine: %v", hosts)
	}
}

// TestClaudeCodeSourceWiring checks that the Claude Code source takes its
// package and repository from config, not from defaults.
func TestClaudeCodeSourceWiring(t *testing.T) {
	t.Parallel()
	cfg := config.Config{ClaudeCode: config.ClaudeCodeConfig{NPMPackage: "@example/cli", GitHubRepo: "example/cli"}}
	log := slog.New(slog.DiscardHandler)
	src, ok := claudeCodeSource(&cfg, httpx.New(), log).(*claudecode.Source)
	if !ok {
		t.Fatalf("claudeCodeSource built %T", src)
	}
	if src.Package != "@example/cli" || src.GitHubRepo != "example/cli" || src.ReleaseChannel == nil || src.GitHub == nil || src.Logger != log {
		t.Errorf("claude-code source = %+v", src)
	}
}

// TestWatchRejectsUnknownSource checks that a typo in [watch] exclude
// fails the run before the database is opened.
func TestWatchRejectsUnknownSource(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	t.Setenv(config.EnvGitHubToken, "")
	keepDefaultLogger(t)
	// If validation regressed, the run would fetch the real upstreams.
	outside := guardNetwork(t)
	cfgPath, db := writeTestConfig(t, excludeTOML("pyhton"))
	_, _, err := runCmd(t, newWatchCmd(&rootFlags{configPath: cfgPath}), "--dry-run")
	if err == nil || !strings.Contains(err.Error(), `unknown source ID "pyhton"`) {
		t.Fatalf("err = %v, want an unknown source error naming pyhton", err)
	}
	if _, statErr := os.Stat(db); !errors.Is(statErr, fs.ErrNotExist) {
		t.Errorf("database file exists after a rejected config (stat: %v)", statErr)
	}
	if hosts, n := outside.list(), outside.sends(); len(hosts) != 0 || n != 0 {
		t.Errorf("a rejected config still made requests: hosts %v, Telegram sends %d", hosts, n)
	}
}

// TestConfigExampleListsSources keeps the sample config complete: its
// [watch] exclude list shows every watch source ID, in run order, each on a
// commented line so that the sample itself excludes nothing.
func TestConfigExampleListsSources(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	path := filepath.Join(findRepoRoot(t), "config.example.toml")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	inList := false
	for line := range strings.Lines(string(body)) {
		line = strings.TrimSpace(line)
		switch {
		case line == "exclude = [":
			inList = true
		case inList && line == "]":
			inList = false
		case inList:
			id, commented := strings.CutPrefix(line, "# ")
			quoted, hasComma := strings.CutSuffix(id, ",")
			unquoted, err := strconv.Unquote(quoted)
			if !commented || !hasComma || err != nil {
				t.Errorf("sample exclude line %q: want # \"<id>\",", line)
				continue
			}
			ids = append(ids, unquoted)
		}
	}
	if !slices.Equal(ids, watchSourceNames()) {
		t.Errorf("config.example.toml exclude IDs = %v, want %v", ids, watchSourceNames())
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load sample: %v", err)
	}
	if len(cfg.Watch.Exclude) != 0 {
		t.Errorf("the sample excludes %v; it must exclude nothing", cfg.Watch.Exclude)
	}
}
