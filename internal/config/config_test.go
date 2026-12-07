package config

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const validTOML = `
[telegram]
channel = "@test_channel"

[database]
path = "/var/lib/it-digest/state.db"

[claudecode]
npm_package = "@anthropic-ai/claude-code"
github_repo = "anthropics/claude-code"

[llm]
model      = "claude-sonnet-4-6"
max_tokens = 1024

[log]
level  = "info"
format = "json"

[[feed]]
name = "OpenAI"
url  = "https://openai.com/blog/rss.xml"
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

func TestLoadValid(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	t.Setenv(EnvAnthropicAPIKey, "anthropic-stub")
	p := writeConfig(t, validTOML)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Telegram.Channel != "@test_channel" {
		t.Errorf("channel = %q", cfg.Telegram.Channel)
	}
	if cfg.Telegram.BotToken != "tg-stub" {
		t.Errorf("bot token not overlaid: %q", cfg.Telegram.BotToken)
	}
	if cfg.LLM.APIKey != "anthropic-stub" {
		t.Errorf("api key not overlaid: %q", cfg.LLM.APIKey)
	}
	if len(cfg.Feeds) != 1 || cfg.Feeds[0].Name != "OpenAI" {
		t.Errorf("feeds = %+v", cfg.Feeds)
	}
	if cfg.LLM.TimeoutSeconds != DefaultLLMTimeoutSeconds {
		t.Errorf("timeout_seconds = %d, want %d", cfg.LLM.TimeoutSeconds, DefaultLLMTimeoutSeconds)
	}
	if cfg.ClaudeCode.GitHubToken != "" {
		t.Errorf("GitHubToken should default to empty when env unset: %q", cfg.ClaudeCode.GitHubToken)
	}
}

func TestLoadOverlaysGitHubToken(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	t.Setenv(EnvAnthropicAPIKey, "anthropic-stub")
	t.Setenv(EnvGitHubToken, "ghp_abc123")
	p := writeConfig(t, validTOML)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ClaudeCode.GitHubToken != "ghp_abc123" {
		t.Errorf("GITHUB_TOKEN not overlaid: %q", cfg.ClaudeCode.GitHubToken)
	}
}

func TestLoadMissingTelegramToken(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "")
	p := writeConfig(t, validTOML)

	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), EnvTelegramBotToken) {
		t.Fatalf("expected telegram token error, got %v", err)
	}
}

func TestLoadRejectsUnknownKey(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	bad := validTOML + "\n[unexpected]\nfoo = 1\n"
	p := writeConfig(t, bad)

	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "unknown config keys") {
		t.Fatalf("expected unknown-key error, got %v", err)
	}
}

func TestValidateForDaily(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	t.Setenv(EnvAnthropicAPIKey, "")
	p := writeConfig(t, validTOML)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.ValidateForDaily(); err == nil ||
		!strings.Contains(err.Error(), EnvAnthropicAPIKey) {
		t.Errorf("expected anthropic-key error, got %v", err)
	}

	cfg.LLM.APIKey = "anthropic-stub"
	if err := cfg.ValidateForDaily(); err != nil {
		t.Errorf("unexpected error after setting API key: %v", err)
	}
}

func TestValidateRejectsNegativeLLMTimeout(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	bad := strings.Replace(validTOML, `max_tokens = 1024`, `max_tokens = 1024
timeout_seconds = -1`, 1)
	p := writeConfig(t, bad)

	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "llm.timeout_seconds must be >= 0") {
		t.Fatalf("expected timeout error, got %v", err)
	}
}

func TestValidateRejectsBadLogLevel(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	bad := strings.Replace(validTOML, `level  = "info"`, `level  = "trace"`, 1)
	p := writeConfig(t, bad)

	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "log.level") {
		t.Fatalf("expected log.level error, got %v", err)
	}
}

func TestValidateForDailyRequiresFeeds(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	t.Setenv(EnvAnthropicAPIKey, "anthropic-stub")
	noFeeds := strings.Split(validTOML, "[[feed]]")[0]
	p := writeConfig(t, noFeeds)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.ValidateForDaily(); err == nil ||
		!strings.Contains(err.Error(), "feed") {
		t.Errorf("expected feed-required error, got %v", err)
	}
}

func TestLoadDrupalSecurityFeedURL(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")

	tests := []struct {
		name    string
		feedURL string
		wantErr string
	}{
		{name: "section absent", feedURL: "", wantErr: ""},
		{name: "https override", feedURL: "https://mirror.example.org/security/all/rss.xml", wantErr: ""},
		{name: "loopback http for fixtures", feedURL: "http://127.0.0.1:8000/feed.xml", wantErr: ""},
		{name: "localhost http for fixtures", feedURL: "http://localhost:8000/feed.xml", wantErr: ""},
		{name: "upper-case localhost", feedURL: "http://LOCALHOST:8000/feed.xml", wantErr: ""},
		{name: "ipv6 loopback", feedURL: "http://[::1]:8000/feed.xml", wantErr: ""},
		{name: "non-loopback ip rejected", feedURL: "http://10.0.0.1/feed.xml", wantErr: "drupal_security.feed_url must use https"},
		{name: "unparsable rejected", feedURL: "https://%zz/feed.xml", wantErr: "drupal_security.feed_url is not a valid URL"},
		{name: "remote http rejected", feedURL: "http://example.org/feed.xml", wantErr: "drupal_security.feed_url must use https"},
		{name: "file scheme rejected", feedURL: "file:///etc/passwd", wantErr: "drupal_security.feed_url must use https"},
		{name: "missing host rejected", feedURL: "https:///feed.xml", wantErr: "drupal_security.feed_url must include a host"},
		{name: "credentials rejected", feedURL: "https://user:secret@mirror.example.org/feed.xml", wantErr: "drupal_security.feed_url must not contain credentials"},
		{name: "query string rejected", feedURL: "https://mirror.example.org/feed.xml?token=abc", wantErr: "drupal_security.feed_url must not contain a query string or fragment"},
		{name: "fragment rejected", feedURL: "https://mirror.example.org/feed.xml#frag", wantErr: "drupal_security.feed_url must not contain a query string or fragment"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := validTOML
			if tt.feedURL != "" {
				content += "\n[drupal_security]\nfeed_url = \"" + tt.feedURL + "\"\n"
			}
			cfg, err := Load(writeConfig(t, content))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("Load: %v", err)
				}
				if cfg.DrupalSecurity.FeedURL != tt.feedURL {
					t.Errorf("feed_url = %q, want %q", cfg.DrupalSecurity.FeedURL, tt.feedURL)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestLoadTrimsDrupalFeedURL(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	cfg, err := Load(writeConfig(t, validTOML+"\n[drupal_security]\nfeed_url = \"  https://mirror.example.org/feed.xml \"\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DrupalSecurity.FeedURL != "https://mirror.example.org/feed.xml" {
		t.Errorf("feed_url = %q, want trimmed", cfg.DrupalSecurity.FeedURL)
	}
	cfg, err = Load(writeConfig(t, validTOML+"\n[drupal_security]\nfeed_url = \"   \"\n"))
	if err != nil {
		t.Fatalf("Load blank: %v", err)
	}
	if cfg.DrupalSecurity.FeedURL != "" {
		t.Errorf("blank feed_url = %q, want empty (default)", cfg.DrupalSecurity.FeedURL)
	}
}

func TestLoadRejectsUnknownDrupalSecurityKey(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	p := writeConfig(t, validTOML+"\n[drupal_security]\nenabled = true\n")
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "unknown config keys") {
		t.Fatalf("expected unknown-key error, got %v", err)
	}
}

func TestLoadAppleReleasesFeedURL(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")

	cfg, err := Load(writeConfig(t, validTOML))
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.AppleReleases.FeedURL != "" {
		t.Errorf("default feed_url = %q, want empty", cfg.AppleReleases.FeedURL)
	}

	cfg, err = Load(writeConfig(t, validTOML+"\n[apple_releases]\nfeed_url = \" http://127.0.0.1:8080/releases.rss \"\n"))
	if err != nil {
		t.Fatalf("Load loopback override: %v", err)
	}
	if cfg.AppleReleases.FeedURL != "http://127.0.0.1:8080/releases.rss" {
		t.Errorf("feed_url = %q, want trimmed override", cfg.AppleReleases.FeedURL)
	}

	_, err = Load(writeConfig(t, validTOML+"\n[apple_releases]\nfeed_url = \"http://example.org/releases.rss\"\n"))
	if err == nil || !strings.Contains(err.Error(), "apple_releases.feed_url must use https") {
		t.Errorf("remote http: err = %v", err)
	}

	_, err = Load(writeConfig(t, validTOML+"\n[apple_releases]\nenabled = true\n"))
	if err == nil || !strings.Contains(err.Error(), "unknown config keys") {
		t.Errorf("unknown key: err = %v", err)
	}
}

func TestLoadPHPURLs(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")

	cfg, err := Load(writeConfig(t, validTOML))
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.PHP.ReleasesURL != "" || cfg.PHP.AdvisoriesURL != "" {
		t.Errorf("default php urls = %q/%q, want empty", cfg.PHP.ReleasesURL, cfg.PHP.AdvisoriesURL)
	}

	cfg, err = Load(writeConfig(t, validTOML+"\n[php]\nreleases_url = \" http://localhost:8080/active.json \"\nadvisories_url = \"https://ghe.example.com/api/v3/repos/php/php-src/security-advisories\"\n"))
	if err != nil {
		t.Fatalf("Load overrides: %v", err)
	}
	if cfg.PHP.ReleasesURL != "http://localhost:8080/active.json" {
		t.Errorf("releases_url = %q, want trimmed override", cfg.PHP.ReleasesURL)
	}
	if cfg.PHP.AdvisoriesURL != "https://ghe.example.com/api/v3/repos/php/php-src/security-advisories" {
		t.Errorf("advisories_url = %q", cfg.PHP.AdvisoriesURL)
	}

	for _, tc := range []struct{ toml, want string }{
		{"releases_url = \"http://example.org/active.php\"", "php.releases_url must use https"},
		{"advisories_url = \"https://api.github.com/repos/php/php-src/security-advisories?per_page=1\"", "php.advisories_url must not contain a query string"},
		{"advisories_url = \"https://user:pw@api.github.com/x\"", "php.advisories_url must not contain credentials"},
		{"enabled = true", "unknown config keys"},
	} {
		_, err = Load(writeConfig(t, validTOML+"\n[php]\n"+tc.toml+"\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.toml, err, tc.want)
		}
	}
}

func TestLoadDistroSecurity(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")

	cfg, err := Load(writeConfig(t, validTOML))
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.UbuntuSecurity.Release != DefaultUbuntuRelease || len(cfg.UbuntuSecurity.Packages) != 0 || len(cfg.DebianSecurity.Packages) != 0 {
		t.Errorf("defaults = %+v / %+v; want noble and both disabled", cfg.UbuntuSecurity, cfg.DebianSecurity)
	}

	cfg, err = Load(writeConfig(t, validTOML+`
[ubuntu_security]
release  = " jammy "
packages = [" nginx ", "openssl", "", "php8.3"]

[debian_security]
packages = ["php8.4", "postgresql-17", "libapache2-mod-php8.4"]
feed_url = "http://127.0.0.1:9000/dsa.rdf"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.UbuntuSecurity.Release != "jammy" || strings.Join(cfg.UbuntuSecurity.Packages, ",") != "nginx,openssl,php8.3" {
		t.Errorf("ubuntu = %+v", cfg.UbuntuSecurity)
	}
	if len(cfg.DebianSecurity.Packages) != 3 || cfg.DebianSecurity.FeedURL != "http://127.0.0.1:9000/dsa.rdf" {
		t.Errorf("debian = %+v", cfg.DebianSecurity)
	}

	tooMany := make([]string, MaxWatchedPackages+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("\"p%d\"", i)
	}
	for _, tc := range []struct{ toml, want string }{
		{"[ubuntu_security]\nrelease = \"Noble Numbat\"", "ubuntu_security.release"},
		{"[ubuntu_security]\npackages = [\"NGINX\"]", "is not a source package name"},
		{"[debian_security]\npackages = [\"php8.4; rm -rf /\"]", "is not a source package name"},
		{"[debian_security]\npackages = [" + strings.Join(tooMany, ",") + "]", "max 200"},
		{"[ubuntu_security]\nnotices_url = \"https://ubuntu.com/security/notices.json?release=noble\"", "ubuntu_security.notices_url must not contain a query string"},
		{"[debian_security]\nfeed_url = \"http://example.org/dsa.rdf\"", "debian_security.feed_url must use https"},
		{"[debian_security]\nrelease = \"trixie\"", "unknown config keys"},
	} {
		_, err := Load(writeConfig(t, validTOML+"\n"+tc.toml+"\n"))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: err = %v, want %q", tc.toml, err, tc.want)
		}
	}
}

func TestDistroSecurityEnabled(t *testing.T) {
	t.Parallel()
	if (UbuntuSecurityConfig{Release: "noble"}).Enabled() || !(UbuntuSecurityConfig{Packages: []string{"nginx"}}).Enabled() {
		t.Error("UbuntuSecurityConfig.Enabled: only with a package list")
	}
	if (DebianSecurityConfig{FeedURL: "https://x"}).Enabled() || !(DebianSecurityConfig{Packages: []string{"nginx"}}).Enabled() {
		t.Error("DebianSecurityConfig.Enabled: only with a package list")
	}
	if DefaultUbuntuRelease != "noble" {
		t.Errorf("DefaultUbuntuRelease = %q", DefaultUbuntuRelease)
	}
}

func TestLoadWatchExclude(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")

	cfg, err := Load(writeConfig(t, validTOML))
	if err != nil {
		t.Fatalf("Load without [watch]: %v", err)
	}
	if len(cfg.Watch.Exclude) != 0 || cfg.Watch.Excluded("php") {
		t.Errorf("Exclude = %q without a [watch] section, want empty", cfg.Watch.Exclude)
	}

	cfg, err = Load(writeConfig(t, validTOML+"\n[watch]\nexclude = [\" php \", \"ios\"]\n"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !slices.Equal(cfg.Watch.Exclude, []string{"php", "ios"}) {
		t.Errorf("Exclude = %q, want trimmed [php ios]", cfg.Watch.Exclude)
	}
	for name, want := range map[string]bool{"php": true, "ios": true, "go": false} {
		if got := cfg.Watch.Excluded(name); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestLoadLeavesExcludeChecksToWatch pins that Load accepts wrong IDs in
// the exclusion list: only `digest watch` and `digest config-check` validate
// them, so they cannot stop `digest daily`. A value that is not a list of
// strings is still a TOML error here; TestLoadAlertIgnoresOtherSections
// covers why that cannot stop the failure alert.
func TestLoadLeavesExcludeChecksToWatch(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	cfg, err := Load(writeConfig(t, validTOML+"\n[watch]\nexclude = [\"php\", \"php\", \"  \", \"pyhton\"]\n"))
	if err != nil {
		t.Fatalf("Load rejected a malformed exclude list: %v", err)
	}
	if !slices.Equal(cfg.Watch.Exclude, []string{"php", "php", "", "pyhton"}) {
		t.Errorf("Exclude = %q, want entries trimmed and kept", cfg.Watch.Exclude)
	}
	// A value that is not a list of strings is still a TOML type error.
	if _, err := Load(writeConfig(t, validTOML+"\n[watch]\nexclude = [1]\n")); err == nil || !strings.Contains(err.Error(), "parse config") {
		t.Errorf("err = %v, want a parse error", err)
	}
}

// TestLoadRejectsUnknownWatchKey uses `disabled`, the name an earlier draft
// of this setting had, as the unknown key.
func TestLoadRejectsUnknownWatchKey(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	_, err := Load(writeConfig(t, validTOML+"\n[watch]\ndisabled = [\"php\"]\n"))
	if err == nil || !strings.Contains(err.Error(), "watch.disabled") {
		t.Fatalf("err = %v, want unknown key watch.disabled", err)
	}
}

// TestLoadAlertIgnoresOtherSections pins that `digest notify` can load a
// config that Load rejects, as long as [telegram] and [log] are usable.
func TestLoadAlertIgnoresOtherSections(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	broken := validTOML + `
[watch]
exclude = "php-security"
exlude = ["go"]

[bogus]
key = 1
`
	path := writeConfig(t, broken)
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted the broken config; the test needs one it rejects")
	}
	cfg, err := LoadAlert(path)
	if err != nil {
		t.Fatalf("LoadAlert: %v", err)
	}
	if cfg.Telegram.Channel != "@test_channel" || cfg.Telegram.BotToken != "tg-stub" || cfg.Log.Level != "info" {
		t.Errorf("LoadAlert = %+v", cfg)
	}
}

func TestLoadAlertRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		toml, token, want string
	}{
		"no token":         {"[telegram]\nchannel = \"@c\"\n", "", EnvTelegramBotToken + " env var is required"},
		"no chat":          {"[telegram]\n", "tg-stub", "telegram.channel or telegram.admin_chat is required"},
		"bad telegram":     {"[telegram]\nchannel = 1\n", "tg-stub", "parse config"},
		"not TOML at all":  {"[telegram\n", "tg-stub", "parse config"},
		"admin chat alone": {"[telegram]\nadmin_chat = \"@a\"\n", "tg-stub", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(EnvTelegramBotToken, tc.token)
			_, err := LoadAlert(writeConfig(t, tc.toml))
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("err = %v, want none", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestLoadRejectsUpperCaseKeys: the decoder matches keys regardless of case
// and picks a random winner between two spellings, so only lower case is
// accepted.
func TestLoadRejectsUpperCaseKeys(t *testing.T) {
	t.Setenv(EnvTelegramBotToken, "tg-stub")
	for _, extra := range []string{
		"\n[watch]\nexclude = [\"go\"]\nEXCLUDE = [\"php\"]\n",
		"\n[Watch]\nexclude = [\"go\"]\n",
	} {
		_, err := Load(writeConfig(t, validTOML+extra))
		if err == nil || !strings.Contains(err.Error(), "must be lower case") {
			t.Errorf("%q: err = %v, want a lower-case error", extra, err)
		}
	}
}
