// Package config loads and validates the service's TOML configuration and
// overlays secrets from environment variables.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/olegiv/it-digest-bot/internal/pkgname"
)

const (
	EnvTelegramBotToken = "TELEGRAM_BOT_TOKEN"
	EnvAnthropicAPIKey  = "ANTHROPIC_API_KEY"
	EnvGitHubToken      = "GITHUB_TOKEN"
)

// Config is the full parsed configuration.
type Config struct {
	Telegram       TelegramConfig       `toml:"telegram"`
	Database       DatabaseConfig       `toml:"database"`
	Watch          WatchConfig          `toml:"watch"`
	ClaudeCode     ClaudeCodeConfig     `toml:"claudecode"`
	DrupalSecurity DrupalSecurityConfig `toml:"drupal_security"`
	AppleReleases  AppleReleasesConfig  `toml:"apple_releases"`
	PHP            PHPConfig            `toml:"php"`
	UbuntuSecurity UbuntuSecurityConfig `toml:"ubuntu_security"`
	DebianSecurity DebianSecurityConfig `toml:"debian_security"`
	LLM            LLMConfig            `toml:"llm"`
	Log            LogConfig            `toml:"log"`
	Digest         DigestConfig         `toml:"digest"`
	Feeds          []FeedConfig         `toml:"feed"`
}

type TelegramConfig struct {
	Channel   string `toml:"channel"`
	AdminChat string `toml:"admin_chat"` // optional; falls back to Channel for OnFailure alerts
	BotToken  string `toml:"-"`          // from env only
}

type DatabaseConfig struct {
	Path string `toml:"path"`
}

// WatchConfig tunes `digest watch` as a whole. Exclude is an exclusion
// list: a source named in it is skipped (e.g. "php-security"). Without the
// list nothing is excluded; the Ubuntu and Debian sources still need their
// package lists. Load only trims the entries. They are validated in
// cmd/digest, by `digest watch` and `digest config-check` alone, because
// config must not import the feed clients, and so that a wrong ID never
// stops `digest daily`. A value that is not a list of strings is still a
// TOML error in Load, like any other; the failure alert reads only
// [telegram] and [log] (LoadAlert), so even that cannot stop it.
type WatchConfig struct {
	Exclude []string `toml:"exclude"`
}

// Excluded reports whether the exclusion list names the source.
func (w WatchConfig) Excluded(name string) bool {
	return slices.Contains(w.Exclude, name)
}

type ClaudeCodeConfig struct {
	NPMPackage  string `toml:"npm_package"`
	GitHubRepo  string `toml:"github_repo"`
	GitHubToken string `toml:"-"` // optional, from GITHUB_TOKEN env
}

// DrupalSecurityConfig tunes the drupal.org security advisory source of
// `digest watch`. The source is on by default (`[watch] exclude` can skip
// it); the only setting overrides the feed URL (empty = the combined
// core+contrib+PSA feed built into the source). Plain http is accepted only
// for localhost or a loopback address, so a fixture can be served locally
// for testing; credentials, query strings and fragments are rejected (see
// validateFeedURL).
type DrupalSecurityConfig struct {
	FeedURL string `toml:"feed_url"`
}

// AppleReleasesConfig tunes the stable iOS/macOS release sources of
// `digest watch`. They are on by default (`[watch] exclude` can skip them);
// the only setting overrides the Apple Developer releases feed URL (empty =
// the built-in default), with the same rules as
// DrupalSecurityConfig.FeedURL.
type AppleReleasesConfig struct {
	FeedURL string `toml:"feed_url"`
}

// PHPConfig tunes the PHP release and PHP security advisory sources of
// `digest watch`. Both sources are on by default (`[watch] exclude` can skip
// them); the settings only override the php.net active-branches endpoint and
// the GitHub php/php-src security advisories endpoint (empty = the built-in
// defaults), with the same rules as DrupalSecurityConfig.FeedURL.
// GITHUB_TOKEN is sent to the advisories endpoint only when it is
// https://api.github.com.
type PHPConfig struct {
	ReleasesURL   string `toml:"releases_url"`
	AdvisoriesURL string `toml:"advisories_url"`
}

// UbuntuSecurityConfig enables Ubuntu Security Notice alerts in
// `digest watch`. The source runs only when Packages is non-empty: notices
// of Release that touch one of these source packages (e.g. "nginx",
// "openssl", "php8.3") are posted, local issues included.
// NoticesURL overrides the API endpoint, with the same rules as
// DrupalSecurityConfig.FeedURL.
type UbuntuSecurityConfig struct {
	Release    string   `toml:"release"`
	Packages   []string `toml:"packages"`
	NoticesURL string   `toml:"notices_url"`
}

// DefaultUbuntuRelease is Ubuntu 24.04 LTS (pkgname.DefaultUbuntuRelease).
const DefaultUbuntuRelease = pkgname.DefaultUbuntuRelease

// Enabled reports whether the Ubuntu source is configured, i.e. has a
// package list. `[watch] exclude` can still skip it.
func (c UbuntuSecurityConfig) Enabled() bool { return len(c.Packages) > 0 }

// Enabled reports whether the Debian source is configured, i.e. has a
// package list. `[watch] exclude` can still skip it.
func (c DebianSecurityConfig) Enabled() bool { return len(c.Packages) > 0 }

// DebianSecurityConfig enables Debian Security Advisory alerts in
// `digest watch`, like UbuntuSecurityConfig: the source runs only when
// Packages lists source packages (e.g. "php8.4", "postgresql-17" for
// Debian 13). FeedURL overrides the DSA feed.
type DebianSecurityConfig struct {
	Packages []string `toml:"packages"`
	FeedURL  string   `toml:"feed_url"`
}

// MaxWatchedPackages bounds each distro package list.
const MaxWatchedPackages = 200

type LLMConfig struct {
	Model     string `toml:"model"`
	MaxTokens int    `toml:"max_tokens"`
	// TimeoutSeconds bounds one Anthropic /v1/messages request. Large
	// digests legitimately take longer than the generic 30-second httpx
	// default, so zero selects DefaultLLMTimeoutSeconds instead.
	TimeoutSeconds int    `toml:"timeout_seconds"`
	APIKey         string `toml:"-"` // from env only
}

// DefaultLLMTimeoutSeconds gives large daily-digest prompts enough time to
// complete while still bounding a hung Anthropic request.
const DefaultLLMTimeoutSeconds = 120

type LogConfig struct {
	Level  string `toml:"level"`
	Format string `toml:"format"`
}

type DigestConfig struct {
	LookbackHours int `toml:"lookback_hours"`
	// MaxPerSource caps how many items from any single feed source can
	// appear in one digest. 0 means "use the default"; set explicitly to
	// a negative value to disable the cap entirely. Defense-in-depth
	// against an LLM that ignores the per-source instruction in the
	// system prompt.
	MaxPerSource int `toml:"max_per_source"`
}

// DefaultMaxPerSource is applied when DigestConfig.MaxPerSource is 0.
const DefaultMaxPerSource = 2

type FeedConfig struct {
	Name string `toml:"name"`
	URL  string `toml:"url"`
}

// Load reads TOML from path, overlays secrets from env, and validates.
// It returns an error if any required field is missing or malformed.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := &Config{}
	meta, err := toml.Decode(string(b), cfg)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if undec := meta.Undecoded(); len(undec) > 0 {
		keys := make([]string, 0, len(undec))
		for _, k := range undec {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("unknown config keys: %s", strings.Join(keys, ", "))
	}
	// The TOML decoder matches keys to fields regardless of case, and with
	// two spellings of one key (exclude and EXCLUDE) it picks one at random
	// on each run. Every key here is lower case, so reject any other.
	for _, k := range meta.Keys() {
		for _, part := range k {
			if part != strings.ToLower(part) {
				return nil, fmt.Errorf("config key %+q must be lower case", k.String())
			}
		}
	}

	cfg.Telegram.BotToken = os.Getenv(EnvTelegramBotToken)
	cfg.LLM.APIKey = os.Getenv(EnvAnthropicAPIKey)
	cfg.ClaudeCode.GitHubToken = os.Getenv(EnvGitHubToken)
	// Default the LLM request timeout before validation and config-check so a
	// deployment without the new key keeps working.
	if cfg.LLM.TimeoutSeconds == 0 {
		cfg.LLM.TimeoutSeconds = DefaultLLMTimeoutSeconds
	}

	// Normalise once so validation, config-check and the client all see the
	// same value; a padded URL would otherwise fail url.Parse confusingly.
	cfg.DrupalSecurity.FeedURL = strings.TrimSpace(cfg.DrupalSecurity.FeedURL)
	cfg.AppleReleases.FeedURL = strings.TrimSpace(cfg.AppleReleases.FeedURL)
	cfg.PHP.ReleasesURL = strings.TrimSpace(cfg.PHP.ReleasesURL)
	cfg.PHP.AdvisoriesURL = strings.TrimSpace(cfg.PHP.AdvisoriesURL)
	cfg.UbuntuSecurity.Release = strings.TrimSpace(cfg.UbuntuSecurity.Release)
	if cfg.UbuntuSecurity.Release == "" {
		cfg.UbuntuSecurity.Release = DefaultUbuntuRelease
	}
	cfg.UbuntuSecurity.NoticesURL = strings.TrimSpace(cfg.UbuntuSecurity.NoticesURL)
	cfg.UbuntuSecurity.Packages = trimList(cfg.UbuntuSecurity.Packages)
	cfg.DebianSecurity.FeedURL = strings.TrimSpace(cfg.DebianSecurity.FeedURL)
	cfg.DebianSecurity.Packages = trimList(cfg.DebianSecurity.Packages)
	// Trim each name but keep empty entries, so `digest watch` and
	// `digest config-check` report them instead of dropping them silently.
	for i, name := range cfg.Watch.Exclude {
		cfg.Watch.Exclude[i] = strings.TrimSpace(name)
	}

	if cfg.Digest.MaxPerSource == 0 {
		cfg.Digest.MaxPerSource = DefaultMaxPerSource
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// AlertConfig is the part of the config `digest notify` needs to post a
// failure alert.
type AlertConfig struct {
	Telegram TelegramConfig `toml:"telegram"`
	Log      LogConfig      `toml:"log"`
}

// LoadAlert reads only the [telegram] and [log] settings, plus the bot token
// from the environment, for `digest notify`. Unlike Load it ignores every
// other key and checks only what the alert needs, so a mistake elsewhere in
// the file (perhaps the one that failed the unit) cannot also stop its
// failure alert. The file must still be valid TOML, and [telegram] and
// [log] must decode.
func LoadAlert(path string) (*AlertConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := &AlertConfig{}
	if _, err := toml.Decode(string(b), cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.Telegram.BotToken = os.Getenv(EnvTelegramBotToken)
	var errs []string
	if cfg.Telegram.Channel == "" && cfg.Telegram.AdminChat == "" {
		errs = append(errs, "telegram.channel or telegram.admin_chat is required")
	}
	if cfg.Telegram.BotToken == "" {
		errs = append(errs, EnvTelegramBotToken+" env var is required")
	}
	if len(errs) > 0 {
		return nil, errors.New("invalid alert config: " + strings.Join(errs, "; "))
	}
	return cfg, nil
}

// Validate enforces phase-1 invariants. The LLM / API-key requirement is
// deferred to ValidateForDaily so that `digest watch` doesn't need the
// Anthropic key to run.
func (c *Config) Validate() error {
	var errs []string
	if c.Telegram.Channel == "" {
		errs = append(errs, "telegram.channel is required")
	}
	if c.Telegram.BotToken == "" {
		errs = append(errs, EnvTelegramBotToken+" env var is required")
	}
	if c.Database.Path == "" {
		errs = append(errs, "database.path is required")
	}
	if c.ClaudeCode.NPMPackage == "" {
		errs = append(errs, "claudecode.npm_package is required")
	}
	if c.ClaudeCode.GitHubRepo == "" {
		errs = append(errs, "claudecode.github_repo is required")
	}
	switch c.Log.Level {
	case "", "debug", "info", "warn", "error":
	default:
		errs = append(errs, "log.level must be one of: debug, info, warn, error")
	}
	switch c.Log.Format {
	case "", "json", "text":
	default:
		errs = append(errs, "log.format must be one of: json, text")
	}
	if c.Digest.LookbackHours < 0 {
		errs = append(errs, "digest.lookback_hours must be >= 0")
	}
	if c.LLM.TimeoutSeconds < 0 {
		errs = append(errs, "llm.timeout_seconds must be >= 0")
	}
	if err := validateFeedURL("drupal_security.feed_url", c.DrupalSecurity.FeedURL); err != nil {
		errs = append(errs, err.Error())
	}
	if err := validateFeedURL("apple_releases.feed_url", c.AppleReleases.FeedURL); err != nil {
		errs = append(errs, err.Error())
	}
	if err := validateFeedURL("php.releases_url", c.PHP.ReleasesURL); err != nil {
		errs = append(errs, err.Error())
	}
	if err := validateFeedURL("php.advisories_url", c.PHP.AdvisoriesURL); err != nil {
		errs = append(errs, err.Error())
	}
	if c.UbuntuSecurity.Release != "" && !pkgname.ValidUbuntuRelease(c.UbuntuSecurity.Release) {
		errs = append(errs, fmt.Sprintf("ubuntu_security.release %q is not an Ubuntu codename (e.g. \"noble\")", c.UbuntuSecurity.Release))
	}
	errs = append(errs, validatePackages("ubuntu_security.packages", c.UbuntuSecurity.Packages)...)
	if err := validateFeedURL("ubuntu_security.notices_url", c.UbuntuSecurity.NoticesURL); err != nil {
		errs = append(errs, err.Error())
	}
	errs = append(errs, validatePackages("debian_security.packages", c.DebianSecurity.Packages)...)
	if err := validateFeedURL("debian_security.feed_url", c.DebianSecurity.FeedURL); err != nil {
		errs = append(errs, err.Error())
	}
	if len(errs) > 0 {
		return errors.New("invalid config: " + strings.Join(errs, "; "))
	}
	return nil
}

// validateFeedURL accepts an empty value (use the built-in default), an https
// URL with a host, or plain http to localhost / a loopback address. Userinfo,
// query strings and fragments are rejected: the value is printed by
// config-check and appears in HTTP error logs, and secrets never live in TOML.
func validateFeedURL(key, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s is not a valid URL: %w", key, err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%s must use https, or http for localhost (got scheme %q)", key, u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("%s must include a host", key)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain credentials", key)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return fmt.Errorf("%s must not contain a query string or fragment", key)
	}
	if u.Scheme == "https" || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("%s must use https (plain http is only allowed for localhost)", key)
}

// validatePackages checks a watched source-package list.
func validatePackages(key string, pkgs []string) []string {
	var errs []string
	if len(pkgs) > MaxWatchedPackages {
		errs = append(errs, fmt.Sprintf("%s lists %d packages (max %d)", key, len(pkgs), MaxWatchedPackages))
	}
	for _, p := range pkgs {
		if !pkgname.ValidSourcePackage(p) {
			errs = append(errs, fmt.Sprintf("%s: %q is not a source package name", key, p))
		}
	}
	return errs
}

// trimList trims entries and drops empty ones.
func trimList(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ValidateForDaily adds phase-2-specific checks on top of Validate.
func (c *Config) ValidateForDaily() error {
	if err := c.Validate(); err != nil {
		return err
	}
	var errs []string
	if c.LLM.APIKey == "" {
		errs = append(errs, EnvAnthropicAPIKey+" env var is required for digest daily")
	}
	if c.LLM.Model == "" {
		errs = append(errs, "llm.model is required for digest daily")
	}
	if c.LLM.MaxTokens <= 0 {
		errs = append(errs, "llm.max_tokens must be > 0")
	}
	if len(c.Feeds) == 0 {
		errs = append(errs, "at least one [[feed]] entry is required for digest daily")
	}
	for i, f := range c.Feeds {
		if f.Name == "" {
			errs = append(errs, fmt.Sprintf("feed[%d].name is required", i))
		}
		if f.URL == "" {
			errs = append(errs, fmt.Sprintf("feed[%d].url is required", i))
		}
	}
	if len(errs) > 0 {
		return errors.New("invalid config for daily: " + strings.Join(errs, "; "))
	}
	return nil
}
