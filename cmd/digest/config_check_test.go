package main

import (
	"strings"
	"testing"

	"github.com/olegiv/it-digest-bot/internal/config"
)

// checkConfig writes a complete config for config-check, which applies the
// daily invariants too, and returns its path. extra is appended as further
// TOML sections.
func checkConfig(t *testing.T, extra string) string {
	t.Helper()
	cfgPath, _ := writeTestConfig(t, `
[llm]
model = "claude-sonnet-5-5"
max_tokens = 2048

[[feed]]
name = "Example"
url = "https://example.org/feed.xml"
`+extra)
	return cfgPath
}

// runConfigCheck runs config-check and returns its stdout and stderr.
func runConfigCheck(t *testing.T, path string) (string, string, error) {
	t.Helper()
	return runCmd(t, newConfigCheckCmd(&rootFlags{configPath: path}))
}

const distroPackages = `
[ubuntu_security]
packages = ["nginx"]

[debian_security]
packages = ["nginx"]
`

func TestConfigCheckWatchExclude(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	t.Setenv(config.EnvAnthropicAPIKey, "anthropic-stub")

	for name, tc := range map[string]struct {
		extra string
		want  []string
	}{
		"no watch section": {"", []string{
			"  watch.exclude        = none\n",
			"  watch.runs           = claude-code, go, php, php-security, sury-php, drupal-security, ios, macos\n",
			"  ubuntu_security      = disabled (no packages)\n",
		}},
		"empty list": {excludeTOML(), []string{
			"  watch.exclude        = none\n",
		}},
		"ubuntu and php excluded": {excludeTOML("php", " ubuntu-security ") + distroPackages, []string{
			"  watch.exclude        = php, ubuntu-security\n",
			"  watch.runs           = claude-code, go, php-security, sury-php, drupal-security, ios, macos, debian-security\n",
			"  ubuntu_security      = noble, 1 packages (excluded by watch.exclude)\n",
			"  debian_security      = 1 packages\n",
		}},
		"debian excluded": {excludeTOML("debian-security") + distroPackages, []string{
			"  ubuntu_security      = noble, 1 packages\n",
			"  debian_security      = 1 packages (excluded by watch.exclude)\n",
		}},
		"other sources excluded": {excludeTOML("claude-code", "php-security", "drupal-security", "ios"), []string{
			"  claudecode.npm       = @anthropic-ai/claude-code (excluded by watch.exclude)\n",
			"  claudecode.repo      = anthropics/claude-code (excluded by watch.exclude)\n",
			"  drupal_security.feed = https://www.drupal.org/security/all/rss.xml (default) (excluded by watch.exclude)\n",
			"  apple_releases.feed  = https://developer.apple.com/news/releases/rss/releases.rss (default) (ios excluded by watch.exclude)\n",
			"  php.releases_url     = https://www.php.net/releases/active.php (default)\n",
			"  php.advisories_url   = https://api.github.com/repos/php/php-src/security-advisories (default) (excluded by watch.exclude)\n",
		}},
		"both apple platforms excluded": {excludeTOML("ios", "macos"), []string{
			"  apple_releases.feed  = https://developer.apple.com/news/releases/rss/releases.rss (default) (excluded by watch.exclude)\n",
		}},
	} {
		out, errOut, err := runConfigCheck(t, checkConfig(t, tc.extra))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: output lacks %q:\n%s", name, want, out)
			}
		}
		if strings.Contains(errOut, "no watch source runs") {
			t.Errorf("%s: unexpected warning: %s", name, errOut)
		}
	}
}

func TestConfigCheckWarnsWhenNoSourceRuns(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	t.Setenv(config.EnvAnthropicAPIKey, "anthropic-stub")
	// The distro sources have no package lists, so excluding the other
	// eight leaves nothing to run.
	out, errOut, err := runConfigCheck(t, checkConfig(t, excludeTOML(
		"claude-code", "go", "php", "php-security", "sury-php", "drupal-security", "ios", "macos")))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "  watch.runs           = none\n") {
		t.Errorf("output lacks watch.runs = none:\n%s", out)
	}
	if !strings.Contains(errOut, "warning: no watch source runs") {
		t.Errorf("no warning on stderr: %q", errOut)
	}
}

// TestConfigCheckRejectsBadExcludeList checks that config-check reports a
// bad list before the daily checks: here the Anthropic key is missing too,
// and the watch error must still be the one shown.
func TestConfigCheckRejectsBadExcludeList(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	t.Setenv(config.EnvAnthropicAPIKey, "")
	for list, want := range map[string]string{
		"pyhton":    `unknown source ID "pyhton"`,
		"php,php":   `"php" is listed twice`,
		"php, php":  `"php" is listed twice`, // repeated after Load trims it
		"php, ,ios": "entry 2 is empty",
	} {
		_, _, err := runConfigCheck(t, checkConfig(t, excludeTOML(strings.Split(list, ",")...)))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want it to contain %q", list, err, want)
		}
	}
}
