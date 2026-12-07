package main

import (
	"fmt"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"

	"github.com/olegiv/it-digest-bot/internal/applerelease"
	"github.com/olegiv/it-digest-bot/internal/config"
	"github.com/olegiv/it-digest-bot/internal/drupalsec"
	"github.com/olegiv/it-digest-bot/internal/httpx"
	"github.com/olegiv/it-digest-bot/internal/phprelease"
	"github.com/olegiv/it-digest-bot/internal/phpsec"
)

func newConfigCheckCmd(flags *rootFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "config-check",
		Short: "Validate the config + env before starting the service",
		Long: `Load and fully validate the configuration, including env-derived secrets
(TELEGRAM_BOT_TOKEN, ANTHROPIC_API_KEY). Applies the phase-1 (watch) and
phase-2 (daily) invariants both. Exits nonzero with a descriptive error on
the first problem. Useful for vetting a config edit before systemctl start.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(flags.configPath)
			if err != nil {
				return err
			}
			// Before the daily checks, so a missing Anthropic key cannot
			// hide a typo that would fail every hourly watch run.
			if err := validateExcludedSources(cfg.Watch.Exclude); err != nil {
				return err
			}
			if err := cfg.ValidateForDaily(); err != nil {
				return err
			}
			adminChat := cfg.Telegram.AdminChat
			if adminChat == "" {
				adminChat = "(falls back to channel)"
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
					"warning: telegram.admin_chat is not set; failure alerts will be posted to the public channel "+
						"(without the server hostname). Set admin_chat to a private chat.")
			}
			w := cfg.Watch
			drupalFeed := cfg.DrupalSecurity.FeedURL
			if drupalFeed == "" {
				drupalFeed = drupalsec.DefaultFeedURL + " (default)"
			}
			drupalFeed += excludedNote(w, drupalsec.PackageKey)
			appleFeed := cfg.AppleReleases.FeedURL
			if appleFeed == "" {
				appleFeed = applerelease.DefaultFeedURL + " (default)"
			}
			var platforms []string
			for _, p := range applerelease.Platforms {
				platforms = append(platforms, p.PackageKey())
			}
			appleFeed += excludedNote(w, platforms...)
			phpReleases := cfg.PHP.ReleasesURL
			if phpReleases == "" {
				phpReleases = phprelease.DefaultActiveURL + " (default)"
			}
			phpReleases += excludedNote(w, phprelease.PackageKey)
			phpAdvisories := cfg.PHP.AdvisoriesURL
			if phpAdvisories == "" {
				phpAdvisories = phpsec.DefaultAPIURL + " (default)"
			}
			phpAdvisories += excludedNote(w, phpsec.PackageKey)
			claudeNote := excludedNote(w, claudeCodeID)
			watchExclude := "none"
			if len(cfg.Watch.Exclude) > 0 {
				watchExclude = strings.Join(cfg.Watch.Exclude, ", ")
			}
			// Building the sources does no I/O; it shows exactly what an
			// hourly run would start.
			var runs []string
			for _, src := range watchSources(cfg, httpx.New(), slog.New(slog.DiscardHandler)) {
				runs = append(runs, src.Name())
			}
			watchRuns := strings.Join(runs, ", ")
			if len(runs) == 0 {
				watchRuns = "none"
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(),
					"warning: no watch source runs: every source is excluded or not configured.")
			}
			ubuntuSec := "disabled (no packages)"
			if u := cfg.UbuntuSecurity; u.Enabled() {
				ubuntuSec = fmt.Sprintf("%s, %d packages", u.Release, len(u.Packages)) +
					excludedNote(w, ubuntuSecurityID)
			}
			debianSec := "disabled (no packages)"
			if d := cfg.DebianSecurity; d.Enabled() {
				debianSec = fmt.Sprintf("%d packages", len(d.Packages)) + excludedNote(w, debianSecurityID)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(),
				"config OK\n"+
					"  telegram.channel     = %s\n"+
					"  telegram.admin_chat  = %s\n"+
					"  database.path        = %s\n"+
					"  claudecode.npm       = %s\n"+
					"  claudecode.repo      = %s\n"+
					"  claudecode.token_set = %t\n"+
					"  drupal_security.feed = %s\n"+
					"  apple_releases.feed  = %s\n"+
					"  php.releases_url     = %s\n"+
					"  php.advisories_url   = %s\n"+
					"  ubuntu_security      = %s\n"+
					"  debian_security      = %s\n"+
					"  watch.exclude        = %s\n"+
					"  watch.runs           = %s\n"+
					"  llm.model            = %s\n"+
					"  llm.max_tokens       = %d\n"+
					"  llm.timeout_seconds  = %d\n"+
					"  digest.lookback_h    = %d\n"+
					"  feeds                = %d\n",
				cfg.Telegram.Channel,
				adminChat,
				cfg.Database.Path,
				cfg.ClaudeCode.NPMPackage+claudeNote,
				cfg.ClaudeCode.GitHubRepo+claudeNote,
				cfg.ClaudeCode.GitHubToken != "",
				drupalFeed,
				appleFeed,
				phpReleases,
				phpAdvisories,
				ubuntuSec,
				debianSec,
				watchExclude,
				watchRuns,
				cfg.LLM.Model,
				cfg.LLM.MaxTokens,
				cfg.LLM.TimeoutSeconds,
				cfg.Digest.LookbackHours,
				len(cfg.Feeds),
			)
			return nil
		},
	}
}

// excludedNote marks a config-check line whose sources `[watch] exclude`
// skips: all of them, or the named ones when only some are.
func excludedNote(w config.WatchConfig, ids ...string) string {
	var off []string
	for _, id := range ids {
		if w.Excluded(id) {
			off = append(off, id)
		}
	}
	switch {
	case len(off) == 0:
		return ""
	case len(off) == len(ids):
		return " (excluded by watch.exclude)"
	default:
		return " (" + strings.Join(off, ", ") + " excluded by watch.exclude)"
	}
}
