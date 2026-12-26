package main

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/olegiv/it-digest-bot/internal/applerelease"
	"github.com/olegiv/it-digest-bot/internal/claudecode"
	"github.com/olegiv/it-digest-bot/internal/config"
	"github.com/olegiv/it-digest-bot/internal/distrosec"
	"github.com/olegiv/it-digest-bot/internal/drupalsec"
	"github.com/olegiv/it-digest-bot/internal/gorelease"
	"github.com/olegiv/it-digest-bot/internal/httpx"
	"github.com/olegiv/it-digest-bot/internal/phprelease"
	"github.com/olegiv/it-digest-bot/internal/phpsec"
	"github.com/olegiv/it-digest-bot/internal/releasewatch"
	"github.com/olegiv/it-digest-bot/internal/store"
	"github.com/olegiv/it-digest-bot/internal/suryphp"
	"github.com/olegiv/it-digest-bot/internal/telegram"
)

func newWatchCmd(flags *rootFlags) *cobra.Command {
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "Check Claude Code, Go, PHP, iOS/macOS releases and SURY PHP packages for Debian 13 plus Drupal, PHP, Ubuntu and Debian security advisories and post them",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			cfg, log, err := loadConfigAndLogger(flags.configPath, "watch")
			if err != nil {
				return err
			}
			// Before the store opens, so a typo fails the run (and fires
			// the failure alert) without touching the database.
			if err := validateExcludedSources(cfg.Watch.Exclude); err != nil {
				return err
			}
			// Keep Telegram on its own client because telegram.New installs a
			// defensive URL sanitizer on the injected client.
			apiHTTP := httpx.New(httpx.WithGETRecoveryLogger(log))
			tgHTTP := httpx.New()
			sources := watchSources(cfg, apiHTTP, log)
			if len(sources) == 0 {
				// Not an error: failing would send an alert every hour.
				log.Warn("no watch source runs: every source is excluded or not configured",
					"exclude", cfg.Watch.Exclude)
			}

			st, err := store.Open(ctx, "file:"+cfg.Database.Path)
			if err != nil {
				return fmt.Errorf("open store: %w", err)
			}
			defer func() { _ = st.Close() }()
			if err := st.Migrate(ctx); err != nil {
				return fmt.Errorf("migrate: %w", err)
			}

			runner := &releasewatch.Runner{
				Sources:  sources,
				Channel:  cfg.Telegram.Channel,
				Bot:      telegram.New(cfg.Telegram.BotToken, telegram.WithHTTPClient(tgHTTP)),
				Releases: st.Releases,
				Posts:    st.Posts,
				Logger:   log,
				DryRun:   dryRun,
				DryOut:   cmd.OutOrStdout(),
			}

			res, err := runner.Run(ctx)
			// Run returns the partial result alongside any joined error, so
			// the counts are logged even when one source failed.
			log.Info("watch complete",
				"candidates", len(res.Items),
				"posted", res.PostedCount(),
				"seeded", res.SeededCount(),
				"capped", res.CappedCount(),
				"dry_run", dryRun,
				"failed", err != nil)
			if err != nil {
				return fmt.Errorf("watcher: %w", err)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false,
		"fetch every release source that runs (not excluded; distro sources only with a package list) "+
			"and render messages to stdout, but don't post or write to the DB")
	return cmd
}

// Source IDs with no exported constant in their package. The other IDs are
// the packages' PackageKey constants, and for Apple the
// Platform.PackageKey() method, which equal their sources' Name().
const (
	claudeCodeID     = "claude-code"
	ubuntuSecurityID = "ubuntu-security"
	debianSecurityID = "debian-security"
)

// Limits on the `[watch] exclude` list, far above the number of sources;
// they keep a pasted blob out of error messages.
const (
	maxExcludedSources = 64
	maxSourceIDBytes   = 64
)

// sourceBuilder builds one watch source. It returns a nil interface (never a
// typed nil) when the source is not configured: the distro sources without a
// package list.
type sourceBuilder func(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source

// watchSourceDef is one `digest watch` source: its ID, as used in
// `[watch] exclude`, its builder, and whether it posts security advisories
// (excluding one of those is logged at Warn, not Info).
type watchSourceDef struct {
	name     string
	build    sourceBuilder
	security bool
}

// watchSourceDefs is the one ordered list of watch sources: it sets the run
// order and the valid IDs for `[watch] exclude`. Each ID equals the built
// source's Name(). A new source adds one entry here, its name/key pair to
// wantWatchSources (TestWatchSources), a commented line to the exclude list
// in config.example.toml (TestConfigExampleListsSources), and its ID to the
// README lists.
func watchSourceDefs() []watchSourceDef {
	defs := []watchSourceDef{
		{name: claudeCodeID, build: claudeCodeSource},
		{name: gorelease.PackageKey, build: goReleaseSource},
		{name: phprelease.PackageKey, build: phpReleaseSource},
		{name: phpsec.PackageKey, build: phpSecuritySource, security: true},
		{name: suryphp.PackageKey, build: func(_ *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
			return suryphp.NewSource(h, log)
		}},
		{name: drupalsec.PackageKey, build: drupalSecuritySource, security: true},
	}
	for _, p := range applerelease.Platforms {
		defs = append(defs, watchSourceDef{name: p.PackageKey(), build: appleReleaseSource(p)})
	}
	return append(defs,
		watchSourceDef{name: ubuntuSecurityID, build: ubuntuSecuritySource, security: true},
		watchSourceDef{name: debianSecurityID, build: debianSecuritySource, security: true},
	)
}

// watchSourceNames lists every watch source name, in run order.
func watchSourceNames() []string {
	defs := watchSourceDefs()
	names := make([]string, len(defs))
	for i, d := range defs {
		names[i] = d.name
	}
	return names
}

// validateExcludedSources checks the `[watch] exclude` list: at most 64
// entries, none empty, over-long or repeated, and every entry an existing
// source ID, so a typo cannot leave the intended source running. The distro
// sources are valid IDs even without a package list. Only `digest watch`
// and `digest config-check` call it (config.Load only trims the list), so a
// wrong ID fails those two alone. An over-long entry is not quoted back, and
// the others are quoted in ASCII so a look-alike character shows up.
func validateExcludedSources(exclude []string) error {
	if len(exclude) > maxExcludedSources {
		return fmt.Errorf("watch.exclude lists %d sources (max %d)", len(exclude), maxExcludedSources)
	}
	known := watchSourceNames()
	var problems, unknown []string
	seen := make(map[string]bool, len(exclude))
	for i, name := range exclude {
		switch {
		case name == "":
			problems = append(problems, fmt.Sprintf("entry %d is empty", i+1))
		case len(name) > maxSourceIDBytes:
			problems = append(problems, fmt.Sprintf("entry %d is longer than %d bytes", i+1, maxSourceIDBytes))
		case seen[name]:
			problems = append(problems, fmt.Sprintf("%+q is listed twice", name))
		case !slices.Contains(known, name):
			unknown = append(unknown, strconv.QuoteToASCII(name))
		}
		seen[name] = true
	}
	if len(unknown) > 0 {
		problems = append(problems, fmt.Sprintf("unknown source ID %s (known: %s)",
			strings.Join(unknown, ", "), strings.Join(known, ", ")))
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New("watch.exclude: " + strings.Join(problems, "; "))
}

// watchSources builds the sources `digest watch` runs, in order. A source
// in the `[watch] exclude` list is not built at all, so it fetches, posts
// and records nothing; one that is not configured is skipped.
func watchSources(cfg *config.Config, h *httpx.Client, log *slog.Logger) []releasewatch.Source {
	var sources []releasewatch.Source
	for _, d := range watchSourceDefs() {
		if cfg.Watch.Excluded(d.name) {
			// Warn for a security source: its advisories silently stop.
			if d.security {
				log.Warn("watch source excluded", "source", d.name)
			} else {
				log.Info("watch source excluded", "source", d.name)
			}
			continue
		}
		if src := d.build(cfg, h, log); src != nil {
			sources = append(sources, src)
		}
	}
	return sources
}

// claudeCodeSource wires the Claude Code release-channel/GitHub source.
func claudeCodeSource(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
	return &claudecode.Source{
		Package:        cfg.ClaudeCode.NPMPackage,
		GitHubRepo:     cfg.ClaudeCode.GitHubRepo,
		ReleaseChannel: claudecode.NewChannelClient(h),
		GitHub:         claudecode.NewGitHubClient(h, cfg.ClaudeCode.GitHubToken),
		Logger:         log,
	}
}

// goReleaseSource wires the go.dev stable release source. It has no config.
func goReleaseSource(_ *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
	src := gorelease.NewSource(h)
	src.Logger = log
	return src
}

// drupalSecuritySource wires the drupal.org advisory source, honouring the
// optional feed URL override from config.
func drupalSecuritySource(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
	src := drupalsec.NewSource(h)
	src.Client.SetFeedURL(cfg.DrupalSecurity.FeedURL)
	src.Logger = log
	return src
}

// appleReleaseSource returns the builder for one Apple platform's stable
// release source, honouring the optional feed URL override from config.
func appleReleaseSource(p applerelease.Platform) sourceBuilder {
	return func(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
		src := applerelease.NewSource(h, p)
		src.Client.SetFeedURL(cfg.AppleReleases.FeedURL)
		src.Logger = log
		return src
	}
}

// phpReleaseSource wires the php.net release source, honouring the optional
// endpoint override from config.
func phpReleaseSource(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
	src := phprelease.NewSource(h)
	src.Client.SetActiveURL(cfg.PHP.ReleasesURL)
	src.Logger = log
	return src
}

// phpSecuritySource wires the PHP security advisory source, honouring the
// optional endpoint override from config. The client sends GITHUB_TOKEN only
// to api.github.com.
func phpSecuritySource(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
	src := phpsec.NewSource(h, cfg.ClaudeCode.GitHubToken)
	src.Client.SetAPIURL(cfg.PHP.AdvisoriesURL)
	src.Logger = log
	return src
}

// ubuntuSecuritySource wires the Ubuntu Security Notice source. It is
// opt-in: without a package list it returns nil and does not run.
func ubuntuSecuritySource(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
	u := cfg.UbuntuSecurity
	if !u.Enabled() {
		return nil
	}
	client := distrosec.NewUbuntuClient(h, u.Release).SetURL(u.NoticesURL)
	src := distrosec.NewUbuntuSource(client, u.Packages)
	src.Logger = log
	return src
}

// debianSecuritySource wires the Debian Security Advisory source. It is
// opt-in: without a package list it returns nil and does not run.
func debianSecuritySource(cfg *config.Config, h *httpx.Client, log *slog.Logger) releasewatch.Source {
	d := cfg.DebianSecurity
	if !d.Enabled() {
		return nil
	}
	client := distrosec.NewDebianClient(h).SetURL(d.FeedURL)
	src := distrosec.NewDebianSource(client, d.Packages)
	src.Logger = log
	return src
}
