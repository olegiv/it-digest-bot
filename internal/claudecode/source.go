package claudecode

import (
	"context"
	"errors"
	"log/slog"

	"github.com/olegiv/it-digest-bot/internal/releasewatch"
)

// Source turns the Claude Code release channel and GitHub release checks
// into generic releasewatch candidates. Package (the npm package name) is
// the releases_seen key and the npm link in the post; the version itself
// comes from the release channel.
type Source struct {
	Package    string
	GitHubRepo string

	ReleaseChannel *ChannelClient
	GitHub         *GitHubClient
	Logger         *slog.Logger
}

func (s *Source) Name() string { return "claude-code" }

func (s *Source) Candidates(ctx context.Context) ([]releasewatch.Candidate, error) {
	log := s.logger()

	version, err := s.ReleaseChannel.FetchLatest(ctx)
	if err != nil {
		return nil, err
	}
	log.Info("claude code release channel", "channel", LatestChannel, "package", s.Package, "version", version)

	return []releasewatch.Candidate{{
		Source:  s.Name(),
		Package: s.Package,
		Version: version,
		Render: func(ctx context.Context) (*releasewatch.Announcement, error) {
			return s.render(ctx, version)
		},
	}}, nil
}

func (s *Source) render(ctx context.Context, version string) (*releasewatch.Announcement, error) {
	log := s.logger()

	// Cross-check against GitHub's "Latest release" marker before posting.
	// The release channel can move backward (a pulled release) and usually
	// runs ahead of the GitHub release whose notes the post carries;
	// requiring agreement with GitHub's deliberate maintainer toggle avoids
	// announcing a version that is withdrawn minutes later, and waits for
	// its notes.
	ghLatest, err := s.GitHub.FetchLatestRelease(ctx, s.GitHubRepo)
	if err != nil {
		if errors.Is(err, ErrReleaseNotFound) {
			return nil, releasewatch.Deferf("github has no published latest release")
		}
		return nil, err
	}
	log.Info("github latest", "repo", s.GitHubRepo, "version", ghLatest.Version)

	if ghLatest.Version != version {
		return nil, releasewatch.Deferf(
			"release channel and github disagree on latest; channel=%s github=%s",
			version,
			ghLatest.Version,
		)
	}

	msg := FormatRelease(
		version,
		ghLatest.Body,
		ghLatest.ReleaseURL,
		NPMPackageURL(s.Package),
	)

	return &releasewatch.Announcement{
		Text:        msg,
		ReleaseURL:  ghLatest.ReleaseURL,
		DryRunTitle: version,
		Payload: map[string]any{
			"package": s.Package,
			"version": version,
			"url":     ghLatest.ReleaseURL,
		},
	}, nil
}

func (s *Source) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}
