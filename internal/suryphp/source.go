package suryphp

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/olegiv/it-digest-bot/internal/httpx"
	"github.com/olegiv/it-digest-bot/internal/releasewatch"
	"github.com/olegiv/it-digest-bot/internal/telegram"
)

const PackageKey = "sury-php"

// Source retains the index metadata only for the duration of a watch pass.
type Source struct {
	http     *httpx.Client
	log      *slog.Logger
	releases map[string]release
}

func NewSource(h *httpx.Client, log *slog.Logger) *Source {
	return &Source{http: h, log: log}
}

var _ releasewatch.GroupedSource = (*Source)(nil)

func (*Source) Name() string        { return PackageKey }
func (*Source) SeedPackage() string { return PackageKey }

func (s *Source) Candidates(ctx context.Context) ([]releasewatch.Candidate, error) {
	body, err := s.fetch(ctx, indexURL, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("fetch Sources.gz: %w", err)
	}
	entries, err := parseIndex(body)
	if err != nil {
		return nil, err
	}
	s.releases = make(map[string]release, len(entries))
	var out []releasewatch.Candidate
	for _, p := range entries {
		s.releases[p.version] = p
		out = append(out, releasewatch.Candidate{Package: PackageKey, Version: p.version, URL: p.url})
	}
	s.log.Info("SURY PHP branches", "release", "trixie", "count", len(out))
	return out, nil
}

const footer = "\n\n🔗 [SURY repository](https://deb.sury.org/)\n\n\\#PHP \\#Debian \\#SURY"

func (*Source) SeedNotice(_ context.Context, cands []releasewatch.Candidate) (*releasewatch.Announcement, error) {
	var b strings.Builder
	b.WriteString("🐘 *SURY PHP packages for Debian 13* are now tracked here\\.\n\nCurrent versions")
	for _, c := range cands {
		fmt.Fprintf(&b, "\n`%s`", telegram.EscapeMarkdownV2Code(c.Version))
	}
	b.WriteString(footer)
	return &releasewatch.Announcement{Text: b.String(), ReleaseURL: repository}, nil
}

func (s *Source) RenderGroup(ctx context.Context, unseen []releasewatch.Candidate, history []string) (*releasewatch.Announcement, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	previous := map[string]string{}
	for _, version := range history {
		name := branch(version)
		if previous[name] == "" {
			previous[name] = version
		}
	}
	var updates []update
	for _, c := range unseen {
		p := s.releases[c.Version]
		log, err := s.changelog(ctx, p)
		if err != nil {
			return nil, fmt.Errorf("SURY changelog %s: %w", c.Version, err)
		}
		u, err := changes(p, previous[p.name], log)
		if err != nil {
			return nil, fmt.Errorf("SURY changes %s: %w", c.Version, err)
		}
		updates = append(updates, u)
	}
	return &releasewatch.Announcement{
		Text: formatUpdates(updates), ReleaseURL: repository, DryRunTitle: "SURY PHP for Debian 13",
		Payload: map[string]any{"package": PackageKey, "distribution": "trixie", "updates": updates},
	}, nil
}

type section struct {
	update
	versions []string
}

// Multiple PHP branches often carry the exact same backport.
func sections(updates []update) []section {
	var out []section
	for _, u := range updates {
		i := slices.IndexFunc(out, func(s section) bool {
			return s.Kind == u.Kind && s.Summary == u.Summary && slices.Equal(s.IDs, u.IDs)
		})
		if i < 0 {
			i = len(out)
			out = append(out, section{update: u})
		}
		version := "`" + telegram.EscapeMarkdownV2Code(u.Version) + "`"
		if len(updates) <= 8 && u.Previous != "" {
			version = "`" + telegram.EscapeMarkdownV2Code(u.Previous) + "` → " + version
		}
		out[i].versions = append(out[i].versions, version)
	}
	priority := map[string]int{security: 0, regression: 1, fixes: 2, upstream: 3, packaging: 4}
	slices.SortStableFunc(out, func(a, b section) int { return cmp.Compare(priority[a.Kind], priority[b.Kind]) })
	return out
}

// Reserve space for every full version before sharing the remaining bytes
// among the changelog excerpts. Keep the unabridged IDs in the audit log.
func formatUpdates(updates []update) string {
	header := "🐘 *SURY PHP updates for Debian 13*"
	groups := sections(updates)
	var titles []string
	remaining := telegram.MaxMessageBytes - len(header) - len(footer)
	for _, u := range groups {
		title := fmt.Sprintf("\n\n*%s*\n%s\n", u.Kind, strings.Join(u.versions, ", "))
		titles = append(titles, title)
		remaining -= len(title)
	}
	var b strings.Builder
	b.WriteString(header)
	for i, u := range groups {
		b.WriteString(titles[i])
		budget := remaining / (len(groups) - i)
		var details string
		if len(u.IDs) > 0 {
			n := min(len(u.IDs), max(1, budget/60))
			details = strings.Join(u.IDs[:n], ", ")
			if n < len(u.IDs) {
				details += fmt.Sprintf(" (+%d more)", len(u.IDs)-n)
			}
			details += "\n"
		}
		excerpt := escapeLimited(details+u.Summary, budget)
		b.WriteString(excerpt)
		remaining -= len(excerpt)
	}
	b.WriteString(footer)
	return b.String()
}

func escapeLimited(text string, budget int) string {
	escaped := telegram.EscapeMarkdownV2Plain(text)
	if len(escaped) <= budget {
		return escaped
	}
	var b strings.Builder
	for _, r := range text {
		part := telegram.EscapeMarkdownV2Plain(string(r))
		if b.Len()+len(part)+len("…") > budget {
			break
		}
		b.WriteString(part)
	}
	return b.String() + "…"
}
