package suryphp

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	deb "github.com/knqyf263/go-deb-version"

	"github.com/olegiv/it-digest-bot/internal/telegram"
)

var (
	entryRE      = regexp.MustCompile(`^(\S+) \(([^)]+)\) [^;]+;`)
	idRE         = regexp.MustCompile(`(?i)\b(?:CVE-[0-9]{4}-[0-9]{4,10}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b`)
	securityRE   = regexp.MustCompile(`(?i)\b(?:security (?:fix(?:es)?|patch(?:es)?|updates?|backports?|releases?)|vulnerabilit(?:y|ies)|remote code execution|privilege escalation)\b`)
	regressionRE = regexp.MustCompile(`(?i)\bregressions?\b`)
	fixRE        = regexp.MustCompile(`(?i)\b(?:fix(?:es|ed)?|crash(?:es)?|segfault|GH-\d+)\b`)
	buildRE      = regexp.MustCompile(`(?i)\b(?:build(?:ing)?|ftbfs|tests?|packaging)\b`)
)

type update struct {
	Version  string   `json:"version"`
	Previous string   `json:"previous,omitempty"`
	Kind     string   `json:"kind"`
	IDs      []string `json:"advisories,omitempty"`
	Summary  string   `json:"summary"`
}

const (
	// The audit payload retains IDs from every branch until the grouped
	// message has been sent. Bound that memory independently of its text.
	maxAdvisoryIDs = 512

	security   = "Security"
	regression = "Regression fix"
	fixes      = "Fixes"
	packaging  = "Packaging"
	upstream   = "PHP update"
)

// SURY often prepends a no-change trixie backport. Include the underlying
// Debian entries newer than the last SURY build, including skipped revisions.
// For a newly added branch only include the current build and its base.
func changes(p release, previous, log string) (update, error) {
	u := update{Version: p.version, Previous: previous, Kind: packaging}
	current, err := deb.NewVersion(p.version)
	if err != nil {
		return u, fmt.Errorf("parse current version: %w", err)
	}
	var prior deb.Version
	if previous != "" {
		prior, err = deb.NewVersion(previous)
		if err != nil {
			return u, fmt.Errorf("parse prior version: %w", err)
		}
		if !current.GreaterThan(prior) {
			return u, fmt.Errorf("SURY version %s is older than %s", p.version, previous)
		}
		if current.Version() != prior.Version() {
			u.Kind = upstream
		}
	}
	base, _, _ := strings.Cut(p.version, "+debsuryorg")
	var bullets []string
	var bullet strings.Builder
	flush := func() {
		if bullet.Len() > 0 {
			bullets = append(bullets, bullet.String())
			bullet.Reset()
		}
	}
	started := false
	for line := range strings.SplitSeq(log, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			m := entryRE.FindStringSubmatch(line)
			if m == nil || !started && (m[1] != p.name || m[2] != p.version) {
				return u, fmt.Errorf("unexpected changelog header for %s %s", p.name, p.version)
			}
			if m[1] != p.name {
				break
			}
			if started {
				if previous == "" && m[2] != base {
					break
				}
				if len(m[2]) > maxVersion {
					return u, fmt.Errorf("oversized historical version in %s changelog", p.name)
				}
				v, err := deb.NewVersion(m[2])
				if err != nil {
					return u, fmt.Errorf("parse changelog version: %w", err)
				}
				if previous != "" && !v.GreaterThan(prior) {
					break
				}
			}
			started = true
			continue
		}
		if !started || strings.HasPrefix(line, " -- ") {
			continue
		}
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "[ ") && strings.HasSuffix(text, " ]") {
			continue
		}
		if strings.HasPrefix(text, "* ") || strings.HasPrefix(text, "+ ") || strings.HasPrefix(text, "- ") {
			flush()
			bullet.WriteString(text[2:])
		} else if bullet.Len() > 0 {
			bullet.WriteByte(' ')
			bullet.WriteString(text)
		}
		if bullet.Len() > 8192 || len(bullets) > 4096 {
			return u, fmt.Errorf("excessive changelog for %s", p.version)
		}
	}
	flush()
	if !started || len(bullets) == 0 {
		return u, fmt.Errorf("missing changelog for %s", p.version)
	}
	return summarize(u, bullets)
}

func summarize(u update, bullets []string) (update, error) {
	seen := make(map[string]bool)
	var highlights, regressions, patches, ordinary []string
	for _, b := range bullets {
		b = telegram.CleanText(b)
		// Preserve advisory IDs even when the only reference is a URL.
		ids := idRE.FindAllString(b, -1)
		b = telegram.CleanText(telegram.StripBareLinks(b, nil))
		if len(ids) == 0 && (b == "" || strings.HasPrefix(strings.ToLower(b), "no-change backport")) {
			continue
		}
		if b == "" {
			b = "See referenced security advisory"
		}
		switch {
		case len(ids) > 0 || securityRE.MatchString(b):
			u.Kind = security
			for _, id := range ids {
				id = strings.ToUpper(id)
				if seen[id] {
					continue
				}
				if len(seen) == maxAdvisoryIDs {
					return update{}, fmt.Errorf("more than %d advisory IDs in %s changelog", maxAdvisoryIDs, u.Version)
				}
				seen[id] = true
				u.IDs = append(u.IDs, id)
			}
			highlights = append(highlights, b)
		case regressionRE.MatchString(b):
			if u.Kind != security {
				u.Kind = regression
			}
			regressions = append(regressions, b)
		case fixRE.MatchString(b) && !buildRE.MatchString(b):
			if u.Kind == packaging {
				u.Kind = fixes
			}
			patches = append(patches, b)
		default:
			ordinary = append(ordinary, b)
		}
	}
	slices.Sort(u.IDs)
	highlights = append(highlights, regressions...)
	if len(highlights) == 0 {
		highlights = slices.Concat(patches, ordinary)
	}
	if len(highlights) == 0 {
		highlights = []string{"Package rebuild for Debian 13"}
	}
	u.Summary = strings.Join(highlights[:min(len(highlights), 3)], " • ")
	return u, nil
}
