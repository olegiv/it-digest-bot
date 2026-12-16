// Package releasewatch contains the shared release-announcement flow used by
// the hourly watch command.
package releasewatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"

	"github.com/olegiv/it-digest-bot/internal/store"
	"github.com/olegiv/it-digest-bot/internal/telegram"
)

// DefaultMaxPostsPerRun bounds how many announcements one Run may send when
// Runner.MaxPostsPerRun is zero. A source that suddenly lists many unseen
// items (a feed that was truncated on the previous run, a history that was
// never recorded) is throttled to this many posts; the rest stay unseen and
// are posted on later runs in the order the source returned them.
const DefaultMaxPostsPerRun = 10

// UnlimitedPosts disables the per-run cap when assigned to
// Runner.MaxPostsPerRun.
const UnlimitedPosts = -1

// ErrDeferred marks a candidate that should not be posted yet, without
// failing the whole watcher run.
var ErrDeferred = errors.New("release deferred")

// DeferredError carries the concrete reason a source chose to defer posting.
type DeferredError struct {
	Reason string
}

func (e *DeferredError) Error() string {
	if e == nil || e.Reason == "" {
		return ErrDeferred.Error()
	}
	return e.Reason
}

func (e *DeferredError) Unwrap() error { return ErrDeferred }

// Deferf returns an error that Runner treats as a clean non-posting path.
func Deferf(format string, args ...any) error {
	return &DeferredError{Reason: fmt.Sprintf(format, args...)}
}

// Source fetches cheap release candidates. Expensive rendering and
// cross-checking belongs in Candidate.Render so Runner can skip already-seen
// versions before doing unnecessary upstream calls.
type Source interface {
	Name() string
	Candidates(context.Context) ([]Candidate, error)
}

// RenderFunc builds a Telegram-ready announcement for an unseen candidate.
type RenderFunc func(context.Context) (*Announcement, error)

// Candidate is a potential upstream release identified by a source.
type Candidate struct {
	Source  string // empty means the source's Name()
	Package string
	Version string
	// URL is optional. It is stored as release_url when a Seeder records
	// history without rendering; normal posts take the URL from Announcement.
	URL string
	// Expired, when set, says why this candidate will never be posted (it
	// aged out of the source's window). An unseen expired candidate is
	// recorded as seen without a message and logged once at Warn, so a
	// release that was never announced leaves a trace instead of vanishing.
	// It takes no send slot and is not rendered.
	Expired string
	Render  RenderFunc

	// Set by Runner after filtering a GroupedSource. One send and one
	// result represent all these rows, recorded together after success.
	group []store.SeenRelease
}

// Seeder is an optional Source extension for upstreams whose listing is a
// window of history (an RSS feed with the last N items) rather than just the
// latest version. When releases_seen holds no row at all for SeedPackage(),
// Runner posts SeedNotice once and records every current candidate as seen
// in one transaction, instead of announcing dozens of historical items on
// the first run. Seeding ignores MaxPostsPerRun.
//
// Runner calls SeedNotice at most once per Run, immediately after
// Candidates, with the slice that call returned; every candidate must carry
// Package == SeedPackage(). SeedNotice may return (nil, nil) to seed
// silently; a non-nil Announcement must have Text.
//
// Failure semantics: if the notice send fails nothing is recorded and the
// next run seeds again. If the history write fails after the notice went
// out, nothing is recorded either and the next run repeats the notice, which
// is preferred over recording history with no notice or, worse, partial
// history that would turn the next run into a flood of individual posts.
type Seeder interface {
	SeedPackage() string
	SeedNotice(ctx context.Context, cands []Candidate) (*Announcement, error)
}

// GroupedSource renders the unseen versions of one seeded package together.
// Candidates supply identities and URLs only. History is newest first.
type GroupedSource interface {
	Seeder
	RenderGroup(ctx context.Context, unseen []Candidate, history []string) (*Announcement, error)
}

// Announcement is the fully rendered output for an unseen candidate.
type Announcement struct {
	Text        string
	ReleaseURL  string
	Payload     map[string]any
	DryRunTitle string
}

// Sender is the telegram.Bot subset Runner needs.
type Sender interface {
	SendMessage(context.Context, string, string, telegram.ParseMode) (int64, error)
}

// Runner owns the common release workflow: fetch candidates, skip seen rows,
// render, dry-run or send, then record state.
type Runner struct {
	Sources []Source
	Channel string

	Bot      Sender
	Releases *store.Releases
	Posts    *store.Posts
	Logger   *slog.Logger

	DryRun bool
	DryOut io.Writer

	// MaxPostsPerRun caps the send attempts per Run across all sources.
	// Dry runs are not capped: they write nothing, so a cap would hide every
	// candidate past the limit on each repeated run. Zero means DefaultMaxPostsPerRun; a negative value
	// (UnlimitedPosts) disables the cap. A failed send still consumes a slot,
	// so a Telegram outage stops after this many attempts instead of trying
	// every unseen release. A Seeder's one-off notice is not counted. "Zero
	// posts" is not expressible; use DryRun for that.
	MaxPostsPerRun int
}

// Result summarizes one Runner pass.
type Result struct {
	Items []ItemResult
}

// Outcome is the terminal state of one candidate in a Run. The zero value
// means the candidate failed before reaching one, so an item that fell out of
// the flow early is reported honestly rather than as a success with no flag.
type Outcome uint8

const (
	OutcomeError    Outcome = iota // validation, store, render or send failure; see the Run error
	OutcomePosted                  // announcement sent and recorded
	OutcomeSeen                    // already in releases_seen
	OutcomeDeferred                // the source asked to wait (ErrDeferred)
	OutcomeSeeded                  // recorded as history on a source's first run, not posted
	OutcomeCapped                  // unseen, but left for a later run because MaxPostsPerRun was reached
	OutcomeRendered                // dry run: announcement rendered to DryOut, nothing sent or recorded
	OutcomeExpired                 // never posted: recorded as seen without a message (Candidate.Expired)
)

var outcomeNames = [...]string{"error", "posted", "seen", "deferred", "seeded", "capped", "rendered", "expired"}

func (o Outcome) String() string {
	if int(o) < len(outcomeNames) {
		return outcomeNames[o]
	}
	return fmt.Sprintf("outcome(%d)", uint8(o))
}

// ItemResult records what happened to one candidate.
type ItemResult struct {
	Source    string
	Package   string
	Version   string
	Outcome   Outcome
	MessageID int64 // set for OutcomePosted, and for OutcomeSeeded when a notice was sent
}

// Count returns the number of items that ended in the given outcome.
func (r *Result) Count(o Outcome) int {
	if r == nil {
		return 0
	}
	n := 0
	for _, item := range r.Items {
		if item.Outcome == o {
			n++
		}
	}
	return n
}

// PostedCount returns the number of candidates posted in this run.
func (r *Result) PostedCount() int { return r.Count(OutcomePosted) }

// SeededCount returns the number of candidates recorded as history by a
// Seeder source in this run.
func (r *Result) SeededCount() int { return r.Count(OutcomeSeeded) }

// CappedCount returns the number of unseen candidates left for a later run
// because the per-run post limit was reached.
func (r *Result) CappedCount() int { return r.Count(OutcomeCapped) }

// postLimit resolves MaxPostsPerRun to an effective limit.
func (r *Runner) postLimit() int {
	switch {
	case r.MaxPostsPerRun < 0:
		return math.MaxInt
	case r.MaxPostsPerRun == 0:
		return DefaultMaxPostsPerRun
	default:
		return r.MaxPostsPerRun
	}
}

// Run executes one release-watcher pass.
func (r *Runner) Run(ctx context.Context) (*Result, error) {
	log := r.logger()
	res := &Result{}
	var errs []error
	limit := r.postLimit()
	attempts := 0

	for _, source := range r.Sources {
		if source == nil {
			continue
		}
		sourceName := source.Name()
		candidates, err := source.Candidates(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("source %s candidates: %w", sourceName, err))
			continue
		}
		if len(candidates) == 0 {
			log.Info("no release candidates", "source", sourceName)
			continue
		}
		for i := range candidates {
			if candidates[i].Source == "" {
				candidates[i].Source = sourceName
			}
		}

		if seeder, ok := source.(Seeder); ok {
			seeded, err := r.seedIfFirstRun(ctx, seeder, sourceName, candidates, res, log)
			if err != nil {
				errs = append(errs, fmt.Errorf("source %s seed: %w", sourceName, err))
				continue
			}
			if seeded {
				continue
			}
		}

		if group, ok := source.(GroupedSource); ok {
			candidates, err = r.groupUnseen(ctx, group, candidates, res)
			if err != nil {
				errs = append(errs, fmt.Errorf("group %s: %w", sourceName, err))
				continue
			}
		}
		for _, cand := range candidates {
			item, attempted, err := r.handleCandidate(ctx, cand, attempts >= limit, log)
			res.Items = append(res.Items, item)
			if attempted {
				attempts++
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
		}
	}
	if n := res.CappedCount(); n > 0 {
		log.Warn("per-run send budget exhausted; remaining releases wait for the next run",
			"limit", limit,
			"attempted", attempts,
			"posted", res.PostedCount(),
			"capped", n)
	}

	return res, errors.Join(errs...)
}

// groupUnseen runs after seedIfFirstRun has validated the package and
// versions. Keep the expensive group render behind the usual send cap.
func (r *Runner) groupUnseen(ctx context.Context, source GroupedSource, candidates []Candidate, res *Result) ([]Candidate, error) {
	history, err := r.Releases.Versions(ctx, source.SeedPackage())
	if err != nil {
		return nil, fmt.Errorf("load group history: %w", err)
	}
	seen := make(map[string]bool, len(history))
	for _, version := range history {
		seen[version] = true
	}
	var unseen []Candidate
	var rows []store.SeenRelease
	for _, c := range candidates {
		if seen[c.Version] {
			res.Items = append(res.Items, ItemResult{Source: c.Source, Package: c.Package, Version: c.Version, Outcome: OutcomeSeen})
			continue
		}
		unseen = append(unseen, c)
		rows = append(rows, store.SeenRelease{Package: c.Package, Version: c.Version, ReleaseURL: c.URL})
	}
	if len(unseen) == 0 {
		return nil, nil
	}
	first := unseen[0]
	first.group = rows
	first.Render = func(ctx context.Context) (*Announcement, error) {
		return source.RenderGroup(ctx, unseen, history)
	}
	return []Candidate{first}, nil
}

// validateCandidate rejects candidates that cannot be posted or recorded.
// Both the per-candidate path and the seed path use it, so an empty version
// can never reach releases_seen (SQLite NOT NULL accepts "").
func validateCandidate(cand Candidate, grouped bool) error {
	if cand.Package == "" {
		return errors.New("release candidate package is required")
	}
	if cand.Version == "" {
		return fmt.Errorf("release candidate %s: version is required", cand.Package)
	}
	if grouped && cand.Expired != "" {
		return fmt.Errorf("grouped candidate %s %s cannot expire", cand.Package, cand.Version)
	}
	if !grouped && cand.Render == nil {
		return fmt.Errorf("release candidate %s %s: render func is required", cand.Package, cand.Version)
	}
	return nil
}

// handleCandidate processes one candidate. attempted reports whether a send
// slot was consumed (a send was made, even if it failed) so Run can enforce
// MaxPostsPerRun; dry-run renders do not consume one.
func (r *Runner) handleCandidate(ctx context.Context, cand Candidate, limitReached bool, log *slog.Logger) (item ItemResult, attempted bool, err error) {
	item = ItemResult{
		Source:  cand.Source,
		Package: cand.Package,
		Version: cand.Version,
	}
	if err := validateCandidate(cand, false); err != nil {
		return item, false, err
	}

	seen, err := r.Releases.HasSeen(ctx, cand.Package, cand.Version)
	if err != nil {
		return item, false, fmt.Errorf("store lookup %s %s: %w", cand.Package, cand.Version, err)
	}
	if seen {
		item.Outcome = OutcomeSeen
		log.Info("no new release",
			"source", cand.Source,
			"package", cand.Package,
			"version", cand.Version)
		return item, false, nil
	}

	if cand.Expired != "" {
		return r.expire(ctx, cand, item, log)
	}

	// Checked after the seen lookup so only genuinely new releases count,
	// and before Render so no upstream calls are spent on a capped item.
	if limitReached {
		item.Outcome = OutcomeCapped
		log.Info("release skipped: per-run send budget exhausted; will be posted on a later run",
			"source", cand.Source,
			"package", cand.Package,
			"version", cand.Version)
		return item, false, nil
	}

	ann, err := cand.Render(ctx)
	if err != nil {
		if errors.Is(err, ErrDeferred) {
			item.Outcome = OutcomeDeferred
			log.Info("release deferred",
				"source", cand.Source,
				"package", cand.Package,
				"version", cand.Version,
				"reason", err.Error())
			return item, false, nil
		}
		return item, false, fmt.Errorf("render release %s %s: %w", cand.Package, cand.Version, err)
	}
	if ann == nil {
		return item, false, fmt.Errorf("render release %s %s: nil announcement", cand.Package, cand.Version)
	}
	if ann.Text == "" {
		return item, false, fmt.Errorf("render release %s %s: empty announcement", cand.Package, cand.Version)
	}

	if r.DryRun {
		r.printDryRun(cand, ann, log)
		item.Outcome = OutcomeRendered
		return item, false, nil // dry-run renders everything; no send slot consumed
	}

	msgID, err := r.Bot.SendMessage(ctx, r.Channel, ann.Text, telegram.ParseModeMarkdownV2)
	if err != nil {
		return item, true, fmt.Errorf("telegram send %s %s: %w", cand.Package, cand.Version, err)
	}
	item.MessageID = msgID

	// The message is out: record it even if the run is being stopped.
	recCtx, cancel := store.AfterSend(ctx)
	defer cancel()
	if len(cand.group) > 0 {
		err = r.Releases.RecordSeenBatch(recCtx, cand.group, msgID)
	} else {
		err = r.Releases.RecordSeen(recCtx, cand.Package, cand.Version, msgID, ann.ReleaseURL)
	}
	if err != nil {
		return item, true, fmt.Errorf("record release %s %s: %w", cand.Package, cand.Version, err)
	}
	item.Outcome = OutcomePosted // sent and recorded; a failed record stays OutcomeError with the message id

	payload, err := json.Marshal(r.payload(cand, ann))
	if err != nil {
		return item, true, fmt.Errorf("marshal release payload %s %s: %w", cand.Package, cand.Version, err)
	}
	if _, err := r.Posts.Record(recCtx, store.KindRelease, string(payload), msgID); err != nil {
		log.Error("record posts_log failed; release was posted and recorded but the audit row is missing",
			"source", cand.Source,
			"package", cand.Package,
			"version", cand.Version,
			"err", err)
	}

	log.Info("posted release",
		"source", cand.Source,
		"package", cand.Package,
		"version", cand.Version,
		"message_id", msgID)
	return item, true, nil
}

// expire records an unseen expired candidate as seen without posting it,
// with one Warn line; later runs find it seen and stay quiet. A dry run only
// logs.
func (r *Runner) expire(ctx context.Context, cand Candidate, item ItemResult, log *slog.Logger) (ItemResult, bool, error) {
	if !r.DryRun {
		if err := r.Releases.RecordSeen(ctx, cand.Package, cand.Version, 0, cand.URL); err != nil {
			return item, false, fmt.Errorf("record expired release %s %s: %w", cand.Package, cand.Version, err)
		}
	}
	item.Outcome = OutcomeExpired
	msg := "release never posted: expired; recorded as seen"
	if r.DryRun {
		msg = "dry-run: release never posted: expired; would be recorded as seen"
	}
	log.Warn(msg,
		"source", cand.Source,
		"package", cand.Package,
		"version", cand.Version,
		"reason", cand.Expired)
	return item, false, nil
}

// seedIfFirstRun applies the Seeder contract. It returns true when the
// candidates were consumed as history (or would have been, in dry-run) and
// must not be handled individually.
func (r *Runner) seedIfFirstRun(ctx context.Context, seeder Seeder, sourceName string, cands []Candidate, res *Result, log *slog.Logger) (bool, error) {
	pkg := seeder.SeedPackage()
	if pkg == "" {
		return false, errors.New("seed package is required")
	}
	_, grouped := seeder.(GroupedSource)
	for _, cand := range cands {
		if err := validateCandidate(cand, grouped); err != nil {
			return false, err
		}
		if cand.Package != pkg {
			return false, fmt.Errorf("seed candidate %s %s: package does not match seed package %s", cand.Package, cand.Version, pkg)
		}
	}
	_, err := r.Releases.GetLatestSeen(ctx, pkg)
	if err == nil {
		return false, nil // history already recorded: normal per-candidate flow
	}
	if !errors.Is(err, store.ErrNotFound) {
		return false, fmt.Errorf("store lookup %s: %w", pkg, err)
	}

	ann, err := seeder.SeedNotice(ctx, cands)
	if err != nil {
		return false, fmt.Errorf("render seed notice: %w", err)
	}
	if ann != nil && ann.Text == "" {
		return false, errors.New("render seed notice: empty announcement")
	}

	items := make([]ItemResult, 0, len(cands))
	for _, cand := range cands {
		items = append(items, ItemResult{Source: cand.Source, Package: cand.Package, Version: cand.Version, Outcome: OutcomeSeeded})
	}

	if r.DryRun {
		r.printDrySeed(sourceName, cands, ann, log)
		res.Items = append(res.Items, items...)
		return true, nil
	}

	var msgID int64
	if ann != nil {
		msgID, err = r.Bot.SendMessage(ctx, r.Channel, ann.Text, telegram.ParseModeMarkdownV2)
		if err != nil {
			return false, fmt.Errorf("telegram send seed notice: %w", err)
		}
	}

	// One transaction, after the notice: a partially recorded history would
	// make the next run skip seeding and announce every leftover item
	// individually. See Seeder for the failure semantics.
	// Once a notice is out, record the history even if the run is being
	// stopped; otherwise the next run would post the notice again.
	recCtx, cancel := store.AfterSend(ctx)
	defer cancel()
	rows := make([]store.SeenRelease, 0, len(cands))
	for _, cand := range cands {
		rows = append(rows, store.SeenRelease{Package: cand.Package, Version: cand.Version, ReleaseURL: cand.URL})
	}
	if err := r.Releases.RecordSeenBatch(recCtx, rows, msgID); err != nil {
		if msgID != 0 {
			log.Error("seed notice was posted but history was not recorded; the notice will be repeated on the next run",
				"source", sourceName,
				"package", pkg,
				"message_id", msgID,
				"err", err)
			return false, fmt.Errorf("record seeded history %s (notice message_id=%d already posted): %w", pkg, msgID, err)
		}
		return false, fmt.Errorf("record seeded history %s: %w", pkg, err)
	}
	for i := range items {
		items[i].MessageID = msgID
	}
	res.Items = append(res.Items, items...)

	payload, err := json.Marshal(map[string]any{
		"source":            sourceName,
		"package":           pkg,
		"count":             len(cands),
		"notice_posted":     ann != nil,
		"notice_message_id": msgID,
	})
	if err != nil {
		return true, fmt.Errorf("marshal seed payload %s: %w", pkg, err)
	}
	if _, err := r.Posts.Record(recCtx, store.KindSeed, string(payload), msgID); err != nil {
		log.Error("record posts_log failed; history was recorded but the seed audit row is missing",
			"source", sourceName,
			"package", pkg,
			"kind", store.KindSeed,
			"err", err)
	}

	log.Info("seeded source history",
		"source", sourceName,
		"package", pkg,
		"count", len(cands),
		"notice_posted", ann != nil,
		"message_id", msgID)
	return true, nil
}

func (r *Runner) printDrySeed(sourceName string, cands []Candidate, ann *Announcement, log *slog.Logger) {
	out := r.DryOut
	if out == nil {
		out = os.Stdout
	}
	log.Info("dry-run: first run would seed source history; no Telegram send, no DB writes",
		"source", sourceName,
		"count", len(cands),
		"notice_posted", ann != nil)
	_, _ = fmt.Fprintf(out, "\n---- SEED %s - would record %d candidates as seen ----\n", sourceName, len(cands))
	for _, cand := range cands {
		_, _ = fmt.Fprintf(out, "  %s %s\n", cand.Package, cand.Version)
	}
	if ann != nil {
		_, _ = fmt.Fprintf(out, "---- SEED NOTICE - %d bytes ----\n%s\n", len(ann.Text), ann.Text)
	} else {
		_, _ = fmt.Fprint(out, "---- SEED NOTICE - none (silent seed) ----\n")
	}
	_, _ = fmt.Fprint(out, "---- END DRY-RUN ----\n")
}

func (r *Runner) payload(cand Candidate, ann *Announcement) map[string]any {
	if len(ann.Payload) > 0 {
		return ann.Payload
	}
	return map[string]any{
		"source":  cand.Source,
		"package": cand.Package,
		"version": cand.Version,
		"url":     ann.ReleaseURL,
	}
}

func (r *Runner) printDryRun(cand Candidate, ann *Announcement, log *slog.Logger) {
	out := r.DryOut
	if out == nil {
		out = os.Stdout
	}
	title := ann.DryRunTitle
	if title == "" {
		title = cand.Package + " " + cand.Version
	}
	log.Info("dry-run: rendering release message; no Telegram send, no DB writes",
		"source", cand.Source,
		"package", cand.Package,
		"version", cand.Version,
		"bytes", len(ann.Text))
	_, _ = fmt.Fprintf(out, "\n---- RELEASE %s - %d bytes ----\n%s\n---- END DRY-RUN ----\n",
		title, len(ann.Text), ann.Text)
}

func (r *Runner) logger() *slog.Logger {
	if r.Logger != nil {
		return r.Logger
	}
	return slog.Default()
}
