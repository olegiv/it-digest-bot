// Package httpx provides a shared HTTP client with a sane timeout, a
// project-wide User-Agent, and bounded retry/backoff on transient errors.
package httpx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/olegiv/it-digest-bot/internal/version"
)

const (
	DefaultTimeout    = 30 * time.Second
	DefaultMaxRetries = 3
	DefaultBaseDelay  = 500 * time.Millisecond

	// MaxRetryAfter is the longest upstream Retry-After that Do waits for.
	// Every command is a one-shot run under a systemd timer: an upstream
	// asking for a longer pause is treated as unavailable, and Do returns
	// the last error at once instead of sleeping. Without the cap a hostile
	// or broken server could stall a run for hours and make the next
	// scheduled run be skipped.
	MaxRetryAfter = 60 * time.Second

	// maxRetryAfterSeconds bounds the parsed header before it is converted
	// to a Duration, so a huge value cannot overflow into a negative delay.
	maxRetryAfterSeconds = 7 * 24 * 60 * 60

	// maxRedirects matches net/http's default policy, which a custom
	// CheckRedirect replaces.
	maxRedirects = 10
)

// ErrInsecureRedirect is returned by Client.Do when a server redirects an
// https request to plain http. Following it would resend the request (and,
// for a same-host redirect, its Authorization header) unencrypted and let a
// network attacker answer it, so the default client refuses it.
var ErrInsecureRedirect = errors.New("refused redirect from https to http")

// redirectError carries the refused target so Do can report it through the
// client's URL sanitizer instead of net/http's raw *url.Error text.
type redirectError struct {
	target *url.URL
}

func (e *redirectError) Error() string { return ErrInsecureRedirect.Error() }
func (e *redirectError) Unwrap() error { return ErrInsecureRedirect }

// checkRedirect is the default client's redirect policy: net/http's limit of
// maxRedirects, no https → http downgrade, and no API-key headers sent to
// another host. http → http stays allowed so plain-http loopback fixtures
// keep working.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if len(via) > 0 && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return &redirectError{target: req.URL}
	}
	// net/http drops Authorization and Cookie on a redirect to another
	// domain but forwards every other header. Drop API-key headers too
	// (the Anthropic client sends x-api-key) unless the host is unchanged.
	if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		for _, h := range apiKeyHeaders {
			req.Header.Del(h)
		}
	}
	return nil
}

// apiKeyHeaders are credential headers that must not follow a redirect to
// another host.
var apiKeyHeaders = []string{"X-Api-Key", "Api-Key", "X-Goog-Api-Key"}

// Client wraps *http.Client with retry/backoff and default headers.
type Client struct {
	http         *http.Client
	userAgent    string
	maxRetries   int
	baseDelay    time.Duration
	sleep        func(context.Context, time.Duration) error
	urlSanitizer func(*url.URL) string
	retryable    RetryPolicy
	recoveryLog  *slog.Logger
}

// RetryPolicy decides whether Do may retry after one attempt: status is the
// response status, or 0 when err is the transport error of a request that
// got no response. A nil policy means DefaultRetryable.
type RetryPolicy func(status int, err error) bool

// DefaultRetryable retries network errors, 429 and 5xx. That suits reads
// and idempotent requests; a request with a side effect that must not be
// repeated (posting a message) needs a narrower policy, because a 5xx or a
// dropped connection does not prove the server did not act on it.
func DefaultRetryable(status int, err error) bool {
	if err != nil {
		return true
	}
	return isRetryableStatus(status)
}

// NotSentRetryable retries only what certainly did not reach the server
// (see NotSent) and HTTP 429, which rejects the request without acting on
// it. Any other failure is returned at once, so a non-idempotent request
// is never repeated after the server may already have processed it.
func NotSentRetryable(status int, err error) bool {
	if err != nil {
		return NotSent(err)
	}
	return status == http.StatusTooManyRequests
}

// NotSent reports whether err shows the request never reached the server:
// DNS resolution or connection setup failed.
func NotSent(err error) bool {
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	if oe, ok := errors.AsType[*net.OpError](err); ok {
		return oe.Op == "dial"
	}
	return false
}

// Option configures the client at construction time.
type Option func(*Client)

// WithGETRecoveryLogger logs one event when a retried GET returns 2xx headers.
// Reading and validating the body remain the caller's responsibility.
func WithGETRecoveryLogger(log *slog.Logger) Option {
	return func(cl *Client) { cl.recoveryLog = log }
}

// WithHTTPClient installs a custom *http.Client (e.g. from httptest). Its
// own CheckRedirect applies; the https → http refusal of the default client
// does not.
func WithHTTPClient(c *http.Client) Option {
	return func(cl *Client) { cl.http = c }
}

// WithTimeout overrides the request timeout. The httpx default suits
// ordinary APIs and feeds; long-running LLM calls can override it.
func WithTimeout(d time.Duration) Option {
	return func(cl *Client) {
		if cl.http != nil {
			cl.http.Timeout = d
		}
	}
}

// WithMaxRetries overrides the default retry budget.
func WithMaxRetries(n int) Option {
	return func(cl *Client) { cl.maxRetries = n }
}

// WithBaseDelay overrides the default backoff base.
func WithBaseDelay(d time.Duration) Option {
	return func(cl *Client) { cl.baseDelay = d }
}

// WithUserAgent overrides the default UA (useful in tests).
func WithUserAgent(ua string) Option {
	return func(cl *Client) { cl.userAgent = ua }
}

// WithSleep overrides the sleep implementation (tests can zero it out).
func WithSleep(fn func(context.Context, time.Duration) error) Option {
	return func(cl *Client) { cl.sleep = fn }
}

// WithURLSanitizer customizes how request URLs appear in error messages.
// The default masks userinfo credentials only (url.URL.Redacted); callers
// whose URLs embed secrets in the path — e.g. Telegram's /bot<TOKEN>/ —
// must install a sanitizer that also masks those segments.
func WithURLSanitizer(fn func(*url.URL) string) Option {
	return func(cl *Client) {
		if fn != nil {
			cl.urlSanitizer = fn
		}
	}
}

// WithRetryPolicy replaces DefaultRetryable for this client.
func WithRetryPolicy(fn RetryPolicy) Option {
	return func(cl *Client) { cl.retryable = fn }
}

// SetRetryPolicy installs a retry policy on an existing Client. Like
// SetURLSanitizer it lets a subclient owner (telegram.Bot) enforce its
// invariant on an injected client. nil restores DefaultRetryable.
func (c *Client) SetRetryPolicy(fn RetryPolicy) { c.retryable = fn }

func (c *Client) shouldRetry(status int, err error) bool {
	if c.retryable == nil {
		return DefaultRetryable(status, err)
	}
	return c.retryable(status, err)
}

// SetURLSanitizer installs (or replaces) the sanitizer on an existing
// Client. Callers that own a subclient's security invariant (e.g.
// telegram.Bot, news.FeedFetcher) use this to guarantee their sanitizer
// is wired in even if the Client was constructed elsewhere without it.
// nil is ignored.
func (c *Client) SetURLSanitizer(fn func(*url.URL) string) {
	if fn != nil {
		c.urlSanitizer = fn
	}
}

func defaultURLSanitizer(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Redacted()
}

// New returns a Client with sensible defaults.
func New(opts ...Option) *Client {
	c := &Client{
		http:         &http.Client{Timeout: DefaultTimeout, CheckRedirect: checkRedirect},
		userAgent:    version.UserAgent(),
		maxRetries:   DefaultMaxRetries,
		baseDelay:    DefaultBaseDelay,
		sleep:        sleepCtx,
		urlSanitizer: defaultURLSanitizer,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// DoPage adds the caller's numeric page offset to this request's recovery
// log. Use a client copy so concurrent requests keep their own metadata.
func (c *Client) DoPage(ctx context.Context, req *http.Request, offset int) (*http.Response, error) {
	page := *c
	if page.recoveryLog != nil {
		page.recoveryLog = page.recoveryLog.With("offset", offset)
	}
	return page.Do(ctx, req)
}

// Do executes req with retry/backoff. The caller is responsible for closing
// the response body on success.
//
// Transient conditions: network errors, 429, 5xx. A Retry-After header (if
// present and parseable) overrides the jittered exponential backoff; one
// longer than MaxRetryAfter ends the retries with the last error. On a
// retry, the request body is refreshed via req.GetBody (which net/http sets
// automatically for bytes.Buffer / bytes.Reader / strings.Reader bodies).
// If the request has no GetBody — e.g. a streaming body the caller built
// manually — retries are skipped on POST/PUT/PATCH and we return the last
// error to avoid sending a half-consumed body.
func (c *Client) Do(ctx context.Context, req *http.Request) (*http.Response, error) {
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.userAgent)
	}
	req = req.WithContext(ctx)

	var lastErr error
	var reasons []string
	var started time.Time
	if req.Method == http.MethodGet && c.recoveryLog != nil {
		started = time.Now()
	}
	attempts := 0
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			if req.Body != nil {
				if req.GetBody == nil {
					// Cannot safely re-send a half-consumed body; bail out
					// with the previous error so the wrapped retry-exhaust
					// path still returns through urlSanitizer below.
					break
				}
				body, err := req.GetBody()
				if err != nil {
					return nil, fmt.Errorf("refresh request body for retry: %w", err)
				}
				req.Body = body
			}
			delay := backoff(attempt, c.baseDelay)
			if ra := retryAfter(lastResp(lastErr)); ra > 0 {
				if ra > MaxRetryAfter {
					lastErr = fmt.Errorf("%w (Retry-After %s exceeds the %s limit)", lastErr, ra, MaxRetryAfter)
					break
				}
				delay = ra
			}
			if err := c.sleep(ctx, delay); err != nil {
				return nil, err
			}
			if !started.IsZero() {
				reasons = append(reasons, retryReason(lastErr))
			}
		}

		attempts++
		resp, err := c.http.Do(req)
		if err != nil {
			// A refused downgrade is policy, not a transient fault: don't
			// retry it.
			if re, ok := errors.AsType[*redirectError](err); ok {
				return nil, fmt.Errorf("%s %s: redirect to %s: %w",
					req.Method, c.urlSanitizer(req.URL), c.urlSanitizer(re.target), ErrInsecureRedirect)
			}
			err = c.sanitizeError(err)
			lastErr = err
			// Client.Timeout also wraps DeadlineExceeded. A GET may use the
			// remaining retry budget while its caller is still waiting.
			if ctx.Err() != nil || errors.Is(err, context.Canceled) ||
				(req.Method != http.MethodGet && errors.Is(err, context.DeadlineExceeded)) {
				return nil, err
			}
			if !c.shouldRetry(0, err) {
				break
			}
			continue
		}
		if resp == nil {
			lastErr = errors.New("nil http response")
			continue
		}
		if !c.shouldRetry(resp.StatusCode, nil) {
			if len(reasons) > 0 && resp.StatusCode >= 200 && resp.StatusCode < 300 {
				c.recoveryLog.InfoContext(ctx, "GET recovered after retry",
					"host", req.URL.Hostname(), "attempts", attempts, "reasons", reasons,
					"status", resp.StatusCode, "elapsed_ms", time.Since(started).Milliseconds())
			}
			return resp, nil
		}
		// retryable status — drain + close and loop.
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		lastErr = &statusError{status: resp.StatusCode, header: resp.Header}
	}
	return nil, fmt.Errorf("%s %s: giving up after %d attempts: %w",
		req.Method, c.urlSanitizer(req.URL), attempts, lastErr)
}

// Log only classifications. Raw transport errors can contain credentials.
func retryReason(err error) string {
	if se, ok := errors.AsType[*statusError](err); ok {
		return "http_" + strconv.Itoa(se.status)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		return "timeout"
	}
	return "transport"
}

// sanitizeError rewrites the URL inside net/http's *url.Error with the
// client's sanitizer. Its Error() text otherwise carries the raw request URL
// — for Telegram, /bot<TOKEN>/ — into every network-failure message. The
// wrapped cause is kept, so errors.Is / errors.As still see it.
func (c *Client) sanitizeError(err error) error {
	ue, ok := err.(*url.Error) //nolint:errorlint // net/http returns *url.Error unwrapped; only that top-level value is rewritten
	if !ok {
		return err
	}
	clean := "[unparsable URL]"
	if u, perr := url.Parse(ue.URL); perr == nil {
		clean = c.urlSanitizer(u)
	}
	return &url.Error{Op: ue.Op, URL: clean, Err: ue.Err}
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= 500
}

type statusError struct {
	status int
	header http.Header
}

func (e *statusError) Error() string {
	return fmt.Sprintf("http %d %s", e.status, http.StatusText(e.status))
}

func (e *statusError) Status() int         { return e.status }
func (e *statusError) Header() http.Header { return e.header }

// lastResp extracts the most recent http.Header from a retry error, if any.
func lastResp(err error) http.Header {
	if se, ok := errors.AsType[*statusError](err); ok {
		return se.header
	}
	return nil
}

func retryAfter(h http.Header) time.Duration {
	if h == nil {
		return 0
	}
	v := h.Get("Retry-After")
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(min(secs, maxRetryAfterSeconds)) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// backoff returns base * 2^(attempt-1), jittered by ±25%.
func backoff(attempt int, base time.Duration) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	d := base << (attempt - 1)
	jitter := time.Duration(rand.Int64N(int64(d)/2)) - d/4
	return d + jitter
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
