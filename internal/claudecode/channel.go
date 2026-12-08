// Package claudecode implements the Claude Code release source: read the
// version on the native installer's "latest" release channel (the one
// `claude update` follows), cross-check it against GitHub's "Latest
// release" marker, fetch release notes from GitHub (with a CHANGELOG
// fallback), and format a MarkdownV2 announcement for the shared
// releasewatch runner.
package claudecode

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/olegiv/it-digest-bot/internal/httpx"
)

// DefaultChannelBaseURL is where the native Claude Code installer reads its
// release channels (see https://claude.ai/install.sh): <base>/latest holds
// the version `claude update` installs, as plain text. npm's `latest`
// dist-tag is not a substitute: in December 2026 versions 2.1.339 and
// 2.1.340 reached this channel (and npm's `next` tag) while npm's `latest`
// stayed at 2.1.337 for days.
const DefaultChannelBaseURL = "https://downloads.claude.ai/claude-code-releases"

// LatestChannel is the release channel the watcher follows.
const LatestChannel = "latest"

// maxChannelBody caps the bytes read from a channel file. A version such
// as "2.1.340\n" is a few bytes; anything near the cap is not a version.
const maxChannelBody = 256

// channelVersionRe accepts only a plain MAJOR.MINOR.PATCH version, the form
// the channel serves and GitHub tags (without their "v") carry.
var channelVersionRe = regexp.MustCompile(`^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$`)

// ChannelClient reads the version on a Claude Code release channel.
type ChannelClient struct {
	baseURL string
	http    *httpx.Client
}

// NewChannelClient returns a client for the public release channels.
func NewChannelClient(h *httpx.Client) *ChannelClient {
	return &ChannelClient{
		baseURL: DefaultChannelBaseURL,
		http:    h,
	}
}

// WithBaseURL overrides the channel base URL for tests.
func (c *ChannelClient) WithBaseURL(u string) *ChannelClient {
	c.baseURL = u
	return c
}

// FetchLatest returns the version on the "latest" release channel. It
// fails on any answer that is not a plain MAJOR.MINOR.PATCH version.
func (c *ChannelClient) FetchLatest(ctx context.Context) (string, error) {
	u := strings.TrimRight(c.baseURL, "/") + "/" + LatestChannel
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", fmt.Errorf("build release channel request: %w", err)
	}
	req.Header.Set("Accept", "text/plain")

	resp, err := c.http.Do(ctx, req)
	if err != nil {
		return "", fmt.Errorf("fetch claude code release channel %s: %w", LatestChannel, err)
	}
	if resp == nil {
		return "", fmt.Errorf("fetch claude code release channel %s: nil response", LatestChannel)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxChannelBody))
		return "", fmt.Errorf("claude code release channel %s: http %d", LatestChannel, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChannelBody+1))
	if err != nil {
		return "", fmt.Errorf("read release channel response: %w", err)
	}
	if len(body) > maxChannelBody {
		return "", fmt.Errorf("claude code release channel %s: response exceeds %d bytes", LatestChannel, maxChannelBody)
	}
	version := strings.TrimSpace(string(body))
	if !channelVersionRe.MatchString(version) {
		return "", fmt.Errorf("claude code release channel %s: not a version: %s", LatestChannel, quoteShort(version))
	}
	return version, nil
}

// quoteShort quotes at most the first 32 bytes of s, so an unexpected
// answer cannot put control characters or a long payload into the logs.
func quoteShort(s string) string {
	const limit = 32
	if len(s) > limit {
		return strconv.Quote(s[:limit]) + "…"
	}
	return strconv.Quote(s)
}
