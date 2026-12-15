// Package suryphp watches PHP source package revisions in SURY's Debian 13 repository.
package suryphp

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	deb "github.com/knqyf263/go-deb-version"
	"github.com/ulikunitz/xz"
)

const (
	repository  = "https://packages.sury.org/php/"
	indexURL    = repository + "dists/trixie/main/source/Sources.gz"
	maxArchive  = 4 << 20
	maxBranches = 24
	maxVersion  = 64
)

var (
	checksumRE   = regexp.MustCompile(`^[a-f0-9]{64}$`)
	preReleaseRE = regexp.MustCompile(`(?i)^[0-9:.]+~?(?:alpha|beta|rc|dev)[0-9]*-`)
	packageRE    = regexp.MustCompile(`^php[0-9]{1,3}\.[0-9]{1,3}$`)
	versionRE    = regexp.MustCompile(`^(?:[0-9]{1,8}:)?([0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,5}-[0-9][a-zA-Z0-9+.~]*$`)
)

type release struct {
	name, version, url, checksum string
	size                         int64
}

func branch(version string) string {
	if m := versionRE.FindStringSubmatch(version); m != nil && len(version) <= maxVersion {
		return "php" + m[1]
	}
	return ""
}

func (s *Source) fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("build SURY request: %w", err)
	}
	resp, err := s.http.Do(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("fetch SURY metadata: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("SURY HTTP %d", resp.StatusCode)
	}
	return readBounded(resp.Body, limit)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read SURY data: %w", err)
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("SURY data exceeds %d bytes", limit)
	}
	return b, nil
}

func parseIndex(data []byte) ([]release, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("open Sources.gz: %w", err)
	}
	defer func() { _ = r.Close() }()
	body, err := readBounded(r, 4<<20)
	if err != nil {
		return nil, err
	}
	latest := map[string]release{}
	for stanza := range strings.SplitSeq(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n\n") {
		p, err := parseStanza(stanza)
		if err != nil {
			return nil, err
		}
		if p.name == "" {
			continue
		}
		if old, ok := latest[p.name]; ok {
			v, _ := deb.NewVersion(p.version)
			prev, _ := deb.NewVersion(old.version)
			if !v.GreaterThan(prev) {
				continue
			}
		}
		latest[p.name] = p
	}
	if len(latest) == 0 || len(latest) > maxBranches {
		return nil, fmt.Errorf("unexpected SURY PHP branch count %d", len(latest))
	}
	out := make([]release, 0, len(latest))
	for _, p := range latest {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b release) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// Rebuild the pool path from a validated package and version. Epochs are
// present in the changelog and database key but absent from filenames.
func parseStanza(stanza string) (release, error) {
	var p release
	var directory string
	var sums []string
	var field string
	for line := range strings.SplitSeq(stanza, "\n") {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if field == "Checksums-Sha256" {
				sums = append(sums, line)
			}
			continue
		}
		var value string
		field, value, _ = strings.Cut(line, ":")
		switch field {
		case "Package":
			p.name = strings.TrimSpace(value)
		case "Version":
			p.version = strings.TrimSpace(value)
		case "Directory":
			directory = strings.TrimSpace(value)
		}
	}
	if !packageRE.MatchString(p.name) || preReleaseRE.MatchString(p.version) {
		return release{}, nil
	}
	if branch(p.version) != p.name || directory != "pool/main/p/"+p.name {
		return release{}, fmt.Errorf("invalid SURY version or directory for %s", p.name)
	}
	version := p.version
	if _, rest, ok := strings.Cut(version, ":"); ok {
		version = rest
	}
	filename := p.name + "_" + version + ".debian.tar.xz"
	for _, line := range sums {
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != filename {
			continue
		}
		size, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || size <= 0 || size > maxArchive || !checksumRE.MatchString(f[0]) {
			break
		}
		p.size, p.checksum, p.url = size, f[0], repository+directory+"/"+filename
		return p, nil
	}
	return release{}, fmt.Errorf("missing or invalid SHA256 entry for %s", filename)
}

func (s *Source) changelog(ctx context.Context, p release) (string, error) {
	body, err := s.fetch(ctx, p.url, p.size)
	if err != nil {
		return "", err
	}
	if int64(len(body)) != p.size || fmt.Sprintf("%x", sha256.Sum256(body)) != p.checksum {
		return "", fmt.Errorf("SURY source archive size or SHA256 mismatch")
	}
	r, err := (xz.ReaderConfig{DictCap: 32 << 20}).NewReader(bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("open debian.tar.xz: %w", err)
	}
	// Never unpack to disk. Bound the total scan as well as the member.
	tr := tar.NewReader(io.LimitReader(r, 32<<20))
	for {
		h, err := tr.Next()
		if err != nil {
			return "", fmt.Errorf("find debian/changelog: %w", err)
		}
		if h.Typeflag == tar.TypeReg && strings.TrimPrefix(h.Name, "./") == "debian/changelog" {
			data, err := readBounded(tr, 2<<20)
			if err != nil {
				return "", err
			}
			return string(data), nil
		}
	}
}
