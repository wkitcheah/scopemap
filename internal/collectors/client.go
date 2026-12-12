package collectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UserAgent is sent on every upstream request: "scopemap/<version> (+url)".
// The version is read from the build info (the module version for
// `go install ...@vX.Y.Z`, "dev" for a local build), never from user input.
var UserAgent = userAgentFor(buildVersion())

const (
	uaProject = "https://github.com/wkitcheah/scopemap"
	// MaxTimeout is the hard ceiling on a single upstream request.
	MaxTimeout = 10 * time.Second

	maxBody       = 64 << 20 // 64 MiB
	maxRetryAfter = 30 * time.Second
)

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		return info.Main.Version
	}
	return ""
}

// userAgentFor builds the User-Agent for a module version string such as
// "v0.3.0", "(devel)" or "". Anything outside [A-Za-z0-9.+-] makes the
// version "dev", so the header can never carry spaces or control characters.
func userAgentFor(version string) string {
	v := strings.TrimPrefix(version, "v")
	if v == "" || len(v) > 64 {
		v = "dev"
	}
	for _, r := range v {
		ok := r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '+' || r == '-'
		if !ok {
			v = "dev"
			break
		}
	}
	return "scopemap/" + v + " (+" + uaProject + ")"
}

// StatusError is returned for a non-200 upstream response.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("upstream status %d", e.Code) }

// RedirectError is returned when a redirect was rejected by the Client's
// redirect policy. It is never retried.
type RedirectError struct{ Err error }

func (e *RedirectError) Error() string { return "redirect refused: " + e.Err.Error() }
func (e *RedirectError) Unwrap() error { return e.Err }

// Client is the shared HTTP client for upstream OSINT APIs: fixed User-Agent,
// <=10s timeout, per-provider rate limiting, exponential backoff on 429/5xx
// and transport errors, and no redirect following.
type Client struct {
	// MaxRetries is the number of retries after the first attempt.
	MaxRetries int
	// BaseBackoff is the first retry delay; it doubles on each retry.
	BaseBackoff time.Duration
	// MaxBody bounds how many response bytes are read; <=0 means the 64 MiB default.
	MaxBody int64

	http        *http.Client
	minInterval time.Duration

	mu   sync.Mutex
	last time.Time
}

// NewClient returns a Client that spaces requests at least minInterval apart.
// timeout is clamped to MaxTimeout. rt may be nil (default transport).
func NewClient(minInterval, timeout time.Duration, rt http.RoundTripper) *Client {
	if timeout <= 0 || timeout > MaxTimeout {
		timeout = MaxTimeout
	}
	return &Client{
		MaxRetries:  3,
		BaseBackoff: time.Second,
		minInterval: minInterval,
		http: &http.Client{
			Timeout:   timeout,
			Transport: rt,
			// Never follow redirects: a redirect could point at an unvetted host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// AllowRedirects opts this Client in to following at most maxHops redirects.
// check is called with every redirect target and must return an error to
// refuse it. Clients never follow redirects unless this is called, and the
// Client's overall timeout and body limit apply across all hops.
func (c *Client) AllowRedirects(maxHops int, check func(*url.URL) error) {
	c.http.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxHops {
			return &RedirectError{fmt.Errorf("more than %d redirects", maxHops)}
		}
		if err := check(req.URL); err != nil {
			return &RedirectError{err}
		}
		return nil
	}
}

// Get fetches url (a fixed provider endpoint) and returns the body.
func (c *Client) Get(ctx context.Context, url string) ([]byte, error) {
	return c.GetAccept(ctx, url, "application/json")
}

// GetAccept is Get with an explicit Accept header (e.g. application/dns-json).
func (c *Client) GetAccept(ctx context.Context, url, accept string) ([]byte, error) {
	return c.GetWith(ctx, url, accept, nil)
}

// GetWith is GetAccept plus extra request headers (e.g. Authorization). The
// User-Agent and Accept headers cannot be overridden. Errors never include
// header values: they carry only the URL and the upstream status.
func (c *Client) GetWith(ctx context.Context, url, accept string, extra http.Header) ([]byte, error) {
	var lastErr error
	delay := c.BaseBackoff
	for attempt := 0; attempt <= c.MaxRetries; attempt++ {
		if attempt > 0 {
			if err := sleep(ctx, delay); err != nil {
				return nil, err
			}
			delay *= 2
		}
		if err := c.wait(ctx); err != nil {
			return nil, err
		}
		body, retryAfter, retry, err := c.once(ctx, url, accept, extra)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retry || ctx.Err() != nil {
			break
		}
		if retryAfter > delay {
			delay = retryAfter
		}
	}
	return nil, lastErr
}

func (c *Client) once(ctx context.Context, url, accept string, extra http.Header) (body []byte, retryAfter time.Duration, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, false, err
	}
	for k, v := range extra {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", accept)
	resp, err := c.http.Do(req)
	if err != nil {
		var re *RedirectError
		return nil, 0, !errors.As(err, &re), err // a refused redirect is never retried
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), time.Now())
		return nil, retryAfter, true, &StatusError{resp.StatusCode}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, false, &StatusError{resp.StatusCode}
	}
	limit := c.MaxBody
	if limit <= 0 {
		limit = maxBody
	}
	body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, true, err
	}
	if int64(len(body)) > limit {
		return nil, 0, false, errors.New("upstream response too large")
	}
	return body, 0, false, nil
}

// parseRetryAfter understands both RFC 9110 forms (delay-seconds and
// HTTP-date). Invalid, negative or past values yield 0; the result is capped.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(v); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	if d <= 0 {
		return 0
	}
	return min(d, maxRetryAfter)
}

// wait enforces the per-provider minimum interval between requests.
func (c *Client) wait(ctx context.Context) error {
	c.mu.Lock()
	now := time.Now()
	at := c.last.Add(c.minInterval)
	if at.Before(now) {
		at = now
	}
	c.last = at
	c.mu.Unlock()
	return sleep(ctx, time.Until(at))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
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
