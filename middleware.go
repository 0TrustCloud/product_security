// Package product_security provides shared OWASP hardenings for 0Trust product apps
// (defcon.chat, bandy.chat, williwaw, social, mail, motionkb, search).
//
// These apps sit behind Mesh Access on 0trust.services (HTTP ZTNA + DBSC) and/or
// public hostnames; control-plane identity remains on 0trust.cloud. This package
// is product-edge defense in depth — not a replacement for mesh ZTNA / 0Trust VPN.
package product_security

import (
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const MaxRequestBodyBytes = 1 << 20 // 1 MiB default for interactive apps

// Options configures product HTTP defenses.
type Options struct {
	PublicOrigin           string
	ExtraOrigins           []string
	ServerToServerPrefixes []string
	ConnectSrcExtra        []string
	// MaxBodyBytes overrides the default 1 MiB request body cap (e.g. CDN uploads).
	// Zero keeps MaxRequestBodyBytes.
	MaxBodyBytes int64
	// CrossOriginResourcePolicy defaults to "same-site". CDN hosts that embed
	// media on other products should use "cross-origin".
	CrossOriginResourcePolicy string
}

// Middleware applies security headers, body limits, and CSRF origin checks.
func Middleware(opts Options, next http.Handler) http.Handler {
	if len(opts.ServerToServerPrefixes) == 0 {
		opts.ServerToServerPrefixes = []string{"/api/webhooks/"}
	}
	allowed := AllowedOrigins(opts.PublicOrigin, opts.ExtraOrigins)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetSecurityHeaders(w, opts)

		if r.Body != nil && r.Body != http.NoBody {
			limit := opts.MaxBodyBytes
			if limit <= 0 {
				// Interactive forms stay small; product CDN upload proxies accept multi-MB media.
				limit = MaxRequestBodyBytes
				if strings.HasPrefix(r.URL.Path, "/api/cdn/upload") {
					limit = 70 << 20
				}
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}

		if isStateChanging(r.Method) && !isServerPath(r.URL.Path, opts.ServerToServerPrefixes) {
			if !CSRFOK(r, allowed) {
				http.Error(w, "origin check failed", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Wrap is Middleware with defaults for a product public origin plus optional extra origin env keys.
func Wrap(publicOrigin string, next http.Handler, extraOriginEnvs ...string) http.Handler {
	var extra []string
	for _, env := range append(extraOriginEnvs, "OTRUST_ALLOWED_ORIGINS") {
		for _, part := range strings.Split(os.Getenv(env), ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				extra = append(extra, part)
			}
		}
	}
	return Middleware(Options{PublicOrigin: publicOrigin, ExtraOrigins: extra}, next)
}

// SecureServer returns an http.Server with production timeouts.
func SecureServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// CSRFOK accepts same-origin browser requests (Origin or Referer) and
// credentialed same-site fetch marked with X-Requested-With.
func CSRFOK(r *http.Request, allowed []string) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		return OriginAllowed(origin, allowed, r)
	}
	if HasValidReferer(r, allowed) {
		return true
	}
	if r.Header.Get("X-Requested-With") == "fetch" {
		return true
	}
	return false
}

// WSOriginOK is suitable for guikit.SetCheckOrigin.
func WSOriginOK(publicOrigin string, extraOriginEnvs ...string) func(*http.Request) bool {
	var extra []string
	for _, env := range append(extraOriginEnvs, "OTRUST_ALLOWED_ORIGINS") {
		for _, part := range strings.Split(os.Getenv(env), ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				extra = append(extra, part)
			}
		}
	}
	allowed := AllowedOrigins(publicOrigin, extra)
	return func(r *http.Request) bool {
		return CSRFOK(r, allowed)
	}
}

func SetSecurityHeaders(w http.ResponseWriter, opts Options) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	corp := strings.TrimSpace(opts.CrossOriginResourcePolicy)
	if corp == "" {
		corp = "same-site"
	}
	h.Set("Cross-Origin-Resource-Policy", corp)
	connect := []string{
		"'self'",
		"https://0trust.cloud",
		"https://*.0trust.cloud",
		"https://0trust.services",
		"https://*.0trust.services",
		"https://williwaw.app",
		"https://*.williwaw.app",
	}
	connect = append(connect, opts.ConnectSrcExtra...)
	h.Set("Content-Security-Policy", strings.Join([]string{
		"default-src 'self'",
		"script-src 'self' 'unsafe-inline'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: https: blob:",
		"media-src 'self' https://*.giphy.com https://*.tenor.com https://media.tenor.com https://0trust.social https://*.0trust.social",
		"connect-src " + strings.Join(connect, " "),
		"font-src 'self' data:",
		"object-src 'none'",
		"base-uri 'self'",
		"form-action 'self'",
		"frame-ancestors 'none'",
	}, "; "))
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
}

func AllowedOrigins(publicOrigin string, extra []string) []string {
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
			o := strings.ToLower(u.Scheme + "://" + u.Host)
			for _, e := range out {
				if e == o {
					return
				}
			}
			out = append(out, o)
		}
	}
	add(publicOrigin)
	for _, e := range extra {
		add(e)
	}
	return out
}

func HasValidReferer(r *http.Request, allowed []string) bool {
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref == "" {
		return false
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" {
		return false
	}
	return OriginAllowed(u.Scheme+"://"+u.Host, allowed, r)
}

func OriginAllowed(origin string, allowed []string, r *http.Request) bool {
	origin = strings.ToLower(strings.TrimRight(origin, "/"))
	for _, a := range allowed {
		if origin == a {
			return true
		}
	}
	if r != nil {
		host := RequestHost(r)
		if host != "" && (origin == "https://"+host || origin == "http://"+host) {
			return true
		}
	}
	return false
}

func RequestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	host = strings.TrimSpace(strings.Split(host, ",")[0])
	if h, _, err := splitHostPort(host); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(host)
}

func isStateChanging(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func isServerPath(path string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func splitHostPort(host string) (string, string, error) {
	return netSplitHostPort(host)
}
