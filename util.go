package product_security

import (
	"crypto/subtle"
	"net"
	"net/http"
	"os"
	"strings"
	"unicode/utf8"
)

// SecureCompare is constant-time string equality for secrets/tokens.
func SecureCompare(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ClampString trims and truncates to max runes.
func ClampString(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

// ValidEmoji rejects oversized or HTML-ish reaction strings.
func ValidEmoji(emoji string, maxRunes int) bool {
	if maxRunes <= 0 {
		maxRunes = 32
	}
	emoji = strings.TrimSpace(emoji)
	if emoji == "" || utf8.RuneCountInString(emoji) > maxRunes {
		return false
	}
	return !strings.ContainsAny(emoji, "<>\"'`\x00\r\n")
}

// ValidMessageID allows safe alphanumeric message identifiers.
func ValidMessageID(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

// IsPublicHostname reports whether host is safe for server-side fetch.
func IsPublicHostname(host string) bool {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" || host == "localhost" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return IsPublicIP(ip)
	}
	if strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".lan") {
		return false
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !IsPublicIP(ip) {
			return false
		}
	}
	return true
}

// IsPublicIP rejects loopback, private, link-local, CGNAT, unspecified.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
		if ip4[0] == 0 {
			return false
		}
	}
	return true
}

// TrustedProxyRequest is true when RemoteAddr is loopback or listed in
// OTRUST_TRUSTED_PROXIES / optional extra env keys (comma CIDRs/IPs).
// Only then may products honor X-0Trust-Subject from the mesh / 0trust.services edge.
func TrustedProxyRequest(r *http.Request, extraEnvKeys ...string) bool {
	if r == nil {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	keys := append([]string{"OTRUST_TRUSTED_PROXIES"}, extraEnvKeys...)
	for _, key := range keys {
		for _, part := range strings.Split(os.Getenv(key), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if !strings.Contains(part, "/") {
				if p := net.ParseIP(part); p != nil {
					if p.Equal(ip) {
						return true
					}
					continue
				}
			}
			_, n, err := net.ParseCIDR(part)
			if err == nil && n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func netSplitHostPort(hostport string) (host, port string, err error) {
	return net.SplitHostPort(hostport)
}

// ClearSessionCookie clears session_id with secure flags.
func ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	secure := r != nil && (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}
