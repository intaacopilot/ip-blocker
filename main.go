package ipblocker

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// Config is the plugin configuration.
type Config struct {
	// Whitelist is a list of IP addresses or CIDR ranges that are explicitly allowed.
	// If non-empty, only these IPs/ranges are allowed (subject to Blocklist precedence).
	Whitelist []string `json:"whitelist,omitempty"`

	// Blocklist is a list of IP addresses or CIDR ranges that are explicitly denied.
	// Blocklist always takes precedence over Whitelist.
	Blocklist []string `json:"blocklist,omitempty"`

	// TrustForwardHeader indicates whether to trust X-Forwarded-For / X-Real-IP etc.
	// If false, only RemoteAddr is used.
	TrustForwardHeader bool `json:"trustForwardHeader,omitempty"`

	// DenyStatus is the HTTP status code used for denied requests.
	// If 0, defaults to 403.
	DenyStatus int `json:"denyStatus,omitempty"`

	// Log determines whether to log allowed/denied decisions.
	Log bool `json:"log,omitempty"`
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		Whitelist:          nil,
		Blocklist:          nil,
		TrustForwardHeader: true,
		DenyStatus:         http.StatusForbidden,
		Log:                true,
	}
}

// ipRangeList is a pre-parsed structure for efficient IP containment checks.
type ipRangeList struct {
	cidrs  []netip.Prefix
	single map[netip.Addr]struct{}
}

func newIPRangeList(size int) *ipRangeList {
	return &ipRangeList{
		cidrs:  make([]netip.Prefix, 0, size),
		single: make(map[netip.Addr]struct{}, size),
	}
}

func (l *ipRangeList) contains(ip netip.Addr) bool {
	if l == nil {
		return false
	}
	if _, ok := l.single[ip]; ok {
		return true
	}
	for i := range l.cidrs {
		if l.cidrs[i].Contains(ip) {
			return true
		}
	}
	return false
}

func (l *ipRangeList) empty() bool {
	return l == nil || (len(l.cidrs) == 0 && len(l.single) == 0)
}

// buildIPRangeList parses and compiles the slices of CIDR/IP strings into an ipRangeList.
func buildIPRangeList(entries []string, label string) (*ipRangeList, error) {
	if len(entries) == 0 {
		return newIPRangeList(0), nil
	}

	res := newIPRangeList(len(entries))

	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}

		// Try CIDR first.
		if hasSlash(s) {
			pfx, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid %s CIDR '%s': %w", label, s, err)
			}
			res.cidrs = append(res.cidrs, pfx.Masked())
			continue
		}

		// Try as single IP.
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid %s IP '%s': %w", label, s, err)
		}
		res.single[addr.Unmap()] = struct{}{}
	}

	return res, nil
}

func hasSlash(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			return true
		}
	}
	return false
}

// IPBlocker is the main middleware structure.
type IPBlocker struct {
	next http.Handler
	name string

	whitelist *ipRangeList
	blocklist *ipRangeList

	trustForwardHeader bool
	logEnabled         bool
	denyStatus         int

	allowedCount uint64
	deniedCount  uint64
}

// New creates a new IPBlocker middleware (entrypoint for Traefik).
func New(ctx context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
	if cfg == nil {
		cfg = CreateConfig()
	}

	whitelist, err := buildIPRangeList(cfg.Whitelist, "whitelist")
	if err != nil {
		return nil, err
	}

	blocklist, err := buildIPRangeList(cfg.Blocklist, "blocklist")
	if err != nil {
		return nil, err
	}

	denyStatus := cfg.DenyStatus
	if denyStatus == 0 {
		denyStatus = http.StatusForbidden
	}

	m := &IPBlocker{
		next:               next,
		name:               name,
		whitelist:          whitelist,
		blocklist:          blocklist,
		trustForwardHeader: cfg.TrustForwardHeader,
		logEnabled:         cfg.Log,
		denyStatus:         denyStatus,
	}

	if m.logEnabled {
		log.Printf("[ip-blocker:%s] initialized: whitelist=%d entries, blocklist=%d entries, denyStatus=%d, trustForwardHeader=%v",
			name, len(cfg.Whitelist), len(cfg.Blocklist), denyStatus, cfg.TrustForwardHeader)
	}

	return m, nil
}

// ServeHTTP implements http.Handler.
func (m *IPBlocker) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	clientIP, src := m.extractClientIP(req)
	if !clientIP.IsValid() {
		m.deny(rw, req, "invalid_client_ip", "unable to determine client IP")
		return
	}

	// Blocklist has highest priority.
	if !m.blocklist.empty() && m.blocklist.contains(clientIP) {
		m.deny(rw, req, "blocklist", clientIP.String()+" ("+src+") matches blocklist")
		return
	}

	// If whitelist is defined, IP must match it.
	if !m.whitelist.empty() && !m.whitelist.contains(clientIP) {
		m.deny(rw, req, "whitelist", clientIP.String()+" ("+src+") not in whitelist")
		return
	}

	atomic.AddUint64(&m.allowedCount, 1)
	if m.logEnabled {
		log.Printf("[ip-blocker:%s] allow ip=%s src=%s path=%s", m.name, clientIP.String(), src, req.URL.Path)
	}
	m.next.ServeHTTP(rw, req)
}

func (m *IPBlocker) deny(rw http.ResponseWriter, req *http.Request, reason, detail string) {
	atomic.AddUint64(&m.deniedCount, 1)

	if m.logEnabled {
		log.Printf("[ip-blocker:%s] deny reason=%s detail=%s method=%s path=%s", m.name, reason, detail, req.Method, req.URL.Path)
	}

	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	rw.WriteHeader(m.denyStatus)
	_, _ = rw.Write([]byte("access denied\n"))
}

func (m *IPBlocker) extractClientIP(req *http.Request) (netip.Addr, string) {
	if m.trustForwardHeader {
		if ip, ok := headerFirstForwardedIP(req.Header.Get("X-Forwarded-For")); ok {
			return ip, "X-Forwarded-For"
		}
		if ip, ok := parseIP(strings.TrimSpace(req.Header.Get("X-Real-IP"))); ok {
			return ip, "X-Real-IP"
		}
		if ip, ok := parseIP(strings.TrimSpace(req.Header.Get("CF-Connecting-IP"))); ok {
			return ip, "CF-Connecting-IP"
		}
		if ip, ok := parseForwardedHeader(req.Header.Get("Forwarded")); ok {
			return ip, "Forwarded"
		}
	}

	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil || host == "" {
		return netip.Addr{}, "RemoteAddr(parse_error)"
	}
	addr, ok := parseIP(host)
	if !ok {
		return netip.Addr{}, "RemoteAddr(invalid_ip)"
	}
	return addr, "RemoteAddr"
}

func headerFirstForwardedIP(xff string) (netip.Addr, bool) {
	if xff == "" {
		return netip.Addr{}, false
	}

	start := 0
	for i := 0; i <= len(xff); i++ {
		if i == len(xff) || xff[i] == ',' {
			segment := strings.TrimSpace(xff[start:i])
			if segment != "" {
				if ip, ok := parseIP(segment); ok {
					return ip, true
				}
			}
			start = i + 1
		}
	}
	return netip.Addr{}, false
}

func parseIP(s string) (netip.Addr, bool) {
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func parseForwardedHeader(v string) (netip.Addr, bool) {
	if v == "" {
		return netip.Addr{}, false
	}

	start := 0
	for i := 0; i <= len(v); i++ {
		if i == len(v) || v[i] == ',' {
			part := strings.TrimSpace(v[start:i])
			if part != "" {
				if ip, ok := parseForwardedPart(part); ok {
					return ip, true
				}
			}
			start = i + 1
		}
	}
	return netip.Addr{}, false
}

func parseForwardedPart(part string) (netip.Addr, bool) {
	start := 0
	for i := 0; i <= len(part); i++ {
		if i == len(part) || part[i] == ';' {
			p := strings.TrimSpace(part[start:i])
			if len(p) >= 4 &&
				(p[0] == 'f' || p[0] == 'F') &&
				(p[1] == 'o' || p[1] == 'O') &&
				(p[2] == 'r' || p[2] == 'R') &&
				p[3] == '=' {
				val := strings.TrimSpace(p[4:])
				val = strings.Trim(val, "\"[]")
				if ip, ok := parseIP(val); ok {
					return ip, true
				}
			}
			start = i + 1
		}
	}
	return netip.Addr{}, false
}

func (m *IPBlocker) Stats() (allowed, denied uint64, ts time.Time) {
	allowed = atomic.LoadUint64(&m.allowedCount)
	denied = atomic.LoadUint64(&m.deniedCount)
	return allowed, denied, time.Now()
}
