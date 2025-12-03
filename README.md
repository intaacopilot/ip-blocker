# ip-blocker

High-performance IP whitelist and blocklist middleware for Traefik v3 (3.5+), supporting IPv4 and IPv6.

- Uses `net/netip` for allocation-free, fast IP logic
- One-time CIDR/IP parsing at startup
- Supports:
  - Whitelist (allow-list)
  - Blocklist (deny-list)
  - `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, `Forwarded`
- Blocklist always takes precedence over whitelist

## Static configuration (Traefik)

```yaml
experimental:
  plugins:
    ipblocker:
      moduleName: "github.com/intaacopilot/ip-blocker"
      version: "v0.1.0" # your tag

entryPoints:
  web:
    address: ":80"

providers:
  file:
    filename: "/etc/traefik/dynamic.yml"
```

## Dynamic configuration

```yaml
http:
  middlewares:
    ipblocker-example:
      plugin:
        ipblocker:
          whitelist:
            - "10.0.0.0/8"
            - "192.168.1.0/24"
          blocklist:
            - "10.1.2.3"
            - "203.0.113.0/24"
          trustForwardHeader: true
          denyStatus: 403
          log: true

  routers:
    app:
      rule: "Host(`example.com`)"
      service: app-svc
      middlewares:
        - ipblocker-example

  services:
    app-svc:
      loadBalancer:
        servers:
          - url: "http://app:8080"
```

### Config fields

```yaml
plugin:
  ipblocker:
    whitelist:
      - "10.0.0.0/8"
      - "192.168.1.100"
    blocklist:
      - "203.0.113.0/24"
      - "10.0.0.5"
    trustForwardHeader: true   # default: true
    denyStatus: 403            # default: 403
    log: true                  # default: true
```

- **whitelist**: if non-empty, only these IPs/CIDRs are allowed (after blocklist).
- **blocklist**: IPs/CIDRs that are always denied, even if in whitelist.
- **trustForwardHeader**:
  - `true`: use `X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, `Forwarded`, fallback to `RemoteAddr`
  - `false`: use only `RemoteAddr`
- **denyStatus**: HTTP status code for denied requests (default 403).
- **log**: enable/disable logging of allowed/denied requests.

## Behavior

1. Determine client IP in order:
   - `X-Forwarded-For` (first valid IP)
   - `X-Real-IP`
   - `CF-Connecting-IP`
   - `Forwarded`
   - `RemoteAddr` (fallback)
2. If IP is in `blocklist` → deny.
3. Else if `whitelist` is non-empty and IP is not in it → deny.
4. Else → allow.

IPv4-mapped IPv6 addresses are normalized for consistent matching.

## Development

```bash
go test ./...
go test -run=^$ -bench=. -benchmem ./...
```

Tag a release:

```bash
git tag v0.1.0
git push origin v0.1.0
```

Then submit the plugin to the Traefik plugin catalog using this repository URL.