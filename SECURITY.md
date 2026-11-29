# Security Policy

## Intended Use
PDLF (Personal Dead Link Finder) is a local-first diagnostic utility designed for website owners to audit their own domains for broken links and redirect chains.

## Built-in Safeguards
- **Localhost-Only Binding:** Refuses all non-loopback (`127.0.0.1` / `::1`) connections and proxy-forwarded external traffic.
- **SSRF Protection:** Blocks requests to private, loopback, link-local, and reserved IPv4/IPv6 ranges as well as non-standard ports.
- **CSRF Protection:** Validates a per-session token on every state-changing `POST` action.
- **Sequential Throttling:** Crawls sequentially from a single client connection without parallel flood workers.
