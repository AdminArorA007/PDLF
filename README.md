# PDLF — Personal Dead Link Finder

A lightweight, open-source, self-hosted dead-link crawler built in PHP and SQLite. Drop it onto your local machine and crawl your live website from your own browser—no SaaS subscriptions, no monthly URL caps, no setup wizards, and no login screens.

## Why PDLF Runs on `localhost` Only
![PDLF Dashboard](screenshots/ss1.jpg)

Most website owners run their sites behind **Cloudflare** or a web application firewall (WAF). If you upload a link checker to a cloud VPS (Hetzner, DigitalOcean, AWS, Linode, etc.) and scan your own domain:

![PDLF Dashboard](screenshots/ss3.jpg)

1. **Datacenter IP Reputation Blocks:** Cloudflare's Bot Fight Mode and managed WAF rules score requests coming from cloud datacenter IP ranges as automated scrapers and block them with an `HTTP 403` (`cf-mitigated: challenge`), even when using a standard browser User-Agent.
2. **Public Exposure Risk:** Leaving a crawler and its SQLite history on a public URL requires password management, login throttling, and web-server deny rules to keep your scan data private.

![PDLF Dashboard](screenshots/ss4.jpg)

**The Solution:** PDLF enforces `localhost`-only access (`127.0.0.1` / `::1`).
* **Zero Setup & No Login Wall:** Because only your own computer can reach `localhost`, PDLF opens straight to the dashboard while keeping an invisible session CSRF token active in the background against cross-tab attacks.

  ![PDLF Dashboard](screenshots/ss5.jpg)

* **Clean Residential Crawling:** Outgoing requests originate from your normal home/office internet connection, passing Cloudflare and WAF checks smoothly without forcing you to edit DNS records or write custom WAF rules.

![PDLF Dashboard](screenshots/ss6.jpg)

---

## Requirements

* **PHP 8.0+** with extensions: `pdo_sqlite` (SQLite 3.25+), `curl` (with SSL), and `dom`
* Optional extensions: `mbstring` (legacy page charsets), `intl` (internationalized domain names)
![PDLF Dashboard](screenshots/ss7.jpg)
---

## Quick Start (2 Minutes)

### Option A: Using PHP's Built-in Server (No Apache/Nginx Needed)
1. Download or clone this repository into a folder on your computer.
2. Open a terminal inside that folder and run:

   ![PDLF Dashboard](screenshots/ss8.jpg)
   ```bash
   php -S 127.0.0.1:8080
