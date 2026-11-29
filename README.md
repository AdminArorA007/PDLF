# PDLF — Personal Dead Link Finder

A lightweight, open-source, self-hosted dead-link crawler built in PHP and SQLite. Drop it onto your local machine and audit your live website straight from your browser—no SaaS subscriptions, no monthly URL caps, no setup wizards, no login screens, and zero load on your web server.

![PDLF Start Screen](screenshots/ss1.jpg)

**Instant Localhost Dashboard (`ss1.jpg`):** Open PDLF in your local browser (`http://localhost/pdlf/`), paste your website's URL, and click **Start scan**. PDLF enforces `localhost`-only access (`127.0.0.1` / `::1`), which eliminates login walls and lets outgoing requests use your normal home or office internet connection—bypassing **Cloudflare** and WAF datacenter IP blocks (`HTTP 403`) without editing DNS records or firewall rules.

---

![Time-Boxed Batch Crawling](screenshots/ss3.jpg)

**Time-Boxed Batch Processing (`ss3.jpg`):** Instead of running one long PHP script that hits `max_execution_time` limits on large sites, PDLF crawls in safe **20-second AJAX batches**. After each batch, the live console log updates how many links were checked, how many new URLs were discovered, and how many remain pending.

---

![Live Controls and Crash-Safe Resume](screenshots/ss4.jpg)

**Pause, Stop & Crash-Safe Resume (`ss4.jpg`):** Use **Pause** or **Stop** anytime during a crawl without losing progress. Every checked URL and newly discovered link is committed immediately to a local **SQLite (WAL)** database—if your internet drops, your laptop sleeps, or you close the tab mid-scan, reopening PDLF lets you **Resume** from the exact `pending` link where it stopped.

---

![Subdomain Discovery and Scope](screenshots/ss8.jpg)

**Flexible Crawl Scope & Subdomain Discovery (`ss8.jpg`):** Scan a single host, all subdomains, or click **Discover subdomains linked from the start page** to pick specific subdomains (`blog.`, `shop.`, etc.) and add extra hosts manually. You can also toggle verification for **external links** (verified via `HEAD`/`GET` without crawling external sites), check page assets (`img`, `script`, `css`, `iframe`, `video`, `audio`), or exclude specific file extensions.

---

![Scan History and Overview Report](screenshots/ss5.jpg)

**Scan History & One-Click Actions (`ss5.jpg`):** Every scan is saved in **Scan History** (retaining the latest 25 runs with automatic SQLite backups) where you can open any past **Report**, **Resume** an interrupted scan, download a full **CSV**, or **Delete** old entries. Completed reports summarize **Working**, **Broken**, **Unverified**, and **Redirected** counts alongside a status-code breakdown chart.

---

![Report Filter Dropdown](screenshots/ss6.jpg)

**Smart Status Filters (`ss6.jpg`):** Switch views instantly between *Broken + Unverified*, *Broken only*, *Unverified only*, *Redirected*, *Working*, or *All checked links*, or filter live by typing any part of a URL.

---

![Detailed Link Table and Found On Sources](screenshots/ss7.jpg)

**Exact "Found On" Attribution & CSV Export (`ss7.jpg`):** Every row displays the HTTP status code, full redirect chain details (when redirected), and the exact source pages where the link was found—ready to export to a spreadsheet-safe CSV file.

---

## How Links Are Classified

* **Working:** `2xx` responses (directly or after safe redirects).
* **Broken:** `404`, `410`, `5xx` (except `503`), DNS failures, invalid TLS certificates, redirect loops, or excessive redirects.
* **Unverified:** `401`/`403`/`405`/`429`/`503`, timeouts, or rate-limited external hosts that cannot be judged definitively as dead.

---

## Requirements

* **PHP 8.0+** with extensions: `pdo_sqlite` (SQLite 3.25+), `curl` (with SSL), and `dom`
* Optional extensions: `mbstring` (legacy page charsets), `intl` (internationalized domain names)

---

## Quick Start (2 Minutes)

### Option A: Using PHP's Built-in Server (No Apache/Nginx Needed)
1. Download or clone this repository into a folder on your computer.
2. Open a terminal inside that folder and run:
   ```bash
   php -S 127.0.0.1:8080
