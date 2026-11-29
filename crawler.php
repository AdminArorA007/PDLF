<?php
declare(strict_types=1);

// ============================================================================
// URL TOOLS: resolve, normalise, scope
// ============================================================================

function norm_component(string $s): string
{
    return preg_replace_callback(
        '/%([0-9A-Fa-f]{2})|%|[^A-Za-z0-9\-._~!$&\'()*+,;=:@\/?%]/',
        static function (array $m): string {
            if (isset($m[1]) && $m[1] !== '') {
                $chr = chr((int)hexdec($m[1]));
                return preg_match('/^[A-Za-z0-9\-._~]$/', $chr) ? $chr : '%' . strtoupper($m[1]);
            }
            return '%' . strtoupper(bin2hex($m[0]));
        },
        $s
    ) ?? $s;
}

function remove_dot_segments(string $path): string
{
    $in  = explode('/', $path);
    $out = [];
    $n   = count($in);
    foreach ($in as $i => $seg) {
        if ($seg === '..') {
            if (count($out) > 1) {
                array_pop($out);
            }
            if ($i === $n - 1) {
                $out[] = '';
            }
        } elseif ($seg === '.') {
            if ($i === $n - 1) {
                $out[] = '';
            }
        } else {
            $out[] = $seg;
        }
    }
    $r = implode('/', $out);
    if ($r === '') {
        return '/';
    }
    return $r[0] === '/' ? $r : '/' . $r;
}

function strip_tracking(string $q): string
{
    $keep = [];
    foreach (explode('&', $q) as $kv) {
        if ($kv === '') {
            continue;
        }
        $name = strtolower(urldecode(explode('=', $kv, 2)[0]));
        if (str_starts_with($name, 'utm_') || in_array($name, TRACKING_PARAMS, true)) {
            continue;
        }
        $keep[] = $kv;
    }
    return implode('&', $keep);
}

function normalize_url(string $url, bool $stripTracking = true): ?string
{
    $url = preg_replace('/[\t\r\n]+/', '', trim($url)) ?? '';
    if ($url === '' || strlen($url) > (int)limit('max_url_length')) {
        return null;
    }
    if (preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', $url)) {
        return null;
    }
    $url = explode('#', $url, 2)[0];

    $p = @parse_url($url);
    if ($p === false || !isset($p['scheme'], $p['host'])) {
        return null;
    }
    $scheme = strtolower($p['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return null;
    }
    if (isset($p['user']) || isset($p['pass'])) {
        return null;
    }

    $host = strtolower(rtrim(trim($p['host'], '[]'), '.'));
    if ($host === '') {
        return null;
    }
    $v6 = str_contains($host, ':');
    if (!$v6) {
        if (preg_match('/[^\x00-\x7F]/', $host)) {
            if (!function_exists('idn_to_ascii')) {
                return null;
            }
            $a = idn_to_ascii($host, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
            if ($a === false) {
                return null;
            }
            $host = strtolower($a);
        }
        if (!preg_match('/^[a-z0-9._-]+$/', $host)) {
            return null;
        }
    }

    $port = $p['port'] ?? null;
    if ($port !== null && ($port < 1 || $port > 65535)) {
        return null;
    }
    if (($scheme === 'http' && $port === 80) || ($scheme === 'https' && $port === 443)) {
        $port = null;
    }

    $path = ($p['path'] ?? '') === '' ? '/' : $p['path'];
    $path = remove_dot_segments(norm_component($path));

    $q = '';
    if (isset($p['query']) && $p['query'] !== '') {
        $q = norm_component($p['query']);
        if ($stripTracking) {
            $q = strip_tracking($q);
        }
    }
    return $scheme . '://' . ($v6 ? "[$host]" : $host) . ($port ? ":$port" : '') . $path . ($q !== '' ? '?' . $q : '');
}

function resolve_url(string $base, string $ref): ?string
{
    $ref = preg_replace('/[\t\r\n]+/', '', trim($ref)) ?? '';
    if (preg_match('#^[A-Za-z][A-Za-z0-9+.\-]*:#', $ref)) {
        return preg_match('#^https?://#i', $ref) ? $ref : null;
    }
    $b = @parse_url($base);
    if (!$b || empty($b['scheme']) || empty($b['host'])) {
        return null;
    }
    $auth = $b['scheme'] . '://' . $b['host'] . (isset($b['port']) ? ':' . $b['port'] : '');
    if (str_starts_with($ref, '//')) {
        return $b['scheme'] . ':' . $ref;
    }

    $pos = strpos($ref, '#');
    if ($pos !== false) {
        $ref = substr($ref, 0, $pos);
    }
    if ($ref === '') {
        return $auth . ($b['path'] ?? '/') . (isset($b['query']) ? '?' . $b['query'] : '');
    }

    $q   = null;
    $pos = strpos($ref, '?');
    if ($pos !== false) {
        $q    = substr($ref, $pos + 1);
        $path = substr($ref, 0, $pos);
    } else {
        $path = $ref;
    }
    if ($path === '') {
        $np = $b['path'] ?? '/';
    } elseif ($path[0] === '/') {
        $np = $path;
    } else {
        $bp = ($b['path'] ?? '') === '' ? '/' : $b['path'];
        $np = substr($bp, 0, (int)strrpos($bp, '/') + 1) . $path;
    }
    return $auth . remove_dot_segments($np) . ($q !== null ? '?' . $q : '');
}

function host_key(string $h): string
{
    $h = strtolower(rtrim(trim($h, '[]'), '.'));
    return str_starts_with($h, 'www.') ? substr($h, 4) : $h;
}

function registrable_domain(string $host): string
{
    $h = host_key($host);
    if (filter_var($h, FILTER_VALIDATE_IP)) {
        return $h;
    }
    $l = explode('.', $h);
    if (count($l) <= 2) {
        return $h;
    }
    $two = implode('.', array_slice($l, -2));
    return in_array($two, SECOND_LEVEL_SUFFIXES, true) ? implode('.', array_slice($l, -3)) : $two;
}

function host_in_scope(string $host, array $opt): bool
{
    $hk    = host_key($host);
    $start = host_key((string)parse_url($opt['start_url'], PHP_URL_HOST));
    if ($hk === $start) {
        return true;
    }
    return match ($opt['scope']) {
        'selected' => in_array($hk, $opt['hosts'], true),
        'all'      => str_ends_with($hk, '.' . $start),
        default    => false,
    };
}

function url_ext(string $url): string
{
    return strtolower(pathinfo((string)parse_url($url, PHP_URL_PATH), PATHINFO_EXTENSION));
}

function discover_class(string $url, string $kind, array $opt): ?int
{
    $ext = url_ext($url);
    if ($ext !== '' && in_array($ext, $opt['skip_check'], true)) {
        return null;
    }
    $in = host_in_scope((string)parse_url($url, PHP_URL_HOST), $opt);
    if (!$in && empty($opt['check_external'])) {
        return null;
    }
    return ($kind === 'a' && $in && !in_array($ext, $opt['skip_crawl'], true)) ? 1 : 0;
}

// ============================================================================
// HTML PARSING
// ============================================================================

function html_to_utf8(string $html, ?string $contentType): string
{
    $cs = null;
    if ($contentType && preg_match('/charset\s*=\s*"?([\w.:-]+)/i', $contentType, $m)) {
        $cs = $m[1];
    } elseif (preg_match('/<meta[^>]+charset\s*=\s*["\']?([\w.:-]+)/i', substr($html, 0, 4096), $m)) {
        $cs = $m[1];
    }
    if ($cs && !in_array(strtolower($cs), ['utf-8', 'utf8', 'us-ascii', 'ascii'], true) && function_exists('mb_convert_encoding')) {
        try {
            $c = mb_convert_encoding($html, 'UTF-8', $cs);
            if (is_string($c)) {
                return $c;
            }
        } catch (Throwable $t) {
        }
    }
    return $html;
}

function extract_links(string $html, string $pageUrl, ?string $contentType, bool $resources): array
{
    $html = html_to_utf8($html, $contentType);
    $prev = libxml_use_internal_errors(true);
    $dom  = new DOMDocument();
    $ok   = $dom->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET | LIBXML_COMPACT);
    libxml_clear_errors();
    libxml_use_internal_errors($prev);
    if (!$ok) {
        return [];
    }

    $base = $pageUrl;
    foreach ($dom->getElementsByTagName('base') as $b) {
        $h = trim($b->getAttribute('href'));
        if ($h === '') {
            continue;
        }
        $r = resolve_url($pageUrl, $h);
        if ($r !== null && ($n = normalize_url($r, false)) !== null) {
            $base = $n;
        }
        break;
    }

    $map = ['a' => ['href'], 'area' => ['href']];
    if ($resources) {
        $map += [
            'img' => ['src'], 'script' => ['src'], 'link' => ['href'], 'iframe' => ['src'], 'source' => ['src'],
            'video' => ['src', 'poster'], 'audio' => ['src'], 'embed' => ['src'], 'track' => ['src'], 'object' => ['data'],
        ];
    }
    $cap = (int)limit('max_links_page');
    $out = [];
    foreach ($map as $tag => $attrs) {
        $kind = ($tag === 'a' || $tag === 'area') ? 'a' : 'res';
        foreach ($dom->getElementsByTagName($tag) as $node) {
            if ($tag === 'link' && preg_match('/\b(dns-prefetch|preconnect)\b/i', $node->getAttribute('rel'))) {
                continue;
            }
            foreach ($attrs as $attr) {
                $v = trim($node->getAttribute($attr));
                if ($v === '' || $v[0] === '#') {
                    continue;
                }
                $abs = resolve_url($base, $v);
                $n   = $abs === null ? null : normalize_url($abs, true);
                if ($n === null) {
                    continue;
                }
                if (!isset($out[$n]) || $kind === 'a') {
                    $out[$n] = $kind;
                }
                if (count($out) >= $cap) {
                    break 3;
                }
            }
        }
    }
    $list = [];
    foreach ($out as $u => $k) {
        $list[] = ['url' => $u, 'kind' => $k];
    }
    return $list;
}

// ============================================================================
// SSRF GUARD
// ============================================================================

function cidr_match(string $bin, string $cidr): bool
{
    [$net, $bits] = explode('/', $cidr);
    $nb = inet_pton($net);
    if ($nb === false || strlen($nb) !== strlen($bin)) {
        return false;
    }
    $bits = (int)$bits;
    $full = intdiv($bits, 8);
    $rem  = $bits % 8;
    if ($full > 0 && substr($bin, 0, $full) !== substr($nb, 0, $full)) {
        return false;
    }
    if ($rem > 0) {
        $mask = (0xFF << (8 - $rem)) & 0xFF;
        if ((ord($bin[$full]) & $mask) !== (ord($nb[$full]) & $mask)) {
            return false;
        }
    }
    return true;
}

function public_v4_bin(string $bin): bool
{
    foreach (BLOCKED_V4 as $c) {
        if (cidr_match($bin, $c)) {
            return false;
        }
    }
    return true;
}

function is_public_ip(string $ip): bool
{
    $bin = @inet_pton($ip);
    if ($bin === false) {
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
        return false;
    }
    if (strlen($bin) === 4) {
        return public_v4_bin($bin);
    }
    if (cidr_match($bin, '::ffff:0:0/96') || cidr_match($bin, '64:ff9b::/96') || cidr_match($bin, '::/96')) {
        return public_v4_bin(substr($bin, 12, 4));
    }
    if (cidr_match($bin, '2002::/16')) {
        return public_v4_bin(substr($bin, 2, 4));
    }
    foreach (BLOCKED_V6 as $c) {
        if (cidr_match($bin, $c)) {
            return false;
        }
    }
    return true;
}

function resolve_host(string $host): array
{
    static $cache = [];
    if (isset($cache[$host])) {
        return $cache[$host];
    }
    $v4 = $v6 = [];
    if (function_exists('dns_get_record')) {
        $recs = @dns_get_record($host . '.', DNS_A | DNS_AAAA);
        foreach (is_array($recs) ? $recs : [] as $r) {
            if (!empty($r['ip'])) {
                $v4[] = $r['ip'];
            } elseif (!empty($r['ipv6'])) {
                $v6[] = $r['ipv6'];
            }
        }
    }
    if (!$v4 && !$v6) {
        $g = @gethostbynamel($host);
        if (is_array($g)) {
            $v4 = $g;
        }
    }
    return $cache[$host] = array_slice(array_values(array_unique(array_merge($v4, $v6))), 0, 8);
}

function ssrf_check(string $url): array
{
    $block = static fn(string $m): array => ['ok' => false, 'kind' => 'blocked', 'error' => 'Blocked: ' . $m];
    $p     = @parse_url($url);
    if (!$p || empty($p['host']) || empty($p['scheme'])) {
        return $block('invalid URL');
    }
    $scheme = strtolower($p['scheme']);
    if ($scheme !== 'http' && $scheme !== 'https') {
        return $block('only http and https are allowed');
    }
    if (isset($p['user']) || isset($p['pass'])) {
        return $block('credentials in URL');
    }

    $allowPrivate = (bool)cfg('allow_private_hosts');
    $port         = (int)($p['port'] ?? ($scheme === 'https' ? 443 : 80));
    if (!$allowPrivate && !in_array($port, (array)limit('allowed_ports'), true)) {
        return $block("port $port is not allowed");
    }

    $host = strtolower(rtrim(trim($p['host'], '[]'), '.'));
    if ($host === '') {
        return $block('empty host');
    }
    $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;

    if (!$allowPrivate) {
        if ($host === 'localhost' || preg_match('/\.(localhost|local|internal|localdomain|home\.arpa|intranet|corp|lan)$/', $host)) {
            return $block('local host name');
        }
        if (!$isIp && preg_match('/^(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}$/i', $host)) {
            return $block('obfuscated IP address');
        }
    }
    $ips = $isIp ? [$host] : resolve_host($host);
    if (!$ips) {
        return ['ok' => false, 'kind' => 'dns', 'error' => 'DNS lookup failed (domain not found)'];
    }
    if (!$allowPrivate) {
        foreach ($ips as $ip) {
            if (!is_public_ip($ip)) {
                return $block("$host resolves to a private or reserved address ($ip)");
            }
        }
    }
    return ['ok' => true, 'ips' => $ips, 'host' => $host, 'port' => $port];
}

// ============================================================================
// HTTP ENGINE & BATCH RUNNER
// ============================================================================

function curl_hop(string $method, string $url, array $ips, float $timeout, int $maxBytes, bool $htmlOnly): array
{
    $p         = parse_url($url);
    $port      = (int)($p['port'] ?? (($p['scheme'] ?? '') === 'https' ? 443 : 80));
    $host      = strtolower(trim((string)$p['host'], '[]'));
    $pins      = array_map(static fn($ip) => str_contains($ip, ':') ? "[$ip]" : $ip, $ips);
    $hdr       = [];
    $body      = '';
    $truncated = false;
    $lim       = $maxBytes;
    $first     = true;
    $timeoutS  = max(1, (int)ceil($timeout));

    $ch   = curl_init();
    $opts = [
        CURLOPT_URL            => $url,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_TIMEOUT        => $timeoutS,
        CURLOPT_CONNECTTIMEOUT => min((int)limit('connect_timeout'), $timeoutS),
        CURLOPT_USERAGENT      => (string)(cfg('user_agent') ?: USER_AGENT),
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_PROXY          => '',
        CURLOPT_ENCODING       => '',
        CURLOPT_HTTPHEADER     => [
            'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
            'Accept-Language: en-US,en;q=0.9',
            'Cache-Control: no-cache',
            'Sec-Fetch-Dest: document',
            'Sec-Fetch-Mode: navigate',
            'Sec-Fetch-Site: none',
            'Upgrade-Insecure-Requests: 1',
        ],
        CURLOPT_RESOLVE        => ["$host:$port:" . implode(',', $pins)],
        CURLOPT_HEADERFUNCTION => static function ($c, string $line) use (&$hdr): int {
            $len = strlen($line);
            if (str_starts_with($line, 'HTTP/')) {
                $hdr = [];
                return $len;
            }
            $pos = strpos($line, ':');
            if ($pos !== false) {
                $name = strtolower(trim(substr($line, 0, $pos)));
                if (!isset($hdr[$name])) {
                    $hdr[$name] = trim(substr($line, $pos + 1));
                }
            }
            return $len;
        },
        CURLOPT_WRITEFUNCTION  => static function ($c, string $chunk) use (&$body, &$truncated, &$lim, &$first, &$hdr, $htmlOnly): int {
            if ($first) {
                $first = false;
                $ct    = $hdr['content-type'] ?? '';
                if ($htmlOnly && $ct !== '' && !preg_match('#text/html|application/xhtml#i', $ct)) {
                    $lim = 1;
                }
            }
            $len = strlen($chunk);
            if (strlen($body) + $len > $lim) {
                $body     .= substr($chunk, 0, max(0, $lim - strlen($body)));
                $truncated = true;
                return 0;
            }
            $body .= $chunk;
            return $len;
        },
    ];
    if ($method === 'HEAD') {
        $opts[CURLOPT_NOBODY] = true;
    } else {
        $opts[CURLOPT_HTTPGET] = true;
    }
    if ($ca = cfg('ca_bundle')) {
        $opts[CURLOPT_CAINFO] = (string)$ca;
    }
    curl_setopt_array($ch, $opts);

    curl_exec($ch);
    $errno = curl_errno($ch);
    $err   = curl_error($ch);
    $code  = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $ms    = (int)round(((float)curl_getinfo($ch, CURLINFO_TOTAL_TIME)) * 1000);
    curl_close($ch);

    if ($errno === 23 && $truncated) {
        $errno = 0;
        $err   = '';
    }
    return ['code' => $code, 'errno' => $errno, 'error' => $err, 'headers' => $hdr, 'body' => $body, 'truncated' => $truncated, 'ms' => $ms];
}

function result_base(string $url): array
{
    return [
        'code' => 0, 'errno' => 0, 'error' => null, 'blocked' => null, 'loop' => false, 'too_many' => false,
        'final_url' => $url, 'chain' => [], 'ct' => null, 'cf_mitigated' => null, 'body' => '', 'ms' => 0,
    ];
}

function fetch_follow(string $method, string $url, float $timeout, int $maxBytes, float $deadline, bool $htmlOnly = false): array
{
    $res  = result_base($url);
    $seen = [];
    $cur  = $url;
    $max  = (int)limit('max_redirects');

    for ($hop = 0; ; $hop++) {
        if (isset($seen[$cur])) {
            $res['loop']      = true;
            $res['final_url'] = $cur;
            return $res;
        }
        $seen[$cur] = true;

        $chk = ssrf_check($cur);
        if (!$chk['ok']) {
            $res['final_url'] = $cur;
            if ($chk['kind'] === 'dns') {
                $res['errno'] = 6;
                $res['error'] = $chk['error'];
            } else {
                $res['blocked'] = $chk['error'] . ($hop > 0 ? ' (redirect target)' : '');
            }
            return $res;
        }
        $remaining = $deadline - microtime(true);
        if ($remaining < 1) {
            $res['errno']     = 28;
            $res['error']     = 'Time limit for this link exceeded';
            $res['final_url'] = $cur;
            return $res;
        }

        $r                   = curl_hop($method, $cur, $chk['ips'], min($timeout, $remaining), $maxBytes, $htmlOnly);
        $res['ms']          += $r['ms'];
        $res['final_url']    = $cur;
        $res['code']         = $r['code'];
        $res['errno']        = $r['errno'];
        $res['error']        = $r['errno'] ? ('curl: ' . $r['error']) : null;
        $res['ct']           = $r['headers']['content-type'] ?? null;
        $res['cf_mitigated'] = $r['headers']['cf-mitigated'] ?? null;
        $res['body']         = $r['body'];

        if ($r['errno'] === 0 && in_array($r['code'], [301, 302, 303, 307, 308], true)) {
            $loc = (string)($r['headers']['location'] ?? '');
            if ($loc === '') {
                $res['error'] = "HTTP {$r['code']} redirect without a Location header";
                return $res;
            }
            $abs  = resolve_url($cur, $loc);
            $next = $abs === null ? null : normalize_url($abs, false);
            if ($next === null) {
                $res['error'] = 'Redirect to an invalid or unsupported URL';
                return $res;
            }
            $res['chain'][] = ['code' => $r['code'], 'to' => $next];
            if ($hop >= $max) {
                $res['too_many']  = true;
                $res['final_url'] = $next;
                return $res;
            }
            $cur = $next;
            continue;
        }
        return $res;
    }
}

function is_transient(array $r): bool
{
    return !$r['blocked'] && !$r['loop'] && !$r['too_many']
        && (in_array($r['errno'], [28, 56, 52, 18], true) || in_array($r['code'], [500, 502, 504], true));
}

function head_unreliable(array $r): bool
{
    if ($r['blocked'] || $r['loop'] || $r['too_many'] || $r['errno'] === 6) {
        return false;
    }
    return $r['errno'] !== 0 || $r['code'] === 0 || $r['code'] >= 400 || ($r['code'] >= 300 && $r['error'] !== null);
}

function classify(array $r): array
{
    if ($r['blocked']) {
        return ['unverified', $r['blocked']];
    }
    if ($r['loop']) {
        return ['broken', 'Redirect loop'];
    }
    if ($r['too_many']) {
        return ['broken', 'Too many redirects (more than ' . limit('max_redirects') . ')'];
    }
    if ($r['errno'] !== 0) {
        $msg = (string)($r['error'] ?? 'Network error');
        return match ($r['errno']) {
            6          => ['broken', $msg],
            51, 60, 83 => ['broken', 'Invalid TLS certificate — ' . $msg],
            28         => ['unverified', $r['error'] ?? 'Timed out'],
            default    => ['unverified', $msg],
        };
    }
    $c = $r['code'];
    if ($c >= 200 && $c < 300) {
        return ['working', null];
    }
    if ($c >= 300 && $c < 400) {
        return ['unverified', $r['error'] ?? "HTTP $c (no usable redirect)"];
    }
    if ($c === 404 || $c === 410) {
        return ['broken', "HTTP $c"];
    }
    if ($c === 403 && !empty($r['cf_mitigated'])) {
        return ['unverified', 'HTTP 403 (blocked by Cloudflare bot challenge — run PDLF from localhost or whitelist your IP in Cloudflare WAF)'];
    }
    if ($c >= 400 && $c < 500) {
        return ['unverified', "HTTP $c (access restricted, rate limited or bot-blocked)"];
    }
    if ($c === 503) {
        return ['unverified', 'HTTP 503 (temporarily unavailable)'];
    }
    if ($c >= 500) {
        return ['broken', "HTTP $c server error"];
    }
    return ['unverified', 'No valid HTTP response'];
}

function check_link(string $url, bool $crawl, float $timeout): array
{
    $deadline = microtime(true) + (float)limit('link_seconds');
    if ($crawl) {
        $r = fetch_follow('GET', $url, $timeout, (int)limit('max_html_bytes'), $deadline, true);
        if (is_transient($r) && microtime(true) + $timeout < $deadline) {
            usleep(600000);
            $r = fetch_follow('GET', $url, $timeout, (int)limit('max_html_bytes'), $deadline, true);
        }
    } else {
        $r = fetch_follow('HEAD', $url, $timeout, 0, $deadline);
        if (head_unreliable($r)) {
            $g = fetch_follow('GET', $url, $timeout, 1, $deadline);
            if ($g['code'] > 0 || $r['code'] === 0) {
                $r = $g;
            }
        }
        if (is_transient($r) && microtime(true) + $timeout < $deadline) {
            usleep(600000);
            $r = fetch_follow('GET', $url, $timeout, 1, $deadline);
        }
    }
    [$status, $why] = classify($r);
    $r['status']    = $status;
    $r['why']       = $why;
    return $r;
}

function run_batch(int $scanId): array
{
    $scan = get_scan($scanId);
    if (!$scan) {
        fail('Scan not found.');
    }
    if ($scan['status'] === 'completed') {
        $c = scan_counts($scanId);
        return ['ok' => true, 'processed' => 0, 'discovered' => 0, 'counts' => $c, 'done' => true, 'notes' => [], 'last' => null];
    }
    if ($scan['status'] === 'stopped') {
        fail('This scan is stopped. Resume it first.');
    }

    ignore_user_abort(true);
    $budget = (int)limit('batch_seconds');
    $ttl    = $budget + (int)limit('link_seconds') + 25;
    @set_time_limit($ttl);

    $token = lock_acquire($scanId, $ttl);
    if ($token === null) {
        return ['ok' => true, 'busy' => true, 'counts' => scan_counts($scanId), 'done' => false];
    }
    register_shutdown_function('lock_release', $token);

    $opt       = $scan['opt'];
    $timeout   = (float)($opt['timeout'] ?? limit('request_timeout'));
    $deadline  = microtime(true) + $budget;
    $processed = 0;
    $discovered = 0;
    $notes     = [];
    $last      = null;
    $truncated = (int)$scan['truncated'];
    $pdo       = db();

    try {
        $total = (int)$pdo->query('SELECT COUNT(*) FROM links WHERE scan_id = ' . $scanId)->fetchColumn();
        $room  = max(0, (int)$opt['max_links'] - $total);

        $next = $pdo->prepare("SELECT id, url, crawl, attempts FROM links WHERE scan_id = ? AND status = 'pending' ORDER BY id LIMIT 1");
        $bump = $pdo->prepare('UPDATE links SET attempts = attempts + 1 WHERE id = ?');
        $upd  = $pdo->prepare('UPDATE links SET status=?, http_code=?, error=?, final_url=?, redirect_count=?, redirect_chain=?, content_type=?, response_ms=?, checked_at=? WHERE id = ?');

        while (microtime(true) < $deadline) {
            $next->execute([$scanId]);
            $row = $next->fetch();
            if (!$row) {
                break;
            }
            $id   = (int)$row['id'];
            $last = $row['url'];

            if ((int)$row['attempts'] >= 3) {
                $upd->execute(['unverified', null, 'Skipped: the check failed repeatedly (crashed or timed out)', null, 0, null, null, null, time(), $id]);
                $processed++;
                continue;
            }
            $bump->execute([$id]);

            $r     = check_link($row['url'], (bool)$row['crawl'], $timeout);
            $final = $r['final_url'] !== $row['url'] ? $r['final_url'] : null;

            $html = null;
            if (
                $r['status'] === 'working' && (int)$row['crawl'] === 1 && $r['body'] !== ''
                && host_in_scope((string)parse_url($r['final_url'], PHP_URL_HOST), $opt)
            ) {
                $ct = (string)($r['ct'] ?? '');
                if ($ct === '' || preg_match('#text/html|application/xhtml#i', $ct)) {
                    $html = $r['body'];
                }
            }

            $pdo->beginTransaction();
            try {
                $upd->execute([
                    $r['status'], $r['code'] ?: null, $r['why'], $final, count($r['chain']),
                    $r['chain'] ? json_encode($r['chain'], JSON_UNESCAPED_SLASHES) : null,
                    $r['ct'] ? substr((string)$r['ct'], 0, 120) : null, $r['ms'], time(), $id,
                ]);
                if ($html !== null) {
                    $found       = extract_links($html, $r['final_url'], $r['ct'], !empty($opt['check_resources']));
                    $discovered += record_links($scanId, $id, $found, $opt, $room, $truncated);
                }
                $pdo->commit();
            } catch (Throwable $t) {
                if ($pdo->inTransaction()) {
                    $pdo->rollBack();
                }
                throw $t;
            }
            unset($html, $r['body']);
            $processed++;

            if ($r['status'] !== 'working' && count($notes) < 8) {
                $label   = $r['status'] === 'broken' ? '✖ BROKEN' : '? UNVERIFIED';
                $notes[] = $label . ' ' . ($r['code'] ?: 'ERR') . ' ' . $row['url'] . ($r['why'] ? '  — ' . $r['why'] : '');
            }
        }

        $counts = scan_counts($scanId);
        $done   = $counts['pending'] === 0;
        $now    = time();
        if ($done) {
            $pdo->prepare("UPDATE scans SET status='completed', finished_at=?, updated_at=?, truncated=? WHERE id=?")->execute([$now, $now, $truncated, $scanId]);
            plog('INFO', "Scan #$scanId completed: {$counts['total']} links, {$counts['broken']} broken, {$counts['unverified']} unverified");
            make_backup();
        } else {
            $pdo->prepare('UPDATE scans SET updated_at=?, truncated=? WHERE id=?')->execute([$now, $truncated, $scanId]);
        }
    } finally {
        lock_release($token);
    }

    return [
        'ok' => true, 'processed' => $processed, 'discovered' => $discovered, 'counts' => $counts,
        'done' => $done, 'notes' => $notes, 'last' => $last, 'truncated' => $truncated,
    ];
}