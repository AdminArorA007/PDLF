<?php
/**
 * PDLF — Personal Dead Link Finder
 * Local-first, open-source dead-link crawler for your own websites.
 * License: MIT
 */

declare(strict_types=1);

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

function e(?string $s): string
{
    return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

// ============================================================================
// LOCALHOST-ONLY GATEKEEPER
// ============================================================================
function is_loopback_ip(string $ip): bool
{
    $ip = trim($ip);
    if (str_starts_with(strtolower($ip), '::ffff:')) {
        $ip = substr($ip, 7);
    }
    return $ip === '127.0.0.1' || $ip === '::1';
}

function is_local_request(): bool
{
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    if (!is_loopback_ip($remote)) {
        return false;
    }
    // Reject requests forwarded from an external client through a local reverse proxy
    foreach (['HTTP_X_FORWARDED_FOR', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP'] as $hdr) {
        if (!empty($_SERVER[$hdr])) {
            $first = trim(explode(',', (string)$_SERVER[$hdr])[0]);
            if (!is_loopback_ip($first)) {
                return false;
            }
        }
    }
    $host = strtolower(trim((string)($_SERVER['HTTP_HOST'] ?? $_SERVER['SERVER_NAME'] ?? '')));
    if (str_starts_with($host, '[')) {
        $host = preg_replace('/\]:\d+$/', ']', $host) ?? $host;
    } else {
        $host = explode(':', $host, 2)[0];
    }
    return in_array($host, ['localhost', '127.0.0.1', '[::1]', '::1'], true);
}

header_remove('X-Powered-By');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');
header('X-Robots-Tag: noindex, nofollow');
header('Cache-Control: no-store');
header("Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");

if (!is_local_request()) {
    http_response_code(403);
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>PDLF — Localhost Only</title></head>'
       . '<body style="font:15px/1.6 system-ui,sans-serif;max-width:560px;margin:60px auto;padding:0 20px;color:#1f2933">'
       . '<h2>PDLF runs on localhost only</h2>'
       . '<p>For your security—and so your site’s WAF/Cloudflare does not block datacenter IPs—PDLF refuses remote connections and requires no login screen.</p>'
       . '<p>Run it locally via XAMPP/Laragon/MAMP or PHP’s built-in server:<br><code>php -S 127.0.0.1:8080</code></p>'
       . '<p>Then open <code>http://localhost:8080/</code> in your browser.</p>'
       . '</body></html>';
    exit;
}

require __DIR__ . '/config.php';
require __DIR__ . '/db.php';
require __DIR__ . '/crawler.php';

// ============================================================================
// BACKGROUND SESSION & CSRF TOKEN (no login wall)
// ============================================================================
function start_local_session(): void
{
    $dir = DATA_DIR . '/sessions';
    if (is_dir($dir) && is_writable($dir)) {
        session_save_path($dir);
        if (random_int(1, 50) === 1) {
            foreach (glob($dir . '/sess_*') ?: [] as $f) {
                if (@filemtime($f) < time() - 86400) {
                    @unlink($f);
                }
            }
        }
    }
    ini_set('session.use_strict_mode', '1');
    ini_set('session.use_only_cookies', '1');
    session_name('pdlf_sid');
    $path = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/') . '/';
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => $path,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
    session_start();
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
}

function csrf_ok(): bool
{
    $t = (string)($_POST['csrf_token'] ?? $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
    return $t !== '' && hash_equals((string)($_SESSION['csrf_token'] ?? ''), $t);
}

start_local_session();

// ============================================================================
// API HELPERS & ROUTER
// ============================================================================
function json_out(array $data, int $status = 200): void
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
    exit;
}

function fail(string $msg, int $status = 200): void
{
    json_out(['ok' => false, 'error' => $msg], $status);
}

function parse_list(string $s): array
{
    return array_values(array_filter(preg_split('/[,\s;]+/', strtolower($s)) ?: [], static fn($x) => $x !== ''));
}

function parse_ext_list(string $s): array
{
    $out = [];
    foreach (parse_list($s) as $x) {
        $x = ltrim($x, '.*');
        if (preg_match('/^[a-z0-9]{1,10}$/', $x)) {
            $out[$x] = true;
        }
    }
    return array_keys($out);
}

function parse_hosts(string $s): array
{
    $out = [];
    foreach (parse_list($s) as $x) {
        if (str_contains($x, '/')) {
            $x = (string)parse_url(str_contains($x, '://') ? $x : "http://$x", PHP_URL_HOST);
        }
        $x = host_key($x);
        if ($x !== '' && preg_match('/^[a-z0-9.-]+$/', $x)) {
            $out[$x] = true;
        }
    }
    return array_slice(array_keys($out), 0, 200);
}

function handle_api(string $action): void
{
    if (!csrf_ok()) {
        fail('CSRF verification failed. Reload the page.', 403);
    }
    session_write_close();

    set_exception_handler(static function (Throwable $t): void {
        plog('ERROR', get_class($t) . ': ' . $t->getMessage() . ' @ ' . basename($t->getFile()) . ':' . $t->getLine());
        fail('Internal error: ' . $t->getMessage(), 500);
    });

    $sid = (int)($_POST['scan_id'] ?? 0);

    switch ($action) {
        case 'state': {
            $scans = db()->query('SELECT * FROM scans ORDER BY id DESC LIMIT 25')->fetchAll();
            $lock  = locked_scan();
            $out   = [];
            foreach ($scans as $s) {
                $s['opt']      = json_decode((string)$s['options'], true) ?: [];
                $row           = scan_public($s);
                $row['counts'] = scan_counts((int)$s['id']);
                $row['active'] = $lock === (int)$s['id'];
                $out[]         = $row;
            }
            json_out(['ok' => true, 'scans' => $out]);
        }

        case 'discover': {
            $raw   = trim((string)($_POST['start_url'] ?? ''));
            $start = normalize_url(preg_match('#^https?://#i', $raw) ? $raw : 'https://' . $raw, false);
            if (!$start) {
                fail('Enter a valid start URL first.');
            }
            $r = fetch_follow('GET', $start, (float)limit('request_timeout'), (int)limit('max_html_bytes'), microtime(true) + (float)limit('link_seconds'), true);
            [$status, $why] = classify($r);
            if ($status !== 'working') {
                fail('Could not read the start page: ' . ($why ?: 'unknown error'));
            }
            $hosts = [];
            $base  = registrable_domain((string)parse_url($start, PHP_URL_HOST));
            $self  = host_key((string)parse_url($start, PHP_URL_HOST));
            foreach (extract_links($r['body'], $r['final_url'], $r['ct'], true) as $l) {
                $h = host_key((string)parse_url($l['url'], PHP_URL_HOST));
                if ($h !== $self && ($h === $base || str_ends_with($h, '.' . $base))) {
                    $hosts[$h] = true;
                }
            }
            $list = array_keys($hosts);
            sort($list);
            json_out(['ok' => true, 'hosts' => array_slice($list, 0, 100), 'start_host' => $self]);
        }

        case 'start': {
            $raw = trim((string)($_POST['start_url'] ?? ''));
            if ($raw !== '' && !preg_match('#^https?://#i', $raw)) {
                $raw = 'https://' . $raw;
            }
            $start = normalize_url($raw, false);
            if (!$start) {
                fail('Please enter a valid http(s) start URL.');
            }
            $chk = ssrf_check($start);
            if (!$chk['ok']) {
                fail($chk['kind'] === 'dns'
                    ? 'The start URL’s domain could not be resolved.'
                    : 'The start URL points to a private or unsafe destination. ' . $chk['error']);
            }

            $scope = in_array($_POST['scope'] ?? '', ['single', 'selected', 'all'], true) ? $_POST['scope'] : 'single';
            $opt   = [
                'start_url'       => $start,
                'scope'           => $scope,
                'hosts'           => $scope === 'selected' ? parse_hosts((string)($_POST['hosts'] ?? '')) : [],
                'max_links'       => max(1, min((int)limit('max_links_hard'), (int)($_POST['max_links'] ?? 500) ?: 500)),
                'timeout'         => max(3, min(30, (int)($_POST['timeout'] ?? 0) ?: (int)limit('request_timeout'))),
                'skip_crawl'      => parse_ext_list((string)($_POST['skip_crawl'] ?? SKIP_CRAWL_DEFAULT)),
                'skip_check'      => parse_ext_list((string)($_POST['skip_check'] ?? SKIP_CHECK_DEFAULT)),
                'check_external'  => !empty($_POST['check_external']),
                'check_resources' => !empty($_POST['check_resources']),
            ];
            $now = time();
            $pdo = db();
            $pdo->beginTransaction();
            $pdo->prepare('INSERT INTO scans(start_url, options, status, created_at, updated_at) VALUES(?, ?, ?, ?, ?)')
                ->execute([$start, json_encode($opt, JSON_UNESCAPED_SLASHES), 'running', $now, $now]);
            $newId = (int)$pdo->lastInsertId();
            $pdo->prepare('INSERT INTO links(scan_id, url, crawl) VALUES(?, ?, 1)')->execute([$newId, $start]);
            $old = $pdo->prepare('SELECT id FROM scans ORDER BY id DESC LIMIT -1 OFFSET ?');
            $old->execute([(int)limit('keep_scans')]);
            foreach ($old->fetchAll(PDO::FETCH_COLUMN) as $oid) {
                $pdo->prepare('DELETE FROM scans WHERE id = ?')->execute([$oid]);
            }
            $pdo->commit();
            plog('INFO', "Scan #$newId started: $start (scope $scope)");
            json_out(['ok' => true, 'scan' => scan_public(get_scan($newId)), 'counts' => scan_counts($newId)]);
        }

        case 'run': {
            json_out(run_batch($sid));
        }

        case 'resume': {
            $s = get_scan($sid);
            if (!$s) {
                fail('Scan not found.');
            }
            if ($s['status'] === 'stopped') {
                db()->prepare("UPDATE scans SET status='running', updated_at=? WHERE id=?")->execute([time(), $sid]);
                $s = get_scan($sid);
            }
            json_out(['ok' => true, 'scan' => scan_public($s), 'counts' => scan_counts($sid)]);
        }

        case 'stop': {
            if (!get_scan($sid)) {
                fail('Scan not found.');
            }
            db()->prepare("UPDATE scans SET status='stopped', updated_at=? WHERE id=? AND status='running'")->execute([time(), $sid]);
            json_out(['ok' => true]);
        }

        case 'delete': {
            if (locked_scan() === $sid) {
                fail('A batch of this scan is still running. Try again in a few seconds.');
            }
            db()->prepare('DELETE FROM scans WHERE id = ?')->execute([$sid]);
            json_out(['ok' => true]);
        }

        case 'summary': {
            $s = get_scan($sid);
            if (!$s) {
                fail('Scan not found.');
            }
            $codes = db()->prepare("SELECT http_code, status, COUNT(*) c FROM links WHERE scan_id = ? AND status != 'pending'
                                    GROUP BY http_code, status ORDER BY c DESC LIMIT 14");
            $codes->execute([$sid]);
            $red = db()->prepare('SELECT COUNT(*) FROM links WHERE scan_id = ? AND redirect_count > 0');
            $red->execute([$sid]);
            json_out([
                'ok'         => true,
                'scan'       => scan_public($s),
                'counts'     => scan_counts($sid),
                'codes'      => $codes->fetchAll(),
                'redirected' => (int)$red->fetchColumn(),
                'options'    => [
                    'check_external'  => !empty($s['opt']['check_external']),
                    'check_resources' => !empty($s['opt']['check_resources']),
                    'hosts'           => $s['opt']['hosts'] ?? [],
                ],
            ]);
        }

        case 'issues': {
            if (!get_scan($sid)) {
                fail('Scan not found.');
            }
            $per  = 50;
            $page = max(1, (int)($_POST['page'] ?? 1));
            [$w, $p] = issues_filter((string)($_POST['filter'] ?? 'attention'), trim((string)($_POST['q'] ?? '')));
            $cnt = db()->prepare("SELECT COUNT(*) FROM links WHERE $w");
            $cnt->execute(array_merge([$sid], $p));
            $total = (int)$cnt->fetchColumn();
            $st    = db()->prepare("SELECT id, url, status, http_code, error, final_url, redirect_count, redirect_chain, response_ms
                                    FROM links WHERE $w
                                    ORDER BY CASE status WHEN 'broken' THEN 0 WHEN 'unverified' THEN 1 ELSE 2 END, id
                                    LIMIT $per OFFSET " . (($page - 1) * $per));
            $st->execute(array_merge([$sid], $p));
            json_out([
                'ok'    => true,
                'total' => $total,
                'page'  => $page,
                'pages' => max(1, (int)ceil($total / $per)),
                'rows'  => attach_sources($st->fetchAll(), 3),
            ]);
        }
    }
    fail('Unknown action.');
}

$METHOD = (string)($_SERVER['REQUEST_METHOD'] ?? 'GET');

if ($METHOD === 'GET' && ($_GET['export'] ?? '') === 'csv') {
    session_write_close();
    export_csv();
}
if ($METHOD === 'POST' && isset($_POST['action'])) {
    handle_api((string)$_POST['action']);
}

// ============================================================================
// DASHBOARD HTML
// ============================================================================
$BOOT = [
    'csrf'      => $_SESSION['csrf_token'],
    'skipCrawl' => SKIP_CRAWL_DEFAULT,
    'skipCheck' => SKIP_CHECK_DEFAULT,
    'timeout'   => (int)limit('request_timeout'),
    'maxLinks'  => 500,
];
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>PDLF — Personal Dead Link Finder</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<div class="wrap">
  <div class="top">
    <h1>🔗 PDLF <small>Personal Dead Link Finder · v<?= e(PDLF_VERSION) ?></small></h1>
    <span class="local-pill" title="Restricted to 127.0.0.1 / ::1 — no login required">🏠 Localhost Mode</span>
  </div>

  <?php if (!$DATA_DIR_OK): ?>
  <div class="banner err">
    <b>Data directory is not writable:</b> <code><?= e(DATA_DIR) ?></code>. Check folder permissions or set <code>PDLF_DATA_DIR</code>.
  </div>
  <?php endif; ?>

  <!-- NEW SCAN -->
  <div class="card">
    <h2>New scan</h2>
    <div class="row">
      <div class="field wide"><label for="startUrl">Start URL (your live or local site)</label>
        <input type="text" id="startUrl" placeholder="https://example.com" autocomplete="off" spellcheck="false" autofocus></div>
      <div class="field sm"><label for="maxLinks">Max links</label>
        <input type="number" id="maxLinks" min="1" max="20000"></div>
      <div class="field sm"><label for="timeout">Request timeout</label>
        <select id="timeout"><option value="5">5 s</option><option value="10">10 s</option><option value="15">15 s</option><option value="20">20 s</option><option value="30">30 s</option></select></div>
    </div>

    <h3>Crawl scope</h3>
    <div class="scope">
      <label class="chk"><input type="radio" name="scope" value="single" checked> This host only</label>
      <label class="chk"><input type="radio" name="scope" value="selected"> Selected subdomains</label>
      <label class="chk"><input type="radio" name="scope" value="all"> All subdomains</label>
    </div>
    <div id="hostBox" hidden>
      <button type="button" class="secondary" id="discoverBtn">🔍 Discover subdomains linked from the start page</button>
      <div id="hostList"></div>
      <label for="extraHosts">Additional hosts to crawl (comma separated, e.g. <code>blog.example.com, shop.example.com</code>)</label>
      <input type="text" id="extraHosts" autocomplete="off" spellcheck="false">
    </div>
    <p class="muted small">Links to hosts outside the scope are never crawled. Enable “Check external links” below to verify them too.</p>

    <div class="row">
      <label class="chk"><input type="checkbox" id="checkExternal"> Check external links (verified, never crawled)</label>
      <label class="chk"><input type="checkbox" id="checkResources"> Also check images, CSS, scripts &amp; embeds</label>
    </div>

    <details class="adv">
      <summary>File exclusions</summary>
      <div class="row">
        <div class="field"><label for="skipCrawl">Don’t crawl (still checked): extensions</label>
          <input type="text" id="skipCrawl" autocomplete="off" spellcheck="false"></div>
        <div class="field"><label for="skipCheck">Don’t check at all: extensions</label>
          <input type="text" id="skipCheck" autocomplete="off" spellcheck="false" placeholder="e.g. mp4,iso"></div>
      </div>
      <p class="muted small">“Don’t crawl” suits files that cannot contain links (PDF, images…): they are verified with a light request but never parsed. “Don’t check” removes matching URLs from the scan entirely.</p>
    </details>

    <p><button type="button" id="startBtn">▶ Start scan</button></p>
  </div>

  <!-- PROGRESS -->
  <div class="card" id="progressCard" hidden>
    <h2 id="progressTitle">Scan</h2>
    <progress id="prog" max="100" value="0"></progress>
    <div class="muted small" id="progText"></div>
    <div class="counts">
      <div class="tile t-working"><span>Working</span><b id="cWorking">0</b></div>
      <div class="tile t-broken"><span>Broken</span><b id="cBroken">0</b></div>
      <div class="tile t-unverified"><span>Unverified</span><b id="cUnverified">0</b></div>
      <div class="tile t-pending"><span>Pending</span><b id="cPending">0</b></div>
      <div class="tile t-total"><span>Discovered</span><b id="cTotal">0</b></div>
    </div>
    <div class="row">
      <button type="button" class="secondary" id="pauseBtn" hidden>⏸ Pause</button>
      <button type="button" id="resumeBtn" hidden>⏵ Resume</button>
      <button type="button" class="danger" id="stopBtn" hidden>■ Stop</button>
      <span class="muted small" id="current"></span>
    </div>
    <div id="log" role="log" aria-live="polite">Ready.</div>
  </div>

  <!-- HISTORY -->
  <div class="card">
    <h2>Scan history</h2>
    <table class="grid" id="history"><thead><tr>
      <th>#</th><th>Started</th><th>Start URL</th><th>Status</th><th>Checked</th><th>Working</th><th>Broken</th><th>Unverified</th><th></th>
    </tr></thead><tbody></tbody></table>
  </div>

  <!-- REPORT -->
  <div class="card" id="reportCard" hidden>
    <h2 id="reportTitle">Report</h2>
    <div class="banner warn" id="truncNote" hidden>The “Max links” limit was reached, so some links were never discovered. Raise it and scan again for full coverage.</div>
    <div class="counts" id="tiles"></div>
    <div class="report-grid">
      <div id="donut"></div>
      <div class="cbars" id="codeBars"></div>
    </div>
    <div class="toolbar">
      <label for="filter" class="muted nomargin">Show</label>
      <select id="filter">
        <option value="attention">Broken + Unverified</option>
        <option value="broken">Broken only</option>
        <option value="unverified">Unverified only</option>
        <option value="redirected">Redirected</option>
        <option value="working">Working</option>
        <option value="all">All checked links</option>
      </select>
      <input type="text" id="search" placeholder="Filter by URL…" autocomplete="off">
      <a class="btn secondary" id="csvLink" href="#">⬇ Export CSV</a>
    </div>
    <table class="grid" id="issues"><thead><tr>
      <th class="w-status">Status</th><th>URL</th><th>Details</th><th>Found on</th>
    </tr></thead><tbody></tbody></table>
    <div class="pager">
      <span class="muted small" id="pageInfo"></span>
      <span><button type="button" class="secondary" id="prevBtn">← Prev</button> <button type="button" class="secondary" id="nextBtn">Next →</button></span>
    </div>
  </div>
</div>

<script type="application/json" id="boot"><?= json_encode($BOOT, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?></script>
<script src="app.js"></script>
</body>
</html>