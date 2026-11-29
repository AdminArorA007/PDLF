<?php
declare(strict_types=1);

function db(): PDO
{
    static $pdo = null;
    if ($pdo) {
        return $pdo;
    }

    $file = DATA_DIR . '/' . basename((string)(cfg('db_file') ?: 'pdlf.sqlite'));
    $new  = !is_file($file);
    $pdo  = new PDO('sqlite:' . $file, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    $pdo->exec('PRAGMA busy_timeout = 8000');
    $pdo->exec('PRAGMA journal_mode = WAL');
    $pdo->exec('PRAGMA synchronous = NORMAL');
    $pdo->exec('PRAGMA foreign_keys = ON');
    if ($new) {
        @chmod($file, 0600);
    }
    migrate($pdo);
    return $pdo;
}

function migrate(PDO $pdo): void
{
    if ((int)$pdo->query('PRAGMA user_version')->fetchColumn() >= 3) {
        return;
    }
    $pdo->exec('BEGIN');
    $pdo->exec(<<<'SQL'
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            start_url   TEXT    NOT NULL,
            options     TEXT    NOT NULL,
            status      TEXT    NOT NULL DEFAULT 'running',     -- running | stopped | completed
            truncated   INTEGER NOT NULL DEFAULT 0,             -- 1 = "Max links" cut discovery short
            created_at  INTEGER NOT NULL,
            updated_at  INTEGER NOT NULL,
            finished_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS links (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id        INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            url            TEXT    NOT NULL,
            crawl          INTEGER NOT NULL DEFAULT 0,         -- 1 = fetch the page and extract links
            status         TEXT    NOT NULL DEFAULT 'pending', -- pending | working | broken | unverified
            http_code      INTEGER,
            error          TEXT,
            final_url      TEXT,
            redirect_count INTEGER NOT NULL DEFAULT 0,
            redirect_chain TEXT,                               -- JSON [{"code":301,"to":"..."}]
            content_type   TEXT,
            response_ms    INTEGER,
            attempts       INTEGER NOT NULL DEFAULT 0,
            checked_at     INTEGER
        );
        CREATE UNIQUE INDEX IF NOT EXISTS ux_links_scan_url ON links(scan_id, url);
        CREATE INDEX IF NOT EXISTS ix_links_scan_status ON links(scan_id, status);
        CREATE TABLE IF NOT EXISTS link_sources (
            link_id   INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
            source_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
            PRIMARY KEY (link_id, source_id)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS ix_sources_source ON link_sources(source_id);
        CREATE TABLE IF NOT EXISTS locks (
            name    TEXT PRIMARY KEY,
            token   TEXT,
            expires INTEGER NOT NULL
        );
        DROP TABLE IF EXISTS login_attempts;
    SQL);
    $pdo->exec('PRAGMA user_version = 3');
    $pdo->exec('COMMIT');
}

// ---- Batch locks -----------------------------------------------------------

function lock_acquire(int $scanId, int $ttl): ?string
{
    $token = $scanId . ':' . bin2hex(random_bytes(8));
    $now   = time();
    $st    = db()->prepare(
        "INSERT INTO locks(name, token, expires) VALUES('batch', ?, ?)
         ON CONFLICT(name) DO UPDATE SET token = excluded.token, expires = excluded.expires
         WHERE locks.expires < ?"
    );
    $st->execute([$token, $now + $ttl, $now]);
    return $st->rowCount() === 1 ? $token : null;
}

function lock_release(string $token): void
{
    try {
        db()->prepare("UPDATE locks SET expires = 0 WHERE name = 'batch' AND token = ?")->execute([$token]);
    } catch (Throwable $t) {
    }
}

function locked_scan(): ?int
{
    $st = db()->prepare("SELECT token FROM locks WHERE name = 'batch' AND expires > ?");
    $st->execute([time()]);
    $t = $st->fetchColumn();
    return $t === false ? null : (int)explode(':', (string)$t)[0];
}

// ---- Scan queries & backups ------------------------------------------------

function get_scan(int $id): ?array
{
    $st = db()->prepare('SELECT * FROM scans WHERE id = ?');
    $st->execute([$id]);
    $row = $st->fetch();
    if (!$row) {
        return null;
    }
    $row['opt'] = json_decode((string)$row['options'], true) ?: [];
    return $row;
}

function scan_counts(int $id): array
{
    $c  = ['pending' => 0, 'working' => 0, 'broken' => 0, 'unverified' => 0];
    $st = db()->prepare('SELECT status, COUNT(*) c FROM links WHERE scan_id = ? GROUP BY status');
    $st->execute([$id]);
    foreach ($st->fetchAll() as $r) {
        $c[$r['status']] = (int)$r['c'];
    }
    $c['total']   = array_sum($c);
    $c['checked'] = $c['total'] - $c['pending'];
    return $c;
}

function scan_public(array $s): array
{
    return [
        'id'          => (int)$s['id'],
        'start_url'   => $s['start_url'],
        'status'      => $s['status'],
        'truncated'   => (int)$s['truncated'],
        'created_at'  => (int)$s['created_at'],
        'finished_at' => $s['finished_at'] !== null ? (int)$s['finished_at'] : null,
        'scope'       => $s['opt']['scope'] ?? 'single',
        'max_links'   => $s['opt']['max_links'] ?? null,
    ];
}

function make_backup(): void
{
    try {
        $dir = DATA_DIR . '/backups';
        if (!is_dir($dir)) {
            return;
        }
        $file = $dir . '/pdlf-' . gmdate('Ymd-His') . '.sqlite';
        db()->exec('VACUUM INTO ' . db()->quote($file));
        @chmod($file, 0600);
        $all = glob($dir . '/pdlf-*.sqlite') ?: [];
        rsort($all);
        foreach (array_slice($all, (int)limit('keep_backups')) as $old) {
            @unlink($old);
        }
    } catch (Throwable $t) {
        plog('WARN', 'Backup failed: ' . $t->getMessage());
    }
}

function record_links(int $scanId, int $sourceId, array $found, array $opt, int &$room, int &$truncated): int
{
    $pdo = db();
    $sel = $pdo->prepare('SELECT id FROM links WHERE scan_id = ? AND url = ?');
    $ins = $pdo->prepare('INSERT INTO links(scan_id, url, crawl) VALUES(?, ?, ?)');
    $src = $pdo->prepare('INSERT OR IGNORE INTO link_sources(link_id, source_id) VALUES(?, ?)');
    $new = 0;

    foreach ($found as $f) {
        $crawl = discover_class($f['url'], $f['kind'], $opt);
        if ($crawl === null) {
            continue;
        }
        $sel->execute([$scanId, $f['url']]);
        $id = $sel->fetchColumn();
        if ($id === false) {
            if ($room <= 0) {
                $truncated = 1;
                continue;
            }
            $ins->execute([$scanId, $f['url'], $crawl]);
            $id = (int)$pdo->lastInsertId();
            $room--;
            $new++;
        }
        $src->execute([(int)$id, $sourceId]);
    }
    return $new;
}

function issues_filter(string $filter, string $q): array
{
    $w = "scan_id = ? AND status != 'pending'";
    $p = [];
    switch ($filter) {
        case 'broken':
            $w .= " AND status = 'broken'";
            break;
        case 'unverified':
            $w .= " AND status = 'unverified'";
            break;
        case 'working':
            $w .= " AND status = 'working'";
            break;
        case 'redirected':
            $w .= ' AND redirect_count > 0';
            break;
        case 'all':
            break;
        default:
            $w .= " AND status IN ('broken','unverified')";
    }
    if ($q !== '') {
        $w  .= " AND url LIKE ? ESCAPE '\\'";
        $p[] = '%' . addcslashes($q, '%_\\') . '%';
    }
    return [$w, $p];
}

function attach_sources(array $rows, int $perLink): array
{
    if (!$rows) {
        return $rows;
    }
    $ids = array_column($rows, 'id');
    $in  = implode(',', array_fill(0, count($ids), '?'));
    $by  = [];

    $st = db()->prepare("SELECT link_id, url FROM (
            SELECT ls.link_id, s.url, ROW_NUMBER() OVER (PARTITION BY ls.link_id ORDER BY s.id) rn
            FROM link_sources ls JOIN links s ON s.id = ls.source_id WHERE ls.link_id IN ($in)
        ) WHERE rn <= $perLink");
    $st->execute($ids);
    foreach ($st->fetchAll() as $r) {
        $by[(int)$r['link_id']][] = $r['url'];
    }

    $cnt = [];
    $st  = db()->prepare("SELECT link_id, COUNT(*) c FROM link_sources WHERE link_id IN ($in) GROUP BY link_id");
    $st->execute($ids);
    foreach ($st->fetchAll() as $r) {
        $cnt[(int)$r['link_id']] = (int)$r['c'];
    }

    foreach ($rows as &$r) {
        $r['sources']      = $by[(int)$r['id']] ?? [];
        $r['source_count'] = $cnt[(int)$r['id']] ?? 0;
        $r['chain']        = $r['redirect_chain'] ? (json_decode((string)$r['redirect_chain'], true) ?: []) : [];
        unset($r['redirect_chain']);
    }
    return $rows;
}

function csv_cell($v): string
{
    $s = (string)$v;
    return ($s !== '' && strpbrk($s[0], "=+-@\t\r") !== false) ? "'" . $s : $s;
}

function export_csv(): void
{
    $id = (int)($_GET['scan'] ?? 0);
    if (!get_scan($id)) {
        http_response_code(404);
        exit('Scan not found');
    }
    [$w, $p] = issues_filter((string)($_GET['filter'] ?? 'all'), '');
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="pdlf-scan-' . $id . '-' . gmdate('Ymd') . '.csv"');
    $out = fopen('php://output', 'w');
    fwrite($out, "\xEF\xBB\xBF");
    fputcsv($out, ['status', 'http_code', 'url', 'final_url', 'redirects', 'redirect_chain', 'details', 'content_type', 'response_ms', 'found_on', 'checked_at (UTC)'], ',', '"', '');

    $st    = db()->prepare("SELECT id, url, status, http_code, error, final_url, redirect_count, redirect_chain, content_type, response_ms, checked_at
                            FROM links WHERE $w AND id > ? ORDER BY id LIMIT 500");
    $after = 0;
    while (true) {
        $st->execute(array_merge([$id], $p, [$after]));
        $rows = $st->fetchAll();
        if (!$rows) {
            break;
        }
        foreach (attach_sources($rows, 3) as $r) {
            $chain = implode(' | ', array_map(static fn($h) => $h['code'] . ' ' . $h['to'], $r['chain']));
            fputcsv($out, array_map('csv_cell', [
                $r['status'], $r['http_code'], $r['url'], $r['final_url'], $r['redirect_count'], $chain, $r['error'],
                $r['content_type'], $r['response_ms'], implode(' | ', $r['sources']),
                $r['checked_at'] ? gmdate('Y-m-d H:i:s', (int)$r['checked_at']) : '',
            ]), ',', '"', '');
            $after = (int)$r['id'];
        }
    }
    fclose($out);
    exit;
}