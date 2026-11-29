<?php
declare(strict_types=1);

const PDLF_VERSION = '1.0.0';
const USER_AGENT   = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const DEFAULT_LIMITS = [
    'batch_seconds'   => 20,       // stop starting new links after this long in one AJAX batch
    'link_seconds'    => 25,       // hard cap for ONE link (all redirect hops and retries together)
    'request_timeout' => 10,       // per HTTP request (the scan form can change it, 3..30)
    'connect_timeout' => 5,
    'max_redirects'   => 5,
    'max_html_bytes'  => 2097152,  // at most 2 MB of a page is downloaded and parsed
    'max_links_page'  => 2000,     // links taken from a single page
    'max_url_length'  => 2048,
    'max_links_hard'  => 20000,    // upper bound for the "Max links" field
    'allowed_ports'   => [80, 443, 8080, 8443],
    'keep_scans'      => 25,       // older scans are pruned automatically
    'keep_backups'    => 5,
];

const TRACKING_PARAMS    = ['fbclid', 'gclid', 'dclid', 'msclkid', 'mc_cid', 'mc_eid', 'igshid', 'yclid', '_ga', '_gl'];
const SKIP_CRAWL_DEFAULT = 'jpg,jpeg,png,gif,svg,webp,avif,ico,bmp,pdf,zip,gz,tar,rar,7z,mp4,webm,mov,avi,mp3,wav,ogg,woff,woff2,ttf,otf,eot,css,js,json,xml,txt,csv,doc,docx,xls,xlsx,ppt,pptx,apk,exe,dmg,iso';
const SKIP_CHECK_DEFAULT = '';

const BLOCKED_V4 = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
];

const BLOCKED_V6 = [
    '::/128', '::1/128', '64:ff9b:1::/48', '100::/64', '2001::/23', '2001:db8::/32',
    'fc00::/7', 'fe80::/10', 'fec0::/10', 'ff00::/8',
];

const SECOND_LEVEL_SUFFIXES = [
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'com.au', 'net.au', 'org.au', 'edu.au',
    'gov.au', 'co.nz', 'org.nz', 'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in', 'edu.in', 'res.in', 'firm.in',
    'gen.in', 'ind.in', 'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'com.br', 'net.br', 'org.br', 'com.cn', 'net.cn',
    'org.cn', 'gov.cn', 'co.za', 'org.za', 'com.mx', 'com.ar', 'com.tr', 'com.sg', 'com.hk', 'com.my', 'co.id',
    'co.kr', 'co.il', 'com.pk', 'com.bd', 'com.np', 'com.lk', 'com.ng', 'com.eg', 'com.sa', 'com.ua', 'com.pl',
];

function resolve_data_dir(): string
{
    $env = getenv('PDLF_DATA_DIR');
    if (is_string($env) && $env !== '') {
        return rtrim($env, '/\\');
    }

    $legacy     = __DIR__ . '/.pdlf_data';
    $candidates = [];
    $docroot    = isset($_SERVER['DOCUMENT_ROOT']) ? @realpath((string)$_SERVER['DOCUMENT_ROOT']) : false;
    if ($docroot) {
        $parent = dirname($docroot);
        if ($parent !== $docroot) {
            // Preferred: a folder next to (not inside) the public web root.
            $candidates[] = $parent . '/.pdlf_data_' . substr(sha1(__DIR__), 0, 10);
        }
    }
    $candidates[] = $legacy;

    foreach ($candidates as $c) {
        if (@is_dir($c) && @is_writable($c)) {
            return $c;
        }
    }
    foreach ($candidates as $c) {
        if (@is_writable(dirname($c))) {
            return $c;
        }
    }
    return $legacy;
}

function ensure_data_dir(string $dir): bool
{
    foreach ([$dir, "$dir/logs", "$dir/backups", "$dir/sessions"] as $d) {
        if (!@is_dir($d) && !@mkdir($d, 0700, true) && !@is_dir($d)) {
            return false;
        }
    }
    $files = [
        '.htaccess'  => "<IfModule mod_authz_core.c>\n  Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n  Order deny,allow\n  Deny from all\n</IfModule>\n",
        'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><security><authorization><remove users=\"*\" roles=\"\" verbs=\"\" /><add accessType=\"Deny\" users=\"*\" /></authorization></security></system.webServer></configuration>\n",
        'index.html' => '',
    ];
    foreach ($files as $name => $content) {
        if (!is_file("$dir/$name")) {
            @file_put_contents("$dir/$name", $content);
        }
    }
    return is_dir($dir) && is_writable($dir);
}

define('DATA_DIR', resolve_data_dir());
define('CONFIG_FILE', DATA_DIR . '/config.php');
$DATA_DIR_OK = ensure_data_dir(DATA_DIR);

// Optional power-user overrides in <DATA_DIR>/config.php (no passwords stored here):
// return ['allow_private_hosts' => true, 'ca_bundle' => '...', 'user_agent' => '...', 'limits' => [...]];
$USER_CFG = is_file(CONFIG_FILE) ? (require CONFIG_FILE) : [];
$CONFIG   = (is_array($USER_CFG) ? $USER_CFG : []) + [
    'db_file'             => 'pdlf.sqlite',
    'allow_private_hosts' => false,
    'ca_bundle'           => null,
    'user_agent'          => null,
    'limits'              => [],
];

function cfg(string $k)
{
    return $GLOBALS['CONFIG'][$k] ?? null;
}

function limit(string $k)
{
    $l = cfg('limits');
    return is_array($l) && array_key_exists($k, $l) ? $l[$k] : DEFAULT_LIMITS[$k];
}

function plog(string $level, string $msg): void
{
    $f = DATA_DIR . '/logs/pdlf.log';
    if (@is_file($f) && (int)@filesize($f) > 1048576) {
        @rename($f, $f . '.1');
    }
    $line = sprintf("%s [%s] %s\n", gmdate('Y-m-d H:i:s'), $level, preg_replace('/[\r\n]+/', ' ', $msg));
    @file_put_contents($f, $line, FILE_APPEND | LOCK_EX);
}