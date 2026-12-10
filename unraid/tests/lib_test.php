<?php
/* php unraid/tests/lib_test.php */
$tmp = str_replace('\\', '/', sys_get_temp_dir()) . '/pqtest-' . getmypid();
mkdir("$tmp/flash", 0700, true);
define('PQ_FLASH', "$tmp/flash");
define('PQ_BIN', [PHP_BINARY, __DIR__ . '/fake_backend.php']);
define('PQ_LOCK', "$tmp/lock");
define('PQ_UPDATE_CRON', "$tmp/no-such-update_cron");
require __DIR__ . '/../source/usr/local/emhttp/plugins/pqcheck/lib.php';

$failed = 0;
function ok(bool $cond, string $what): void {
    global $failed;
    if (!$cond) { $failed++; echo "FAIL: $what\n"; }
}
function throws(callable $f): bool {
    try { $f(); } catch (InvalidArgumentException $e) { return true; }
    return false;
}
function r(string $target, string $status): array { return ['target' => $target, 'status' => $status]; }

// A planted legacy staging symlink must not redirect a privileged write.
file_put_contents("$tmp/victim", 'keep');
symlink("$tmp/victim", "$tmp/flash/atomic.json.tmp");
ok(pq_write("$tmp/flash/atomic.json", 'replacement'), 'atomic write succeeds');
ok(file_get_contents("$tmp/victim") === 'keep', 'staging symlink target is unchanged');
ok(is_link("$tmp/flash/atomic.json.tmp"), 'unowned staging symlink is untouched');
ok(file_get_contents("$tmp/flash/atomic.json") === 'replacement', 'destination receives data');
clearstatcache(true, "$tmp/flash/atomic.json");
ok((fileperms("$tmp/flash/atomic.json") & 0777) === 0600, 'temporary data stays private');
mkdir("$tmp/flash/not-a-file");
ok(!pq_write("$tmp/flash/not-a-file", 'data'), 'failed rename returns false');
ok(glob("$tmp/flash/.pqcheck-*") === [], 'reserved siblings are cleaned on success and failure');
unlink("$tmp/flash/atomic.json.tmp");
unlink("$tmp/flash/atomic.json");
unlink("$tmp/victim");
rmdir("$tmp/flash/not-a-file");

// score: errors are not counted as checked
$s = pq_score([r('a', 'PQ'), r('b', 'PQ-NONSTD'), r('c', 'CLASSICAL'), r('d', 'ERROR')]);
ok($s['pct'] === 66 && $s['checked'] === 3 && $s['pq'] === 2, 'score 2 of 3');
ok(pq_score([])['pct'] === null, 'no score without results');

// config validation
$def = pq_config();
ok($def['history_dir'] === '/mnt/user/appdata/pqcheck' && $def['schedule'] === 'off', 'defaults');
ok(pq_config_clean($def) === $def, 'defaults are valid');
foreach (['/mnt/user/appdata', '/etc/pqcheck/x', '/mnt/user/appdata/../../etc', 'relative/dir', "/mnt/user/appdata/a\nb", '/mnt/*/*/*', '/mnt/user/appdata/a[1]'] as $bad) {
    ok(throws(fn() => pq_config_clean(['history_dir' => $bad] + $def)), "rejects history_dir $bad");
}
ok(throws(fn() => pq_config_clean(['schedule' => 'daily'] + $def)), 'schedule needs something to scan');
ok(throws(fn() => pq_config_clean(['schedule' => 'hourly', 'subnets' => 'x'] + $def)), 'unknown schedule');
ok(pq_config_clean(['hour' => '99', 'history_keep' => '0'] + $def)['hour'] === 23, 'hour clamped');

// update_cron only reads *.cron files in the plugin's flash folder
ok(PQ_CRON === PQ_FLASH . '/pqcheck.cron', 'cron file is where update_cron looks');

// cron follows the schedule, and turning it off removes the entry
$cfg = pq_config_clean(['schedule' => 'weekly', 'hour' => 4, 'subnets' => '192.168.1.0/24'] + $def);
ok(str_starts_with((string) pq_cron_line($cfg), '0 4 * * 0 '), 'weekly line');
ok(str_starts_with((string) pq_cron_line(['schedule' => 'monthly'] + $cfg), '0 4 1 * * '), 'monthly line');
ok(str_starts_with((string) pq_cron_line(['schedule' => 'daily'] + $cfg), '0 4 * * * '), 'daily line');
pq_cron_apply($cfg);
ok(is_file(PQ_CRON) && str_contains(file_get_contents(PQ_CRON), 'scheduled.php'), 'cron written');
pq_cron_apply(['schedule' => 'off'] + $cfg);
ok(!file_exists(PQ_CRON), 'cron removed when off');

// never create a history folder whose parent is missing (stopped array)
ok(pq_history_dir(['history_dir' => "$tmp/missing/pq"] + $def) === null, 'no parent, no folder');
ok(!is_dir("$tmp/missing"), 'parent not created');
ok(pq_history_dir(['history_dir' => "$tmp/hist"] + $def) === "$tmp/hist", 'leaf created');

// a finished scan is streamed through, saved, and summarised
$hist = ['history_dir' => "$tmp/hist", 'history_keep' => 2] + $def;
$seen = '';
$res = pq_scan(['targets' => 'ok'], 'manual', $hist, function ($status, $chunk) use (&$seen) { $seen .= $chunk; return true; });
ok($res['status'] === 200 && str_contains($seen, '"type":"done"'), 'stream passed through');
ok(count($res['record']['results'] ?? []) === 2 && $res['saved'] === true, 'record saved');
ok(pq_state()['last']['pct'] === 50, 'state summary written');
$list = pq_history_list($hist);
ok(count($list) === 1 && $list[0]['pct'] === 50 && $list[0]['source'] === 'manual', 'history listed');
ok(str_contains((string) pq_history_get($hist, $list[0]['id']), '"results"'), 'history read back');
ok(pq_history_get($hist, '../../flash/last') === null, 'bad id rejected');
sleep(1); pq_scan(['targets' => 'ok'], 'manual', $hist);
sleep(1); pq_scan(['targets' => 'ok'], 'manual', $hist);
$list = pq_history_list($hist);
ok(count($list) === 2 && $list[0]['id'] > $list[1]['id'], 'pruned to 2, newest first');
file_put_contents("$tmp/hist/keep.txt", 'mine');
pq_history_clear($hist);
ok(pq_history_list($hist) === [] && is_file("$tmp/hist/keep.txt"), 'clear removes only our files');

// each entry says what the scan covered
foreach ([[['subnets' => "192.168.1.0/24,192.168.2.0/24", 'targets' => 'ok'], '192.168.1.0/24, 192.168.2.0/24 + extra targets'],
          [['subnets' => ' 192.168.1.0/24 '], '192.168.1.0/24'],
          [['targets' => 'ok'], 'extra targets only']] as [$req, $want]) {
    pq_history_clear($hist);
    pq_scan($req, 'manual', $hist);
    ok((pq_history_list($hist)[0]['scope'] ?? null) === $want, "scope '$want'");
}
pq_history_clear($hist);
file_put_contents("$tmp/hist/pqcheck-20200101-000000.json", '{"results":[],"subnets":["x"],"extra":"yes"}');
ok((pq_history_list($hist)[0]['scope'] ?? null) === '', 'older or damaged entry has no scope');
pq_history_clear($hist);

// a retry (save=false) leaves history and summary alone
unlink(PQ_FLASH . '/last.json');
pq_scan(['targets' => 'ok'], 'manual', $hist, null, false);
ok(pq_history_list($hist) === [] && !isset(pq_state()['last']), 'unsaved scan');

// backend refusal
$res = pq_scan(['targets' => 'bad'], 'manual', $hist);
ok($res['status'] === 400 && $res['error'] === 'nope' && pq_history_list($hist) === [], 'error passed on');

// Stop: the emitter says the browser is gone, the backend is killed, nothing saved
$beats = 0;
$t = microtime(true);
$res = pq_scan(['targets' => 'slow'], 'manual', $hist, function ($status, $chunk) use (&$beats) {
    if (trim($chunk) === '') $beats++;
    return $beats < 2;
});
ok($beats >= 2, 'heartbeat while quiet');
ok($res['aborted'] === true && microtime(true) - $t < 8, 'killed on abort');
ok(pq_history_list($hist) === [], 'aborted scan not saved');

// one scan at a time
$lock = fopen(PQ_LOCK, 'c'); flock($lock, LOCK_EX);
ok(pq_scan(['targets' => 'ok'], 'manual', $hist)['status'] === 409, 'second scan refused');
flock($lock, LOCK_UN); fclose($lock);

// what counts as a new finding
[$new, $state] = pq_new_findings([], [r('a', 'CLASSICAL'), r('b', 'PQ'), r('c', 'ERROR')]);
ok(array_column($new, 'target') === ['a'], 'first run flags classical');
[$new, $state] = pq_new_findings($state, [r('a', 'ERROR'), r('b', 'CLASSICAL')]);
ok(array_column($new, 'target') === ['b'], 'regression flagged, error ignored');
ok($state['a'] === 'CLASSICAL', 'error keeps last known state');
[$new] = pq_new_findings($state, [r('a', 'CLASSICAL'), r('b', 'CLASSICAL')]);
ok($new === [], 'no repeat alerts');

// scheduled run notifies once, with safe text
$sent = [];
$send = function (...$a) use (&$sent) { $sent[] = $a; };
pq_write(PQ_FLASH . '/config.json', json_encode(['targets' => 'ok', 'history_dir' => "$tmp/hist"] + $def));
pq_scheduled($send);
sleep(1);
pq_scheduled($send);
ok(count($sent) === 1 && str_contains($sent[0][1], 'tls://b:443'), 'one notification for the new finding');
ok(pq_state()['last']['source'] === 'schedule', 'source recorded');
ok(pq_safe('<img src=x onerror=1>$(id)') === 'img srcx onerror1id', 'notification text stripped');

// one damaged or planted history file must not blank the whole list
file_put_contents("$tmp/hist/pqcheck-20990101-000001.json", '{"results":[{"status":[1]},"x"],"time":[1]}');
file_put_contents("$tmp/hist/pqcheck-20990101-000002.json", '{"results":"x"}');
set_error_handler(function ($no, $msg) { global $failed; $failed++; echo "FAIL: warning: $msg\n"; return true; });
try { $list = pq_history_list($hist); } catch (Throwable $e) { $list = []; ok(false, 'history list threw: ' . $e->getMessage()); }
restore_error_handler();
ok(count($list) >= 2 && $list[0]['id'] === '20990101-000001' && $list[0]['services'] === 0, 'bad entries dropped, good scans kept');

// the endpoint itself, one process per request
$api = function (string $method, string $op, string $body) use ($tmp): string {
    $p = proc_open([PHP_BINARY, __DIR__ . '/api_run.php', $tmp, $method, $op, base64_encode($body)], [1 => ['pipe', 'w']], $pipes);
    $out = stream_get_contents($pipes[1]);
    proc_close($p);
    return $out;
};
ok(str_contains($api('POST', 'scan', '{"targets":"crash"}'), 'ended unexpectedly'), 'backend dying mid-scan is reported');
ok(substr_count($api('POST', 'scan', '{"targets":"bad"}'), '"error"') === 1, 'a refusal is a single JSON object');
ok(str_contains($api('GET', 'scan', ''), 'wrong method'), 'scan needs POST');
$before = file_get_contents(PQ_FLASH . '/config.json');
ok(str_contains($api('POST', 'settings', 'not json'), 'bad request') && file_get_contents(PQ_FLASH . '/config.json') === $before, 'bad settings body changes nothing');

// settings round trip
pq_config_save(['schedule' => 'off', 'history_keep' => 5] + $def);
ok(pq_config()['history_keep'] === 5, 'saved config read back');

// Dashboard tile: no data, data, and nothing from the file reaches the page raw
require __DIR__ . '/../source/usr/local/emhttp/plugins/pqcheck/tile.php';
ok(str_contains(pq_tile([]), 'No scan yet'), 'tile without a scan');
ok(str_contains(pq_tile([]), '/plugins/pqcheck/images/Unraid-pqcheck.png'), 'tile shows the logo');
ok(str_contains(file_get_contents(__DIR__ . '/../source/usr/local/emhttp/plugins/pqcheck/PostQuantumCheckSettings.page'), 'pqcheck.css'), 'settings page loads the title icon style');
$tile = pq_tile(['last' => ['time' => '<img>', 'source' => '<img>', 'pct' => '50<img>', 'pq' => '1<img>', 'checked' => '<img>', 'counts' => ['CLASSICAL' => '1<img>']]]);
ok(str_contains($tile, '50%') && str_contains($tile, '1 to fix') && !str_contains($tile, '<img>'), 'tile values coerced');

$rm = function ($d) use (&$rm) { foreach (glob("$d/*") as $f) is_dir($f) ? $rm($f) : unlink($f); rmdir($d); };
$rm($tmp);
echo $failed ? "$failed failed\n" : "lib: all passed\n";
exit($failed ? 1 : 0);
