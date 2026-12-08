<?PHP
/* Run by cron. `scheduled.php --cron` only rewrites the cron entry (at install
 * and every boot, since /etc/cron.d does not survive a reboot). */
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }   // never a web request
require_once __DIR__ . '/lib.php';

if (($argv[1] ?? '') === '--cron') {
    pq_cron_apply(pq_config());
    exit(0);
}
$res = pq_scheduled();
$msg = $res['record']
    ? sprintf('scheduled scan: %d services, history %s', count($res['record']['results']), $res['saved'] ? 'saved' : 'not saved')
    : 'scheduled scan failed: ' . $res['error'];
echo "$msg\n";
exec('logger -t pqcheck -- ' . escapeshellarg($msg));
exit($res['record'] ? 0 : 1);
