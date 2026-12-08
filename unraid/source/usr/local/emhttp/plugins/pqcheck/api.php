<?PHP
/* The page's endpoint. Unraid's nginx requires a login for it, and its PHP
 * prepend rejects any POST without the csrf_token before this file runs. */
require_once __DIR__ . '/lib.php';

function pq_reply(int $code, $data): void {
    http_response_code($code);
    echo is_string($data) ? $data : json_encode($data);
}

$op = (string) ($_GET['op'] ?? '');
header('Content-Type: application/json');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
/* A held session lock would stall the rest of the webGui during a scan. */
if (session_status() === PHP_SESSION_ACTIVE) session_write_close();

if (in_array($op, ['scan', 'fixes', 'settings', 'clear'], true) !== (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST')) {
    pq_reply(405, ['error' => 'wrong method']);
    return;
}
$cfg = pq_config();
$body = (string) ($_POST['body'] ?? '');

switch ($op) {
    case 'info':
    case 'fixes':
        $out = '';
        $run = pq_run($op, $body, function ($status, $chunk) use (&$out) { $out .= $chunk; return true; });
        pq_reply($run['status'], trim($out) !== '' ? $out : ['error' => 'the pqcheck backend did not answer']);
        break;

    case 'history':
        pq_reply(200, ['enabled' => $cfg['history'], 'available' => is_dir($cfg['history_dir']) || is_dir(dirname($cfg['history_dir'])),
                       'scans' => pq_history_list($cfg)]);
        break;

    case 'record':
        $rec = pq_history_get($cfg, (string) ($_GET['id'] ?? ''));
        pq_reply($rec === null ? 404 : 200, $rec ?? ['error' => 'no such scan']);
        break;

    case 'scan':
        $req = json_decode($body, true);
        if (!is_array($req)) { pq_reply(400, ['error' => 'bad request']); break; }
        $save = empty($req['retry']);
        ignore_user_abort(true);   // we notice the disconnect ourselves, to kill the backend
        set_time_limit(0);
        while (ob_get_level() > 0) ob_end_clean();
        header('X-Accel-Buffering: no');
        $started = false;
        $res = pq_scan($req, 'manual', $cfg, function ($status, $chunk) use (&$started) {
            if (!$started) {
                http_response_code($status);
                header('Content-Type: ' . ($status === 200 ? 'application/x-ndjson' : 'application/json'));
                $started = $status;
            }
            echo $chunk;
            flush();
            return !connection_aborted();
        }, $save);
        if (!$started) {
            pq_reply($res['status'], ['error' => $res['error']]);
        } elseif ($started === 200 && !$res['aborted']) {   // what was sent, not how it ended
            if ($res['record'] === null) echo json_encode(['error' => $res['error']]) . "\n";
            elseif ($save && $cfg['history']) echo json_encode(['type' => 'saved', 'ok' => $res['saved']]) . "\n";
        }
        break;

    case 'settings':
        $req = json_decode($body, true);
        if (!is_array($req)) { pq_reply(400, ['error' => 'bad request']); break; }   // not "reset to defaults"
        try {
            pq_reply(200, pq_config_save($req));
        } catch (InvalidArgumentException $e) {
            pq_reply(400, ['error' => $e->getMessage()]);
        }
        break;

    case 'clear':
        pq_history_clear($cfg);
        pq_reply(200, ['ok' => true]);
        break;

    default:
        pq_reply(404, ['error' => 'unknown operation']);
}
