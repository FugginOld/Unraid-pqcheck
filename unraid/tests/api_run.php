<?php
/* One api.php request for lib_test.php: api_run.php <tmp> <method> <op> <base64 body> */
[, $tmp, $method, $op, $body] = array_pad($argv, 5, '');
define('PQ_FLASH', "$tmp/flash");
define('PQ_BIN', [PHP_BINARY, __DIR__ . '/fake_backend.php']);
define('PQ_LOCK', "$tmp/lock");
define('PQ_UPDATE_CRON', "$tmp/no-such-update_cron");
$_SERVER['REQUEST_METHOD'] = $method;
$_GET['op'] = $op;
$_POST['body'] = (string) base64_decode($body);
require __DIR__ . '/../source/usr/local/emhttp/plugins/pqcheck/api.php';
