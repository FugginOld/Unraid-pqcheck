<?php
/* Stands in for pqcheck-unraid in lib_test.php. */
$mode = json_decode(stream_get_contents(STDIN), true)['targets'] ?? '';
$line = fn(array $e) => print json_encode($e) . "\n";
if ($mode === 'bad') {
    echo "400\n";
    $line(['error' => 'nope']);
    exit(1);
}
echo "200\n";
$line(['type' => 'start', 'total' => 2]);
if ($mode === 'slow') sleep(20);
if ($mode === 'crash') exit(2);
$line(['type' => 'result', 'result' => ['target' => 'tls://a:443', 'status' => 'PQ']]);
$line(['type' => 'result', 'result' => ['target' => 'tls://b:443', 'status' => 'CLASSICAL']]);
$line(['type' => 'done', 'total' => 2, 'elapsed_ms' => 5, 'fixes' => [], 'notes' => []]);
