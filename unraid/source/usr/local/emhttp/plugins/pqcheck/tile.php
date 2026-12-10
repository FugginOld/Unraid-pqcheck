<?PHP
/* The Dashboard tile. It renders inside Unraid's own Dashboard, so it reads one
 * small summary file and never runs a scan or touches the array. */
require_once __DIR__ . '/lib.php';

function pq_tile(array $state): string {
    $h = fn($s) => htmlspecialchars((string) $s, ENT_QUOTES);
    $last = $state['last'] ?? null;
    if (!$last) {
        $sub = 'No scan yet';
        $body = 'Run a scan to see your score.';
    } else {
        $when = strtotime((string) $last['time']);
        $sub = ($when ? date('M j, H:i', $when) : '') . (($last['source'] ?? '') === 'schedule' ? ' (scheduled)' : '');
        $pct = $last['pct'] === null ? '–' : (int) $last['pct'] . '%';
        $weak = 0;
        foreach (PQ_WEAK as $s) $weak += (int) ($last['counts'][$s] ?? 0);
        $errors = (int) ($last['counts']['ERROR'] ?? 0);
        $body = "<b style='font-size:2.4rem'>$pct</b> post-quantum<br>"
              . (int) $last['pq'] . ' of ' . (int) $last['checked'] . " services, $weak to fix" . ($errors ? ", $errors with errors" : '');
    }
    $sub = $h($sub);
    return <<<EOT
<tbody id="tblPQCheck" title="Post-Quantum Check">
  <tr><td>
    <span class="tile-header">
      <span class="tile-header-left">
        <img src="/plugins/pqcheck/images/Unraid-pqcheck.png" alt="" style="width:32px;height:32px">
        <div class="section"><h3 class="tile-header-main">Post-Quantum Check</h3><span>$sub</span></div>
      </span>
      <span class="tile-header-right"><span class="tile-header-right-controls">
        <a href="/Tools/PostQuantumCheck" title="Open scanner"><i class="fa fa-fw fa-external-link control"></i></a>
        <a href="/Settings/PostQuantumCheckSettings" title="Settings"><i class="fa fa-fw fa-cog control"></i></a>
      </span></span>
    </span>
  </td></tr>
  <tr><td>$body</td></tr>
</tbody>
EOT;
}
