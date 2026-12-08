#!/bin/bash
# Runs at install and at every boot (the webGui lives in RAM). --cron rebuilds the
# schedule from the saved settings, which also restores it after a reinstall.
P=/usr/local/emhttp/plugins/pqcheck
chmod 755 "$P/pqcheck" "$P/pqcheck-unraid"
ln -sfn "$P/pqcheck" /usr/local/bin/pqcheck
/usr/bin/php "$P/scheduled.php" --cron
