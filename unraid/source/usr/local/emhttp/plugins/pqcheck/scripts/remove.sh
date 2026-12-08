#!/bin/bash
# Undo what install.sh added to the running system. Settings and history stay.
rm -f /usr/local/bin/pqcheck /boot/config/plugins/pqcheck/pqcheck.cron /tmp/pqcheck.lock
[ -x /usr/local/sbin/update_cron ] && /usr/local/sbin/update_cron
exit 0
