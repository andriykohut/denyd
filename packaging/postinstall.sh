#!/bin/sh
# $1 is "configure" from dpkg, with the version upgraded from in $2, and from
# rpm the number of versions installed: 2 or more during an upgrade. An upgrade
# restarts a running daemon on the new binary; an install starts nothing.
systemctl daemon-reload >/dev/null 2>&1 || true
case "$1" in
configure) [ -n "$2" ] && systemctl try-restart denyd.service >/dev/null 2>&1 ;;
[0-9]*) [ "$1" -ge 2 ] && systemctl try-restart denyd.service >/dev/null 2>&1 ;;
esac
exit 0
