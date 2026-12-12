#!/bin/sh
# $1 is "remove" or "purge" from dpkg, and from rpm the number of versions left
# installed: 0 on removal. An upgrade leaves the daemon and its table alone.
case "$1" in
remove | purge | 0)
	systemctl disable denyd.service >/dev/null 2>&1 || true
	systemctl stop denyd.service >/dev/null 2>&1 || true
	nft delete table inet denyd >/dev/null 2>&1 || true
	systemctl daemon-reload >/dev/null 2>&1 || true
	;;
esac
