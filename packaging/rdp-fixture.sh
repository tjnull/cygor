#!/bin/sh
set -eu
case "$1" in
    xrdp)
        mkdir -p /run/xrdp
        /usr/sbin/xrdp-sesman
        exec /usr/sbin/xrdp --nodaemon
        ;;
    shadow)
        Xvfb :1 -nolisten tcp -screen 0 1024x768x24 &
        export DISPLAY=:1
        sleep 1
        xterm -bg white -fg black -title Cygor-test &
        shadow=$(command -v freerdp-shadow-cli || command -v freerdp-shadow-cli3)
        exec "$shadow" /port:3389 /sec:tls -auth
        ;;
    *) exit 2 ;;
esac
