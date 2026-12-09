#!/bin/sh
# Start a virtual X11 display so Playwright can run headed Chromium inside the
# sandbox. Report screenshots then include the real browser chrome (tab strip
# and address bar) instead of only the page viewport.
set -eu

display="${DISPLAY:-:99}"
export DISPLAY="$display"

if command -v Xvfb >/dev/null 2>&1; then
  if ! xdpyinfo -display "$display" >/dev/null 2>&1; then
    mkdir -p /tmp/.X11-unix 2>/dev/null || true
    Xvfb "$display" -screen 0 1600x1000x24 -nolisten tcp >/tmp/artex-xvfb.log 2>&1 &
    i=0
    while [ "$i" -lt 50 ]; do
      if xdpyinfo -display "$display" >/dev/null 2>&1; then
        break
      fi
      i=$((i + 1))
      sleep 0.1
    done
  fi
  if command -v openbox >/dev/null 2>&1; then
    openbox --sm-disable >/tmp/artex-openbox.log 2>&1 &
  fi
fi

exec "$@"
