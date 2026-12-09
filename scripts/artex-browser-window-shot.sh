#!/bin/sh
# Capture a real Chromium window (including browser chrome and address bar)
# from the sandbox X11 display.
#
# Usage:
#   artex-browser-window-shot --self-test
#   artex-browser-window-shot <output.png> [mcp-pidfile]
#
# When mcp-pidfile is given only windows owned by that process tree are
# accepted, so parallel workers sharing one sandbox display can never capture
# each other's browser. Without it (manual debugging) the largest visible
# Chromium window on the display is used instead.
#
# Env:
#   ARTEX_SHOT_WINDOW_SIZE=1440x900  resize the window before capture
#   ARTEX_SHOT_PRETTY_JSON=1         tick Chromium's JSON "Pretty-print" box
#                                    before capture (only set for a compact
#                                    application/json document)
#   ARTEX_SHOT_PRETTY_JSON_X/Y       optional click point inside the window
set -eu

wait_for_display() {
  _display="${DISPLAY:-:99}"
  _i=0
  while [ "$_i" -lt 100 ]; do
    if xdpyinfo -display "$_display" >/dev/null 2>&1; then
      return 0
    fi
    _i=$((_i + 1))
    sleep 0.1
  done
  return 1
}

if [ "${1:-}" = "--self-test" ]; then
  command -v xdotool >/dev/null 2>&1 || exit 4
  command -v import >/dev/null 2>&1 || exit 5
  wait_for_display || exit 6
  exit 0
fi

out="${1:?usage: artex-browser-window-shot <output.png> [mcp-pidfile]}"
pidfile="${2:-}"
mkdir -p "$(dirname "$out")"

# Playwright launches Chromium below the MCP node process; the browser process
# owns the X11 window (_NET_WM_PID). Walk the whole subtree.
descendants() {
  _parent="$1"
  for _child in $(pgrep -P "$_parent" 2>/dev/null || true); do
    printf '%s\n' "$_child"
    descendants "$_child"
  done
}

window_dims() {
  xwininfo -id "$1" 2>/dev/null | awk '
    /Width:/  { w = $2 }
    /Height:/ { h = $2 }
    END { if (w == "" || h == "") exit 1; print w, h }'
}

window_is_normal() {
  _type="$(xprop -id "$1" _NET_WM_WINDOW_TYPE 2>/dev/null || true)"
  case "$_type" in
    ""|*"not found"*|*NORMAL*) return 0 ;;
    *) return 1 ;;
  esac
}

# Print "area wid" for every visible, normally-typed window large enough to be
# a real browser window and owned by $1 or one of its descendants.
candidate_windows() {
  _pid="$1"
  for _owner in $_pid $(descendants "$_pid"); do
    for _id in $(xdotool search --onlyvisible --pid "$_owner" 2>/dev/null || true); do
      _dims="$(window_dims "$_id" || true)"
      [ -n "$_dims" ] || continue
      _w="${_dims% *}"
      _h="${_dims#* }"
      case "$_w" in ''|*[!0-9]*) continue ;; esac
      case "$_h" in ''|*[!0-9]*) continue ;; esac
      [ "$_w" -ge 300 ] || continue
      [ "$_h" -ge 200 ] || continue
      window_is_normal "$_id" || continue
      printf '%s %s\n' "$((_w * _h))" "$_id"
    done
  done
}

best_pid_window() {
  candidate_windows "$1" | sort -rn | head -n 1 | awk '{ print $2 }'
}

best_chromium_window() {
  _best=""
  _best_area=0
  for _id in $(xdotool search --onlyvisible --class chromium 2>/dev/null || true); do
    _dims="$(window_dims "$_id" || true)"
    [ -n "$_dims" ] || continue
    _w="${_dims% *}"
    _h="${_dims#* }"
    case "$_w" in ''|*[!0-9]*) continue ;; esac
    case "$_h" in ''|*[!0-9]*) continue ;; esac
    [ "$_w" -ge 300 ] || continue
    [ "$_h" -ge 200 ] || continue
    _area=$((_w * _h))
    if [ "$_area" -gt "$_best_area" ]; then
      _best="$_id"
      _best_area="$_area"
    fi
  done
  printf '%s' "$_best"
}

mcp_pid=""
if [ -n "$pidfile" ]; then
  if [ -r "$pidfile" ]; then
    mcp_pid="$(tr -dc '0-9' <"$pidfile" 2>/dev/null || true)"
  fi
  if [ -z "$mcp_pid" ]; then
    echo "artex-browser-window-shot: unusable pid file $pidfile" >&2
    exit 2
  fi
fi

wid=""
i=0
while [ "$i" -lt 40 ]; do
  if [ -n "$mcp_pid" ]; then
    wid="$(best_pid_window "$mcp_pid" || true)"
  else
    wid="$(best_chromium_window || true)"
  fi
  [ -n "$wid" ] && break
  i=$((i + 1))
  sleep 0.15
done

if [ -z "$wid" ]; then
  echo "artex-browser-window-shot: no visible Chromium window for pid ${mcp_pid:-<none>} (DISPLAY=${DISPLAY:-unset})" >&2
  exit 3
fi

# Raise the window so nothing overlaps it during the capture.
xdotool windowactivate "$wid" 2>/dev/null || true

size="${ARTEX_SHOT_WINDOW_SIZE:-}"
if [ -n "$size" ]; then
  _w="${size%x*}"
  _h="${size#*x}"
  if [ -n "$_w" ] && [ -n "$_h" ]; then
    case "$_w" in ''|*[!0-9]*) _w="" ;; esac
    case "$_h" in ''|*[!0-9]*) _h="" ;; esac
    if [ -n "$_w" ] && [ -n "$_h" ]; then
      _cur="$(window_dims "$wid" || true)"
      if [ "$_cur" != "$_w $_h" ]; then
        xdotool windowsize "$wid" "$_w" "$_h" 2>/dev/null || true
        sleep 0.4
      fi
    fi
  fi
fi

# Chromium's JSON viewer renders its toolbar at the top-left of the page and
# keeps the Pretty-print checkbox in a closed shadow root: scripted DOM clicks
# cannot reach it, but a real pointer click works. The browser chrome above the
# page is a constant ~87px tall in this image, so the box sits at ~(105,95)
# regardless of the page width. Only the caller decides when this is a compact
# JSON document; XML/HTML pages never get here.
if [ "${ARTEX_SHOT_PRETTY_JSON:-}" = "1" ]; then
  _jx="${ARTEX_SHOT_PRETTY_JSON_X:-105}"
  _jy="${ARTEX_SHOT_PRETTY_JSON_Y:-95}"
  case "$_jx" in ''|*[!0-9]*) _jx=105 ;; esac
  case "$_jy" in ''|*[!0-9]*) _jy=95 ;; esac
  if xdotool mousemove --window "$wid" "$_jx" "$_jy" 2>/dev/null; then
    if xdotool click 1 2>/dev/null; then
      sleep 0.45
      # Park the pointer below the toolbar so no hover highlight lands in the
      # screenshot, and outside the checkbox so state stays untouched.
      xdotool mousemove --window "$wid" "$_jx" "$((_jy + 45))" 2>/dev/null || true
    fi
  fi
fi

tmp="${out}.tmp.$$"
attempt=0
while [ "$attempt" -lt 3 ]; do
  if import -window "$wid" "png:$tmp" 2>/dev/null && [ -s "$tmp" ]; then
    mv -f "$tmp" "$out"
    echo "captured Chromium window $wid -> $out"
    exit 0
  fi
  attempt=$((attempt + 1))
  sleep 0.2
done

rm -f "$tmp"
echo "artex-browser-window-shot: capture failed for window $wid" >&2
exit 7
