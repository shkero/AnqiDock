#!/bin/sh
set -eu
umask 077
panel=/www/server/panel
python="$panel/pyenv/bin/python"
if [ ! -x "$python" ]; then python=/usr/bin/python3; fi
case "${1:-}" in
    install|update|upgrade|uninstall) ;;
    *) echo '请指定 install、upgrade 或 uninstall' >&2; exit 2 ;;
esac
"$python" -c 'import sys; sys.exit(sys.version_info < (3,7))' || {
    echo 'AnqiDock 只读插件需要 Python 3.7 或更高版本' >&2
    exit 1
}
exec "$python" -B "$panel/plugin/anqidock/lifecycle.py" "$1"
