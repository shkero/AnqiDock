#!/bin/sh
set -eu
umask 077
panel=/www/server/panel
plugin="$panel/plugin/anqidock"
data="$panel/data/anqidock"
action="${1:-}"

case "$action" in
    install|update|upgrade|uninstall) ;;
    *) echo '请指定 install、upgrade 或 uninstall' >&2; exit 2 ;;
esac

if [ -L "$plugin" ] || [ ! -f "$plugin/anqidock_main.py" ]; then
    echo '插件目录不符' >&2
    exit 1
fi

mkdir -p -m 700 "$data"
chmod 700 "$data"

if [ "$action" = "uninstall" ]; then
    rm -rf "$plugin"
    echo '已卸载插件并保留私有状态目录与全部业务资源'
    exit 0
fi

python="$panel/pyenv/bin/python"
if [ ! -x "$python" ]; then python=/usr/bin/python3; fi
"$python" -c 'import sys; sys.exit(sys.version_info < (3,7))' || {
    echo 'AnqiDock 需要 Python 3.7 或更高版本' >&2
    exit 1
}
echo 'AnqiDock 已安装。可在面板中查看分站状态、准备空库与反代并核验启用。'
