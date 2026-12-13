"""Only plugin code may be removed. Private state and every site survive uninstallation."""

import os
from pathlib import Path
import shutil
import sys

if __package__:
    from .dockcore.guard import Denied, require
    from .dockcore.state import StateStore
else:
    from dockcore.guard import Denied, require
    from dockcore.state import StateStore


def lifecycle(action, panel):
    plugin = panel / "plugin/anqidock"
    require(
        plugin.resolve() == plugin
        and plugin.is_dir()
        and not plugin.is_mount()
        and (plugin / "anqidock_main.py").is_file(),
        "插件目录不符",
    )
    require(action in ("install", "update", "upgrade", "uninstall"), "不支持此操作")
    os.umask(0o077)
    StateStore(panel / "data/anqidock")
    if action == "uninstall":
        shutil.rmtree(str(plugin))
        print("已卸载插件并保留私有状态目录与全部业务资源")
    else:
        print("AnqiDock 已安装。可在面板中查看分站状态、准备空库与停用反代并核验启用。")


if __name__ == "__main__":
    try:
        lifecycle(sys.argv[1], Path("/www/server/panel"))
    except Denied as exc:
        raise SystemExit(str(exc))
