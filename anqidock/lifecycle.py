"""Only plugin code may be removed. The ledger and every site survive uninstallation."""

import os
import shutil
import sys
from pathlib import Path

from dockcore.guard import Denied, require
from dockcore.ledger import Ledger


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
    store = Ledger(panel / "data/anqidock")
    if action == "uninstall":
        store.uninstall()
        shutil.rmtree(plugin)
        print("已卸载插件并保留私有账本与全部业务资源")
    else:
        print("AnqiDock 已安装。可在面板中巡检分站、准备空库与停用反代并验证启用。")


if __name__ == "__main__":
    try:
        lifecycle(sys.argv[1], Path("/www/server/panel"))
    except Denied as exc:
        raise SystemExit(str(exc))
