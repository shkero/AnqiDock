"""Single-host local rehearsal service routing directly to `anqidock_main._dispatch`."""

from anqidock import anqidock_main
from anqidock.dockcore.guard import require
from .host import LabHost


class Lab(object):
    def __init__(self, directory, count=26, instances=1, clock=None, anomalies=True):
        self.host = LabHost(directory, count=count, instances=instances, clock=clock, anomalies=anomalies)

    def close(self):
        pass

    def request(self, op, data=None):
        payload = data if data is not None else {}
        require(type(payload) is dict, "无效请求")
        return anqidock_main._dispatch(op, payload, service=self.host.service)
