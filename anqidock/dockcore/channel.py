"""A binary chunk channel, with no dispatcher for management actions.

Sessions are constructed locally only after approval. The plugin controller does
not register a public receiver before the panel route contract is verified.
"""

import hmac
import http.client
import re
import secrets
import ssl
import struct

from . import transfer
from .guard import digest, require
from .ledger import private_dir


MAX_CHUNK = 1024 * 1024
FILES = ("data.bin", "files.tgz")
# version, session id, file slot, unsigned sequence, payload digest, MAC, binary payload
HEADER = struct.Struct("!B16sBI32s")
PREFIX = HEADER.size + 32


class Session:
    """One ephemeral session for an authorized immutable snapshot generation."""

    def __init__(self, gate, job, site, generation, manifest, chunk_size):
        require(
            type(site) is int
            and re.fullmatch("[a-f0-9]{32}", generation)
            and type(chunk_size) is int
            and 0 < chunk_size <= MAX_CHUNK,
            "无效分块会话",
        )
        self.gate, self.job, self.site = gate, job, site
        self.generation, self.chunk_size = generation, chunk_size
        self.session = secrets.token_bytes(16)
        self._secret = bytearray(secrets.token_bytes(32))
        require(set(manifest) == set(FILES), "快照文件种类不匹配")
        self.parts = tuple((manifest[k][0], manifest[k][1]) for k in FILES)
        require(
            all(re.fullmatch("[a-f0-9]{64}", sha) and type(n) is int and n > 0 for sha, n in self.parts),
            "无效快照清单",
        )
        self.plan, self.binding, self.quota = self._authorize()
        # Persist only the immutable manifest fingerprint. A new transport session
        # after interruption must agree on sizes, ordered digests and chunk stride.
        identity = digest([self.binding, self.plan, site, generation, self.parts, chunk_size])
        with gate.store.tx() as db:
            key = "stream/" + generation
            previous = gate.store.read(db, key)
            require(previous is None or previous == identity, "已接收的快照不能更改分块或摘要")
            gate.store.save(db, key, identity)
        self.directory = private_dir(gate.store.base / "stage" / generation)

    def _authorize(self):
        doc = self.gate.store.get("job/" + self.job)
        require(doc and doc["started"] and not doc["closed"], "目标未收到已确认计划")
        grant = self.gate.check(self.job, doc["hash"], True)
        require(
            doc["dest"] == grant["instance"]
            and doc["source"] == grant["source"]
            and self.site in grant["ids"]
            and doc["target"] == self.gate.host,
            "目标授权范围不匹配",
        )
        row = next((r for r in doc["rows"] if r["id"] == self.site), None)
        require(
            row and row["phase"] in ("IMPORTING", "RESYNCING") and not row.get("locked"),
            "目标不处于允许暂存的阶段",
        )
        plan = row.get("candidate", row)
        require(plan["generation"] == self.generation, "快照代次不匹配")
        bound = plan["source"]["resources"]["size"] * 2 + 1048576
        require(sum(n for _, n in self.parts) <= min(bound, grant["quota"]), "超出本批暂存配额")
        return doc["hash"], grant["binding"], min(bound, grant["quota"])

    def close(self):
        self._secret[:] = bytes(len(self._secret))

    def _mac(self, header):
        require(any(self._secret), "分块会话已关闭")
        return hmac.digest(self._secret, self.binding.encode() + self.plan.encode() + header, "sha256")

    def frame(self, slot, index, payload):
        require(
            type(slot) is int
            and slot in (0, 1)
            and type(index) is int
            and 0 <= index < 2**32
            and type(payload) is bytes
            and 0 < len(payload) <= self.chunk_size,
            "分块格式无效",
        )
        header = HEADER.pack(1, self.session, slot, index, bytes.fromhex(transfer.sha256_bytes(payload)))
        return header + self._mac(header) + payload

    def receive(self, body):
        require(type(body) is bytes and PREFIX < len(body) <= PREFIX + MAX_CHUNK, "分块大小无效")
        header = body[: HEADER.size]
        version, session, slot, index, sha = HEADER.unpack(header)
        require(
            version == 1
            and slot < len(FILES)
            and session == self.session
            and hmac.compare_digest(self._mac(header), body[HEADER.size : PREFIX]),
            "分块鉴权失败",
        )
        require(self._authorize() == (self.plan, self.binding, self.quota), "传输授权已变更")
        full, size = self.parts[slot]
        payload = body[PREFIX:]
        require(len(payload) == min(self.chunk_size, size - index * self.chunk_size), "分块序号或长度不符")
        return transfer.receive(
            self.directory / FILES[slot],
            self.generation,
            index,
            payload,
            sha.hex(),
            size,
            full,
            self.quota,
            rate_limit_bps=8 * 1024 * 1024,
            max_chunk_bytes=MAX_CHUNK,
        )


class HTTPSPost:
    """Pinned route on a previously verified panel endpoint. Never follows Location."""

    def __init__(self, host, port, context=None):
        self.host, self.port = host, port
        self.context = context or ssl.create_default_context()
        require(
            self.context.check_hostname and self.context.verify_mode == ssl.CERT_REQUIRED,
            "必须验证 HTTPS 证书与主机名",
        )

    def __call__(self, frame):
        require(PREFIX < len(frame) <= MAX_CHUNK + PREFIX, "分块大小无效")
        client = http.client.HTTPSConnection(self.host, self.port, timeout=10, context=self.context)
        try:
            client.request(
                "POST",
                "/anqidock/receive.json",
                frame,
                {"Content-Type": "application/octet-stream", "Cache-Control": "no-store"},
            )
            res = client.getresponse()
            require(res.status == 200, "目标未接受分块，禁止重定向或自动切换通道")
            body = res.read(64)
            require(body in (b'{"complete":true}', b'{"complete":false}'), "无效分块回执")
            return body == b'{"complete":true}'
        finally:
            client.close()
