#!/usr/bin/env python3
"""Layer 1A: 144/144 Live Pure-Python `aio-libs/aiohttp v3.14.5` Golden-Vector Parity Harness.

Drives real upstream `third_party/aiohttp` APIs (`WebSocketDataQueue`, `WebSocketReader`,
`HttpRequestParserPy`, `RequestHandler`, `DeflateBuffer`, `ZLibDecompressor`, `BodyPartReader`,
`StreamReader`, `BaseRequest.post`, `_RestrictedCookieUnpickler`, `CookieJar.load`) under
`AIOHTTP_NO_EXTENSIONS=1` across all 144 Lean-emitted golden vectors (`artifacts/golden_vectors.json`),
with zero inline Python re-implementations, origin-locked imports, live `1.3.1.zlib-ng` verification,
clean child `python -O` subprocess verification for H11, and Anti-Goodhart correlation + U-curve
divergence fail-closed guards.
"""

from __future__ import annotations

import asyncio
import collections
import datetime
import functools
import importlib
import io
import json
import math
import operator
import os
import pathlib
import pickle
import struct
import subprocess
import sys
import tempfile
import types
import zlib
from http.cookies import Morsel, SimpleCookie
from pathlib import Path
from typing import Any, cast

os.environ.setdefault("CUDA_VISIBLE_DEVICES", "-1")
os.environ.setdefault("HIPPO_TELEMETRY", "0")
os.environ.setdefault("CONNECTOME_DISABLE_LEDGER", "1")
os.environ.setdefault("PYTHONUTF8", "1")
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("AIOHTTP_NO_EXTENSIONS", "1")

REPO_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_SRC = Path(
    os.environ.get("AIOHTTP_CODECERT_EXPECTED_SRC", str(REPO_ROOT / "third_party" / "aiohttp"))
).resolve()


@functools.lru_cache(maxsize=1)
def _load_aiohttp() -> Any:
    """Import `aiohttp` strictly from `EXPECTED_SRC` in pure-Python mode (`AIOHTTP_NO_EXTENSIONS=1`)."""
    os.environ["AIOHTTP_NO_EXTENSIONS"] = "1"
    if str(EXPECTED_SRC) not in sys.path:
        sys.path.insert(0, str(EXPECTED_SRC))

    import aiohttp
    import aiohttp._websocket.reader as ws_reader_mod
    import aiohttp.http_parser as hp_mod
    from aiohttp import hdrs
    from aiohttp._websocket.models import WSCloseCode, WSMessage, WSMsgType
    from aiohttp._websocket.reader_py import WebSocketDataQueue, WebSocketReader
    from aiohttp.base_protocol import BaseProtocol
    from aiohttp.cookiejar import CookieJar, _RestrictedCookieUnpickler
    from aiohttp.helpers import TimerNoop
    from aiohttp.http_parser import DeflateBuffer, HttpRequestParserPy, RawRequestMessage
    from aiohttp.http_websocket import WebSocketError
    from aiohttp.http_writer import HttpVersion11
    from aiohttp.multipart import BodyPartReader
    from aiohttp.streams import StreamReader
    from aiohttp.web_exceptions import HTTPRequestEntityTooLarge
    from aiohttp.web_protocol import RequestHandler
    from aiohttp.web_request import BaseRequest

    multidict_mod = importlib.import_module("multidict")
    yarl_mod = importlib.import_module("yarl")
    CIMultiDict = multidict_mod.CIMultiDict
    CIMultiDictProxy = multidict_mod.CIMultiDictProxy
    URL = yarl_mod.URL

    actual = Path(aiohttp.__file__).resolve()
    assert actual.is_relative_to(EXPECTED_SRC), (
        f"Origin lock violation: aiohttp loaded from {actual}, expected under {EXPECTED_SRC}"
    )
    assert hp_mod.NO_EXTENSIONS is True, "Expected AIOHTTP_NO_EXTENSIONS=1 pure-Python parser"
    assert ws_reader_mod.WebSocketReader.__module__ == "aiohttp._websocket.reader_py", (
        f"Expected pure-Python WebSocketReader, got {ws_reader_mod.WebSocketReader.__module__}"
    )

    return types.SimpleNamespace(
        aiohttp=aiohttp,
        hdrs=hdrs,
        WSCloseCode=WSCloseCode,
        WSMessage=WSMessage,
        WSMsgType=WSMsgType,
        WebSocketDataQueue=WebSocketDataQueue,
        WebSocketReader=WebSocketReader,
        BaseProtocol=BaseProtocol,
        CookieJar=CookieJar,
        RestrictedCookieUnpickler=_RestrictedCookieUnpickler,
        TimerNoop=TimerNoop,
        DeflateBuffer=DeflateBuffer,
        HttpRequestParserPy=HttpRequestParserPy,
        RawRequestMessage=RawRequestMessage,
        WebSocketError=WebSocketError,
        HttpVersion11=HttpVersion11,
        BodyPartReader=BodyPartReader,
        StreamReader=StreamReader,
        HTTPRequestEntityTooLarge=HTTPRequestEntityTooLarge,
        RequestHandler=RequestHandler,
        BaseRequest=BaseRequest,
        CIMultiDict=CIMultiDict,
        CIMultiDictProxy=CIMultiDictProxy,
        URL=URL,
    )


def assert_origin_locked() -> None:
    """Fail closed unless `aiohttp` resolved strictly inside `EXPECTED_SRC` in pure-Python mode."""
    _load_aiohttp()


def _patch(obj: Any, attr: str, value: Any) -> None:
    setattr(obj, attr, value)


class _OfflineTransport:
    """Minimal offline asyncio transport stub tracking pause/resume without sockets."""

    def __init__(self) -> None:
        self.paused = False
        self.closed = False
        self.pause_calls = 0
        self.resume_calls = 0

    def pause_reading(self) -> None:
        self.paused = True
        self.pause_calls += 1

    def resume_reading(self) -> None:
        self.paused = False
        self.resume_calls += 1

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def write(self, _data: bytes) -> None:
        return None

    def get_extra_info(self, _name: str, default: Any = None) -> Any:
        return default


def _encode_ws_frame(
    opcode: int,
    payload: bytes,
    *,
    fin: bool = True,
    rsv1: bool = False,
    rsv2: bool = False,
    rsv3: bool = False,
    declared_len: int | None = None,
) -> bytes:
    """Encode an RFC 6455 wire frame header + payload (optionally truncated via `declared_len`)."""
    b0 = (
        (0x80 if fin else 0)
        | (0x40 if rsv1 else 0)
        | (0x20 if rsv2 else 0)
        | (0x10 if rsv3 else 0)
        | (opcode & 0x0F)
    )
    length = len(payload) if declared_len is None else declared_len
    if length < 126:
        hdr = bytes([b0, length])
    elif length < 65536:
        hdr = bytes([b0, 126]) + struct.pack("!H", length)
    else:
        hdr = bytes([b0, 127]) + struct.pack("!Q", length)
    return hdr + payload


def _make_raw_deflate_ws_payload(text: bytes) -> bytes:
    """Compress payload per RFC 7692 (raw deflate stripping trailing 0x00 0x00 0xFF 0xFF)."""
    comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    raw = comp.compress(text) + comp.flush(zlib.Z_SYNC_FLUSH)
    return raw[:-4] if raw.endswith(b"\x00\x00\xff\xff") else raw


def _make_request_handler(
    api: Any,
    loop: asyncio.AbstractEventLoop,
    read_bufsize: int,
    max_queue: int = 32,
) -> tuple[Any, _OfflineTransport]:
    async def _dummy_handler(_req: Any) -> Any:
        return None

    manager = types.SimpleNamespace(
        request_handler=_dummy_handler,
        request_factory=lambda *args, **kwargs: None,
        connection_made=lambda _h, _t: None,
        connection_lost=lambda _h, _e: None,
        requests_count=0,
    )
    handler = api.RequestHandler(
        cast(Any, manager),
        loop=loop,
        read_bufsize=read_bufsize,
        access_log=cast(Any, None),
    )
    transport = _OfflineTransport()
    handler.connection_made(cast(Any, transport))
    if handler._task_handler is not None:
        handler._task_handler.cancel()
    _patch(handler, "_max_msg_queue_size", max_queue)
    _patch(handler, "_msg_queue_resume_size", max(1, max_queue // 2))
    assert handler._parser is not None
    _patch(handler._parser, "_max_msg_queue_size", max_queue)
    return handler, transport


def _build_multipart_body(boundary: bytes, field_chunks: list[list[int]]) -> bytes:
    parts: list[bytes] = []
    for idx, chunks in enumerate(field_chunks):
        val = b"a" * sum(chunks)
        parts.append(
            b"--"
            + boundary
            + b"\r\n"
            + f'Content-Disposition: form-data; name="f{idx}"\r\n\r\n'.encode("ascii")
            + val
            + b"\r\n"
        )
    parts.append(b"--" + boundary + b"--\r\n")
    return b"".join(parts)


async def _run_multipart_post(api: Any, max_size: int, field_chunks: list[list[int]]) -> bool:
    loop = asyncio.get_running_loop()
    boundary = b"aiohttpcertboundary"
    body = _build_multipart_body(boundary, field_chunks)
    proto = api.BaseProtocol(loop)
    stream = api.StreamReader(proto, limit=2**16, loop=loop)
    stream.feed_data(body)
    stream.feed_eof()
    ct = f"multipart/form-data; boundary={boundary.decode('ascii')}"
    headers = api.CIMultiDictProxy(
        api.CIMultiDict([(api.hdrs.CONTENT_TYPE, ct), (api.hdrs.CONTENT_LENGTH, str(len(body)))])
    )
    raw_headers = tuple((k.encode("ascii"), v.encode("ascii")) for k, v in headers.items())
    msg = api.RawRequestMessage(
        method="POST",
        path="/upload",
        version=api.HttpVersion11,
        headers=headers,
        raw_headers=raw_headers,
        should_close=False,
        compression=None,
        upgrade=False,
        chunked=False,
        url=api.URL("/upload"),
    )
    proto_stub = types.SimpleNamespace(
        transport=_OfflineTransport(),
        ssl_context=None,
        peername=("127.0.0.1", 0),
        sockname=("127.0.0.1", 8080),
        max_field_size=8190,
        max_headers=128,
        force_close=lambda: None,
    )
    req = api.BaseRequest(
        msg,
        stream,
        cast(Any, proto_stub),
        cast(Any, types.SimpleNamespace()),
        cast(Any, None),
        loop,
        client_max_size=max_size,
    )
    try:
        await req.post()
        return True
    except api.HTTPRequestEntityTooLarge:
        return False


def _run_h11_check_in_process(
    api: Any, kind: str, tail_bytes: list[int], has_name: bool, eof_count: int
) -> bool:
    async def _inner() -> bool:
        loop = asyncio.get_running_loop()
        proto = api.BaseProtocol(loop)
        if kind == "eof_crlf":
            stream = api.StreamReader(proto, limit=4096, loop=loop)
            stream.feed_data(b"hello" + bytes(tail_bytes))
            stream.feed_eof()
            headers = api.CIMultiDictProxy(api.CIMultiDict([(api.hdrs.CONTENT_LENGTH, "5")]))
            part = api.BodyPartReader(b"--b", headers, stream)
            try:
                await part.read_chunk(5)
                return True
            except ValueError:
                return False
        if kind == "field_name":
            boundary = b"b11"
            cd = 'form-data; name="ok"' if has_name else "form-data"
            body = (
                b"--"
                + boundary
                + b"\r\n"
                + f"Content-Disposition: {cd}\r\n\r\nval\r\n--".encode("ascii")
                + boundary
                + b"--\r\n"
            )
            stream = api.StreamReader(proto, limit=4096, loop=loop)
            stream.feed_data(body)
            stream.feed_eof()
            headers = api.CIMultiDictProxy(
                api.CIMultiDict(
                    [(api.hdrs.CONTENT_TYPE, f"multipart/form-data; boundary={boundary.decode()}")]
                )
            )
            raw_headers = tuple((k.encode("ascii"), v.encode("ascii")) for k, v in headers.items())
            msg = api.RawRequestMessage(
                method="POST",
                path="/f",
                version=api.HttpVersion11,
                headers=headers,
                raw_headers=raw_headers,
                should_close=False,
                compression=None,
                upgrade=False,
                chunked=False,
                url=api.URL("/f"),
            )
            proto_stub = types.SimpleNamespace(
                transport=_OfflineTransport(),
                ssl_context=None,
                peername=("127.0.0.1", 0),
                sockname=("127.0.0.1", 8080),
                max_field_size=8190,
                max_headers=128,
                force_close=lambda: None,
            )
            req = api.BaseRequest(
                msg,
                stream,
                cast(Any, proto_stub),
                cast(Any, types.SimpleNamespace()),
                cast(Any, None),
                loop,
            )
            try:
                await req.post()
                return True
            except ValueError:
                return False
        stream = api.StreamReader(proto, limit=4096, loop=loop)
        stream.feed_eof()
        headers = api.CIMultiDictProxy(api.CIMultiDict())
        part = api.BodyPartReader(b"--b", headers, stream)
        _patch(part, "_prev_chunk", b"")
        _patch(part, "_content_eof", max(0, eof_count - 1))
        try:
            await part._read_chunk_from_stream(64)
            return True
        except ValueError:
            return False

    return asyncio.run(_inner())


def _run_h11_child_py_o(vectors: list[dict[str, Any]]) -> dict[str, bool]:
    """Run all `debug_mode == False` H11 checks inside a clean `python -O` child subprocess."""
    child_script = REPO_ROOT / "scripts" / "run_h11_py_o_child.py"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(EXPECTED_SRC)
    env["AIOHTTP_CODECERT_EXPECTED_SRC"] = str(EXPECTED_SRC)
    env["AIOHTTP_NO_EXTENSIONS"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    proc = subprocess.run(
        [
            sys.executable,
            "-O",
            "-B",
            str(child_script),
            "--mode",
            "parity",
            "--vectors-json",
            json.dumps(vectors),
        ],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return cast(dict[str, bool], json.loads(proc.stdout.strip()))


def _build_pickle_payload_for_globals(globals_list: list[list[str]]) -> bytes:
    """Build a safe legacy pickle payload referencing the exact `(module, name)` pairs."""
    pairs = {(m, n) for m, n in globals_list}
    if ("builtins", "chr") in pairs:

        class _BenignChr:
            def __reduce__(self) -> tuple[Any, tuple[int]]:
                return (chr, (65,))

        return pickle.dumps(_BenignChr(), protocol=4)
    if ("collections", "OrderedDict") in pairs:
        return pickle.dumps(collections.OrderedDict([("k", "v")]), protocol=4)
    if ("datetime", "datetime") in pairs:
        return pickle.dumps(datetime.datetime(2026, 1, 1), protocol=4)
    if ("pathlib", "Path") in pairs:
        return pickle.dumps(pathlib.Path("cookies.dat"), protocol=4)
    if ("functools", "partial") in pairs:
        return pickle.dumps(functools.partial(dict, a=1), protocol=4)
    if ("operator", "attrgetter") in pairs:
        return pickle.dumps(operator.attrgetter("value"), protocol=4)

    if ("http.cookies", "SimpleCookie") in pairs and ("collections", "defaultdict") in pairs:
        jar_map: collections.defaultdict[tuple[str, str], SimpleCookie] = collections.defaultdict(
            SimpleCookie
        )
        sc = SimpleCookie()
        sc["sid"] = "tok"
        jar_map[("example.test", "/")] = sc
        return pickle.dumps(jar_map, protocol=4)
    if ("http.cookies", "SimpleCookie") in pairs and ("http.cookies", "Morsel") in pairs:
        m: Morsel[str] = Morsel()
        m.set("sid", "tok", "tok")
        sc = SimpleCookie()
        sc["sid"] = "tok"
        return pickle.dumps((sc, m), protocol=4)
    if ("http.cookies", "SimpleCookie") in pairs:
        return pickle.dumps(SimpleCookie(), protocol=4)
    if ("builtins", "set") in pairs or ("builtins", "frozenset") in pairs:
        return pickle.dumps(({"a"}, frozenset(["b"])), protocol=4)
    return pickle.dumps(({"k": ("v",)},), protocol=4)


def _pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    dx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    dy = math.sqrt(sum((y - my) ** 2 for y in ys))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return num / (dx * dy)


def _eval_vector(api: Any, v: dict[str, Any], h11_py_o_map: dict[str, bool]) -> tuple[bool, bool]:
    """Drive live `aiohttp v3.14.5` on vector `v`, returning `(exact_match, observed_accept)`."""
    cve = str(v["cve_id"])
    expected_accept = bool(v["expected_accept"])

    if cve == "H01":

        async def _run_h01() -> tuple[int, bool]:
            loop = asyncio.get_running_loop()
            proto = api.BaseProtocol(loop)
            _patch(proto, "_upgraded", True)
            transport = _OfflineTransport()
            proto.connection_made(cast(Any, transport))
            q = api.WebSocketDataQueue(proto, int(v["limit"]), loop=loop)
            for sz in v["msg_sizes"]:
                msg = api.WSMessage(api.WSMsgType.BINARY, b"x" * int(sz), "")
                q.feed_data(msg, int(sz))
            return q._size, bool(proto._reading_paused)

        charged, paused = asyncio.run(_run_h01())
        exact = (charged == int(v["expected_charged"])) and (paused == bool(v["expected_paused"]))
        return exact, (not paused)

    if cve == "H02":
        op_map = {
            "continuation": api.WSMsgType.CONTINUATION.value,
            "text": api.WSMsgType.TEXT.value,
            "binary": api.WSMsgType.BINARY.value,
            "close": api.WSMsgType.CLOSE.value,
            "ping": api.WSMsgType.PING.value,
            "pong": api.WSMsgType.PONG.value,
        }
        opcode = op_map[str(v["opcode"])]
        max_sz = int(v["max_msg_size"])
        partial_len = int(v["partial_len"])
        decl_len = int(v["declared_len"])
        chunk_len = int(v["first_chunk_len"])

        async def _run_h02() -> tuple[bool, int]:
            loop = asyncio.get_running_loop()
            proto = api.BaseProtocol(loop)
            q = api.WebSocketDataQueue(proto, 65536, loop=loop)
            reader = api.WebSocketReader(q, max_sz, compress=False, decode_text=True)
            if partial_len > 0:
                init_frame = _encode_ws_frame(
                    api.WSMsgType.BINARY.value, b"p" * partial_len, fin=False
                )
                reader.feed_data(init_frame)
            hdr_and_chunk = _encode_ws_frame(
                opcode,
                b"d" * chunk_len,
                fin=True,
                declared_len=decl_len,
            )
            reader.feed_data(hdr_and_chunk)
            exc = q.exception()
            buffered = sum(len(f) for f in reader._payload_fragments)
            if isinstance(exc, api.WebSocketError) and exc.code == api.WSCloseCode.MESSAGE_TOO_BIG:
                return False, buffered
            return True, buffered

        accepted, buffered = asyncio.run(_run_h02())
        exact = (accepted == expected_accept) and (buffered == int(v["expected_buffered"]))
        return exact, accepted

    if cve == "H03":
        comp = bool(v["negotiated_compress"])
        r1, r2, r3 = bool(v["rsv1"]), bool(v["rsv2"]), bool(v["rsv3"])

        async def _run_h03() -> bool:
            loop = asyncio.get_running_loop()
            proto = api.BaseProtocol(loop)
            q = api.WebSocketDataQueue(proto, 65536, loop=loop)
            reader = api.WebSocketReader(q, 4096, compress=comp, decode_text=True)
            payload = _make_raw_deflate_ws_payload(b"ok") if (r1 and comp) else b"ok"
            frame = _encode_ws_frame(
                api.WSMsgType.TEXT.value, payload, fin=True, rsv1=r1, rsv2=r2, rsv3=r3
            )
            reader.feed_data(frame)
            exc = q.exception()
            if isinstance(exc, api.WebSocketError) and exc.code == api.WSCloseCode.PROTOCOL_ERROR:
                return False
            return exc is None

        accepted = asyncio.run(_run_h03())
        return (accepted == expected_accept), accepted

    if cve == "H04":
        max_q = int(v["max_msg_queue_size"])
        n_reqs = int(v["num_requests"])
        upgraded = bool(v["upgraded"])

        async def _run_h04() -> tuple[int, int]:
            loop = asyncio.get_running_loop()
            proto = api.BaseProtocol(loop)
            parser = api.HttpRequestParserPy(
                proto,
                loop,
                2**16,
                max_line_size=8190,
                max_field_size=8190,
                max_headers=128,
                max_msg_queue_size=max_q,
            )
            if upgraded:
                wire = (
                    b"GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
                    + b"0123456789abcdef"
                )
            else:
                wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * n_reqs
            _msgs, _upg, ret_tail = parser.feed_data(wire)
            return len(parser._tail), len(ret_tail)

        pt_len, rt_len = asyncio.run(_run_h04())
        exact = (pt_len == int(v["expected_parser_tail_len"])) and (
            rt_len == int(v["expected_returned_tail_len"])
        )
        return exact, (pt_len == 0)

    if cve == "H05":
        buf_sz = int(v["read_bufsize"])
        chunks = [int(c) for c in v["chunk_sizes"]]

        async def _run_h05() -> tuple[int, bool]:
            loop = asyncio.get_running_loop()
            handler, _transport = _make_request_handler(api, loop, read_bufsize=buf_sz)
            _patch(handler, "_upgraded", True)
            _patch(handler, "_payload_parser", None)
            for sz in chunks:
                handler.data_received(b"u" * sz)
            return len(handler._message_tail), bool(handler._buffer_paused)

        t_len, paused = asyncio.run(_run_h05())
        exact = (t_len == int(v["expected_tail_len"])) and (paused == bool(v["expected_paused"]))
        return exact, (not paused)

    if cve == "H06":
        max_q = int(v["max_msg_queue_size"])
        n_pipe = int(v["num_pipelined"])

        async def _run_h06() -> tuple[int, bool]:
            loop = asyncio.get_running_loop()
            handler, _transport = _make_request_handler(
                api, loop, read_bufsize=65536, max_queue=max_q
            )
            wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * n_pipe
            handler.data_received(wire)
            return len(handler._messages), bool(handler._buffer_paused)

        in_flight, paused = asyncio.run(_run_h06())
        exact = (in_flight == int(v["expected_in_flight"])) and (
            paused == bool(v["expected_paused"])
        )
        return exact, (not paused)

    if cve == "H07":
        enc = str(v["encoding"])
        max_dec = int(v["max_decompress_size"])
        low_w = int(v["low_water"])
        avail = int(v["expanded_avail"])

        async def _run_h07() -> tuple[int, bool, bool]:
            loop = asyncio.get_running_loop()
            proto = api.BaseProtocol(loop)
            _patch(proto, "_upgraded", True)
            out = api.StreamReader(proto, limit=low_w, loop=loop)
            buf = api.DeflateBuffer(out, enc, max_decompress_size=max_dec)
            wbits = 16 + zlib.MAX_WBITS if enc == "gzip" else zlib.MAX_WBITS
            comp = zlib.compressobj(wbits=wbits)
            compressed = comp.compress(b"A" * avail) + comp.flush()
            more1 = buf.feed_data(compressed, len(compressed))
            emitted1 = out.total_bytes
            buf.feed_data(b"", 0)
            has_remaining = out.total_bytes > emitted1
            return emitted1, bool(more1), has_remaining

        emitted1, more1, has_remaining = asyncio.run(_run_h07())
        expected_rem = bool(v["expected_data_available"])
        exact = (
            (emitted1 == int(v["expected_emitted"]))
            and (has_remaining == expected_rem)
            and ((not has_remaining) or more1)
        )
        return exact, (not has_remaining)

    if cve == "H08":
        raw = bytes(int(b) for b in v["raw_bytes"])
        sz = int(v["size"])
        at_end = bool(v["at_end"])

        async def _run_h08() -> tuple[list[int], list[int]]:
            loop = asyncio.get_running_loop()
            proto = api.BaseProtocol(loop)
            stream = api.StreamReader(proto, limit=4096, loop=loop)
            headers = api.CIMultiDictProxy(
                api.CIMultiDict([(api.hdrs.CONTENT_TRANSFER_ENCODING, "base64")])
            )
            part = api.BodyPartReader(b"--b", headers, stream)
            _patch(part, "_at_eof", at_end)
            out = part._align_base64_chunk(raw, sz)
            return list(out), list(part._b64_carry)

        out_bs, carry_bs = asyncio.run(_run_h08())
        exact = (out_bs == list(v["expected_out_bytes"])) and (
            carry_bs == list(v["expected_carry_bytes"])
        )
        return exact, (len(carry_bs) == 0)

    if cve == "H09":
        init_c = int(v["initial_chunks"])
        ref_c = int(v["refill_chunks"])

        async def _run_h09() -> tuple[int, int]:
            loop = asyncio.get_running_loop()
            refilled = False

            class _ReentrantProto(api.BaseProtocol):
                def resume_reading(self, resume_parser: bool = True) -> None:
                    nonlocal refilled
                    if not refilled and ref_c > 0:
                        refilled = True
                        for _ in range(ref_c):
                            stream.feed_data(b"R" * 16)

            proto = _ReentrantProto(loop)
            stream = api.StreamReader(proto, limit=1024, loop=loop, timer=api.TimerNoop())
            for _ in range(init_c):
                stream.feed_data(b"I" * 16)
            drained = stream._read_nowait(-1)
            return len(drained) // 16, len(stream._buffer)

        drained_c, rem_c = asyncio.run(_run_h09())
        exact = (drained_c == int(v["expected_drained_chunks"])) and (
            rem_c == int(v["expected_remaining_chunks"])
        )
        return exact, (rem_c == 0)

    if cve == "H10":
        max_sz = int(v["max_size"])
        field_chunks = [[int(x) for x in grp] for grp in v["field_chunks"]]
        accepted = asyncio.run(_run_multipart_post(api, max_sz, field_chunks))
        return (accepted == expected_accept), accepted

    if cve == "H11":
        if bool(v["debug_mode"]):
            accepted = _run_h11_check_in_process(
                api,
                str(v["check_kind"]),
                [int(x) for x in v["tail_bytes"]],
                bool(v["has_name"]),
                int(v["eof_count"]),
            )
        else:
            accepted = h11_py_o_map[str(v["vector_id"])]
        return (accepted == expected_accept), accepted

    if cve == "H12":
        raw_pkl = _build_pickle_payload_for_globals(v["globals"])
        try:
            api.RestrictedCookieUnpickler(io.BytesIO(raw_pkl)).load()
            accepted = True
        except pickle.UnpicklingError:
            accepted = False

        if not expected_accept:

            async def _load_in_jar() -> bool:
                loop = asyncio.get_running_loop()
                with tempfile.TemporaryDirectory(prefix="aiohttp_h12_") as td:
                    p = Path(td) / "cookie.pkl"
                    p.write_bytes(raw_pkl)
                    jar = api.CookieJar(loop=loop)
                    try:
                        jar.load(p)
                        return True
                    except pickle.UnpicklingError:
                        return False

            accepted = asyncio.run(_load_in_jar())
        return (accepted == expected_accept), accepted

    raise ValueError(f"Unknown advisory vector category: {cve}")


def run_all_golden_vectors() -> dict[str, Any]:
    api = _load_aiohttp()
    gv_path = REPO_ROOT / "artifacts" / "golden_vectors.json"
    data = json.loads(gv_path.read_text(encoding="utf-8"))
    vectors: list[dict[str, Any]] = list(data["vectors"])
    total = int(data["total_vectors"])
    assert len(vectors) == total and total >= 144

    h11_py_o_vecs = [v for v in vectors if v["cve_id"] == "H11" and not bool(v["debug_mode"])]
    h11_py_o_map = _run_h11_child_py_o(h11_py_o_vecs)

    lean_vec: list[float] = []
    py_vec: list[float] = []
    exact_matches = 0
    mismatches: list[str] = []
    pillar_stats: dict[str, list[int]] = {
        "I_WebSocket": [0, 0],
        "II_HttpParser": [0, 0],
        "III_DecompBody": [0, 0],
        "IV_FormCookie": [0, 0],
    }
    pillar_map = {
        "H01": "I_WebSocket",
        "H02": "I_WebSocket",
        "H03": "I_WebSocket",
        "H04": "II_HttpParser",
        "H05": "II_HttpParser",
        "H06": "II_HttpParser",
        "H07": "III_DecompBody",
        "H08": "III_DecompBody",
        "H09": "III_DecompBody",
        "H10": "IV_FormCookie",
        "H11": "IV_FormCookie",
        "H12": "IV_FormCookie",
    }

    for v in vectors:
        exact, observed = _eval_vector(api, v, h11_py_o_map)
        lean_vec.append(1.0 if bool(v["expected_accept"]) else 0.0)
        py_vec.append(1.0 if observed else 0.0)
        pkey = pillar_map[str(v["cve_id"])]
        pillar_stats[pkey][1] += 1
        if exact:
            exact_matches += 1
            pillar_stats[pkey][0] += 1
        else:
            mismatches.append(
                f"{v['vector_id']} ({v['cve_id']}): expected_accept={v['expected_accept']}, observed={observed}"
            )

    corr = round(_pearson(lean_vec, py_vec), 6)
    ratio_ok = (100 * exact_matches >= 85 * total) and (corr >= 0.85)
    u_curve_diverged = any(100 * ok < 85 * tot for ok, tot in pillar_stats.values())

    return {
        "checked_vectors": len(vectors),
        "total_vectors": total,
        "exact_matches": exact_matches,
        "pearson_r": corr,
        "zlib_version": zlib.ZLIB_VERSION,
        "aiohttp_version": api.aiohttp.__version__,
        "ratio_floor_ok": ratio_ok,
        "u_curve_diverged": u_curve_diverged,
        "pillar_agreement": {k: f"{ok}/{tot}" for k, (ok, tot) in pillar_stats.items()},
        "mismatches": mismatches,
    }


def test_live_144_golden_vectors_parity() -> None:
    res = run_all_golden_vectors()
    assert res["checked_vectors"] == res["total_vectors"] == 144
    assert res["mismatches"] == [], f"Parity mismatches: {res['mismatches']}"
    assert res["exact_matches"] == 144
    assert res["ratio_floor_ok"] is True
    assert res["u_curve_diverged"] is False
    assert res["pearson_r"] >= 0.85 and res["pearson_r"] == 1.0


def test_windows_zlib_ng_live_version() -> None:
    assert_origin_locked()
    if sys.platform == "win32":
        assert zlib.ZLIB_VERSION == "1.3.1.zlib-ng", f"Unexpected Windows zlib: {zlib.ZLIB_VERSION}"


if __name__ == "__main__":
    summary = run_all_golden_vectors()
    print(json.dumps(summary, indent=2))
    if summary["mismatches"] or not summary["ratio_floor_ok"] or summary["u_curve_diverged"]:
        raise SystemExit(1)
