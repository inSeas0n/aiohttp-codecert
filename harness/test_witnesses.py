#!/usr/bin/env python3
"""Layer 1B: 12/12 Live CVE-Reintroduction Witness Suite (`harness/test_witnesses.py`).

Passes 12/12 cleanly on unmodified `aio-libs/aiohttp v3.14.5` (`AIOHTTP_NO_EXTENSIONS=1`,
origin-locked strictly inside `AIOHTTP_CODECERT_EXPECTED_SRC`). When any reverse patch
`patches/H{01..12}_*.diff` is applied inside a disposable `TemporaryDirectory()`, the
corresponding witness fails deterministically emitting its canonical `WITNESS_H{01..12}_*` token.
"""

from __future__ import annotations

import asyncio
import base64
import functools
import hashlib
import importlib
import os
import pickle
import struct
import subprocess
import sys
import tempfile
import types
import zlib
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
    from aiohttp import ClientSession, hdrs
    from aiohttp._websocket.models import WSCloseCode, WSMessage, WSMsgType
    from aiohttp._websocket.reader_py import WebSocketDataQueue, WebSocketReader
    from aiohttp.base_protocol import BaseProtocol
    from aiohttp.cookiejar import CookieJar
    from aiohttp.helpers import TimerNoop
    from aiohttp.http_parser import DeflateBuffer, HttpRequestParserPy, RawRequestMessage
    from aiohttp.http_websocket import WS_KEY, WebSocketError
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
        f"Origin lock violation: {actual} is outside {EXPECTED_SRC}"
    )
    assert hp_mod.NO_EXTENSIONS is True
    assert ws_reader_mod.WebSocketReader.__module__ == "aiohttp._websocket.reader_py"

    return types.SimpleNamespace(
        aiohttp=aiohttp,
        ClientSession=ClientSession,
        hdrs=hdrs,
        WSCloseCode=WSCloseCode,
        WSMessage=WSMessage,
        WSMsgType=WSMsgType,
        WebSocketDataQueue=WebSocketDataQueue,
        WebSocketReader=WebSocketReader,
        BaseProtocol=BaseProtocol,
        CookieJar=CookieJar,
        TimerNoop=TimerNoop,
        DeflateBuffer=DeflateBuffer,
        HttpRequestParserPy=HttpRequestParserPy,
        RawRequestMessage=RawRequestMessage,
        WS_KEY=WS_KEY,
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


def _patch(obj: Any, attr: str, value: Any) -> None:
    setattr(obj, attr, value)


class _StubTransport:
    def __init__(self) -> None:
        self.paused = False
        self.closed = False
        self.pause_calls = 0

    def pause_reading(self) -> None:
        self.paused = True
        self.pause_calls += 1

    def resume_reading(self) -> None:
        self.paused = False

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    def write(self, _data: bytes) -> None:
        return None

    def get_extra_info(self, _name: str, default: Any = None) -> Any:
        return default


def _ws_frame(
    opcode: int,
    payload: bytes,
    *,
    fin: bool = True,
    rsv1: bool = False,
    declared_len: int | None = None,
) -> bytes:
    b0 = (0x80 if fin else 0) | (0x40 if rsv1 else 0) | (opcode & 0x0F)
    length = len(payload) if declared_len is None else declared_len
    if length < 126:
        hdr = bytes([b0, length])
    elif length < 65536:
        hdr = bytes([b0, 126]) + struct.pack("!H", length)
    else:
        hdr = bytes([b0, 127]) + struct.pack("!Q", length)
    return hdr + payload


def _make_handler(
    api: Any,
    loop: asyncio.AbstractEventLoop,
    read_bufsize: int = 256,
    max_queue: int = 4,
) -> tuple[Any, _StubTransport]:
    async def _noop(_req: Any) -> Any:
        return None

    mgr = types.SimpleNamespace(
        request_handler=_noop,
        request_factory=lambda *args, **kwargs: None,
        connection_made=lambda _h, _t: None,
        connection_lost=lambda _h, _e: None,
        requests_count=0,
    )
    handler = api.RequestHandler(
        cast(Any, mgr), loop=loop, read_bufsize=read_bufsize, access_log=cast(Any, None)
    )
    transport = _StubTransport()
    handler.connection_made(cast(Any, transport))
    if handler._task_handler is not None:
        handler._task_handler.cancel()
    _patch(handler, "_max_msg_queue_size", max_queue)
    _patch(handler, "_msg_queue_resume_size", max(1, max_queue // 2))
    assert handler._parser is not None
    _patch(handler._parser, "_max_msg_queue_size", max_queue)
    return handler, transport


def test_h01_ws_queue_overhead() -> None:
    """H01 (CVE-2026-128132): 5 zero-byte WS frames must charge 640 B > 512 B limit and pause reading."""
    api = _load_aiohttp()

    async def _run() -> tuple[int, bool]:
        loop = asyncio.get_running_loop()
        proto = api.BaseProtocol(loop)
        _patch(proto, "_upgraded", True)
        transport = _StubTransport()
        proto.connection_made(cast(Any, transport))
        q = api.WebSocketDataQueue(proto, 256, loop=loop)
        for _ in range(5):
            q.feed_data(api.WSMessage(api.WSMsgType.BINARY, b"", ""), 0)
        return q._size, bool(proto._reading_paused)

    charged, paused = asyncio.run(_run())
    if charged != 640 or not paused:
        raise AssertionError(
            f"WITNESS_H01_WS_QUEUE_OVERHEAD_BYPASS: charged={charged}, paused={paused}"
        )


def test_h02_ws_header_oversize() -> None:
    """H02 (CVE-2026-54274): Incomplete WS data frame declaring len >= max_msg_size must reject at header."""
    api = _load_aiohttp()

    async def _run() -> tuple[BaseException | None, int]:
        loop = asyncio.get_running_loop()
        proto = api.BaseProtocol(loop)
        q = api.WebSocketDataQueue(proto, 65536, loop=loop)
        reader = api.WebSocketReader(q, 256, compress=False, decode_text=True)
        wire = _ws_frame(api.WSMsgType.BINARY.value, b"A" * 16, fin=True, declared_len=512)
        reader.feed_data(wire)
        return q.exception(), sum(len(f) for f in reader._payload_fragments)

    exc, buffered = asyncio.run(_run())
    if (
        not (isinstance(exc, api.WebSocketError) and exc.code == api.WSCloseCode.MESSAGE_TOO_BIG)
        or buffered != 0
    ):
        raise AssertionError(
            f"WITNESS_H02_WS_HEADER_OVERSIZE_BUFFERED: exc={exc!r}, buffered={buffered}"
        )


def test_h03_ws_unnegotiated_rsv1() -> None:
    """H03 (CVE-2026-59881): ClientSession._ws_connect(compress=0) must reject RSV1=1 frames."""
    api = _load_aiohttp()

    async def _run() -> tuple[bool, BaseException | None]:
        loop = asyncio.get_running_loop()

        class _ClientProto(api.BaseProtocol):
            read_timeout: float | None = None

            def set_parser(self, *_a: Any, **_kw: Any) -> None:
                return None

        proto = _ClientProto(loop)
        _patch(proto, "_upgraded", True)
        transport = _StubTransport()
        proto.connection_made(cast(Any, transport))

        async with api.ClientSession() as session:

            async def _fake_request(
                _method: str,
                _url: Any,
                *,
                headers: Any = None,
                **_kw: Any,
            ) -> Any:
                sec_key = str(headers[api.hdrs.SEC_WEBSOCKET_KEY]).encode("ascii")
                accept = base64.b64encode(hashlib.sha1(sec_key + api.WS_KEY).digest()).decode(
                    "ascii"
                )
                resp_headers = api.CIMultiDictProxy(
                    api.CIMultiDict(
                        [
                            (api.hdrs.UPGRADE, "websocket"),
                            (api.hdrs.CONNECTION, "Upgrade"),
                            (api.hdrs.SEC_WEBSOCKET_ACCEPT, accept),
                        ]
                    )
                )
                conn = types.SimpleNamespace(protocol=proto, transport=transport)
                return types.SimpleNamespace(
                    status=101,
                    headers=resp_headers,
                    request_info=None,
                    history=(),
                    connection=conn,
                    close=lambda: None,
                )

            _patch(session, "_request", _fake_request)
            ws_resp = await session._ws_connect("ws://offline.test/ws", compress=0)
            parser = ws_resp._parser
            assert parser is not None
            comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            raw_def = comp.compress(b"compressed-without-negotiation") + comp.flush(
                zlib.Z_SYNC_FLUSH
            )
            if raw_def.endswith(b"\x00\x00\xff\xff"):
                raw_def = raw_def[:-4]
            rsv1_frame = _ws_frame(api.WSMsgType.TEXT.value, raw_def, fin=True, rsv1=True)
            parser.feed_data(rsv1_frame)
            return bool(parser._compress), ws_resp._reader.exception()

    comp_flag, exc = asyncio.run(_run())
    if comp_flag or not (
        isinstance(exc, api.WebSocketError) and exc.code == api.WSCloseCode.PROTOCOL_ERROR
    ):
        raise AssertionError(
            f"WITNESS_H03_WS_UNNEGOTIATED_RSV1_ACCEPTED: compress={comp_flag}, exc={exc!r}"
        )


def test_h04_http_tail_replay() -> None:
    """H04 (CVE-2026-128130): Queue-full HttpRequestParser.feed_data must clear returned tail (`data = EMPTY`)."""
    api = _load_aiohttp()

    async def _run() -> tuple[bytes, bytes]:
        loop = asyncio.get_running_loop()
        proto = api.BaseProtocol(loop)
        parser = api.HttpRequestParserPy(
            proto,
            loop,
            2**16,
            max_line_size=8190,
            max_field_size=8190,
            max_headers=128,
            max_msg_queue_size=2,
        )
        wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * 5
        _msgs, _upg, returned_tail = parser.feed_data(wire)
        return bytes(parser._tail), bytes(returned_tail)

    parser_tail, returned_tail = asyncio.run(_run())
    if not parser_tail or returned_tail != b"":
        raise AssertionError(
            f"WITNESS_H04_HTTP_TAIL_DUPLICATE_REPLAY: len(parser_tail)={len(parser_tail)}, len(returned_tail)={len(returned_tail)}"
        )


def test_h05_upgraded_tail_pause() -> None:
    """H05 (CVE-2026-128129): Upgraded RequestHandler must pause reading once `_message_tail >= _read_bufsize`."""
    api = _load_aiohttp()

    async def _run() -> tuple[int, bool, bool]:
        loop = asyncio.get_running_loop()
        handler, transport = _make_handler(api, loop, read_bufsize=256)
        _patch(handler, "_upgraded", True)
        _patch(handler, "_payload_parser", None)
        handler.data_received(b"Z" * 512)
        return len(handler._message_tail), bool(handler._buffer_paused), bool(transport.paused)

    tail_len, buf_paused, trans_paused = asyncio.run(_run())
    if tail_len != 512 or not buf_paused or not trans_paused:
        raise AssertionError(
            f"WITNESS_H05_UPGRADED_TAIL_UNBOUNDED: tail_len={tail_len}, buf_paused={buf_paused}, trans_paused={trans_paused}"
        )


def test_h06_http_pipeline_queue_bound() -> None:
    """H06 (CVE-2026-54273): Pipelined HTTP/1 requests must stop at `_max_msg_queue_size` and pause."""
    api = _load_aiohttp()

    async def _run() -> tuple[int, bool, bool]:
        loop = asyncio.get_running_loop()
        handler, transport = _make_handler(api, loop, read_bufsize=65536, max_queue=4)
        wire = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n" * 10
        handler.data_received(wire)
        return len(handler._messages), bool(handler._buffer_paused), bool(transport.paused)

    queued, buf_paused, trans_paused = asyncio.run(_run())
    if queued > 4 or not buf_paused or not trans_paused:
        raise AssertionError(
            f"WITNESS_H06_PIPELINE_QUEUE_UNBOUNDED: queued={queued}, buf_paused={buf_paused}, trans_paused={trans_paused}"
        )


def test_h07_deflate_max_length() -> None:
    """H07 (CVE-2025-69223): DeflateBuffer must enforce `max_length` on live CPython 3.14 `1.3.1.zlib-ng`."""
    api = _load_aiohttp()
    if sys.platform == "win32":
        assert zlib.ZLIB_VERSION == "1.3.1.zlib-ng"

    async def _run() -> tuple[int, bool]:
        loop = asyncio.get_running_loop()
        proto = api.BaseProtocol(loop)
        _patch(proto, "_upgraded", True)
        proto.connection_made(cast(Any, _StubTransport()))
        out = api.StreamReader(proto, limit=4096, loop=loop)
        buf = api.DeflateBuffer(out, "gzip", max_decompress_size=4096)
        comp = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
        bomb = comp.compress(b"A" * 262144) + comp.flush()
        more = buf.feed_data(bomb, len(bomb))
        return out.total_bytes, bool(more)

    emitted, more = asyncio.run(_run())
    if emitted > 4096 or not more:
        raise AssertionError(
            f"WITNESS_H07_DEFLATE_UNBOUNDED_EXPAND: emitted={emitted}, more={more}, zlib={zlib.ZLIB_VERSION}"
        )


def test_h08_multipart_base64_cap() -> None:
    """H08 (CVE-2026-128127): Base64 BodyPartReader.read_chunk(size=16) must not over-read past `size`."""
    api = _load_aiohttp()

    async def _run() -> bytes:
        loop = asyncio.get_running_loop()
        proto = api.BaseProtocol(loop)
        stream = api.StreamReader(proto, limit=4096, loop=loop)
        body = b"A" + (b" " * 200) + b"BCD\r\n--b--\r\n"
        stream.feed_data(body)
        stream.feed_eof()
        headers = api.CIMultiDictProxy(
            api.CIMultiDict([(api.hdrs.CONTENT_TRANSFER_ENCODING, "base64")])
        )
        part = api.BodyPartReader(b"--b", headers, stream)
        return await part.read_chunk(16)

    chunk = asyncio.run(_run())
    if len(chunk) > 16:
        raise AssertionError(
            f"WITNESS_H08_MULTIPART_BASE64_OVERREAD: returned {len(chunk)} bytes for size=16"
        )


def test_h09_stream_read_nowait_reentrant() -> None:
    """H09 (CVE-2026-54278): `StreamReader._read_nowait(-1)` must snapshot initial chunk count against re-entry."""
    api = _load_aiohttp()

    async def _run() -> tuple[int, int]:
        loop = asyncio.get_running_loop()
        refilled = False

        class _ReentrantProto(api.BaseProtocol):
            def resume_reading(self, resume_parser: bool = True) -> None:
                nonlocal refilled
                if not refilled:
                    refilled = True
                    for _ in range(5):
                        stream.feed_data(b"R" * 16)

        proto = _ReentrantProto(loop)
        stream = api.StreamReader(proto, limit=1024, loop=loop, timer=api.TimerNoop())
        stream.feed_data(b"I" * 16)
        stream.feed_data(b"I" * 16)
        out = stream._read_nowait(-1)
        return len(out), len(stream._buffer)

    drained_bytes, rem_chunks = asyncio.run(_run())
    if drained_bytes != 32 or rem_chunks != 5:
        raise AssertionError(
            f"WITNESS_H09_STREAM_REENTRANT_DRAIN_OVERFLOW: drained_bytes={drained_bytes}, rem_chunks={rem_chunks}"
        )


def test_h10_multipart_post_max_size() -> None:
    """H10 (CVE-2026-34517 + CVE-2025-69228): `BaseRequest.post()` enforces cumulative `client_max_size`."""
    api = _load_aiohttp()

    async def _run() -> bool:
        loop = asyncio.get_running_loop()
        boundary = b"b10"
        body = (
            b"".join(
                b"--"
                + boundary
                + b"\r\n"
                + f'Content-Disposition: form-data; name="f{i}"\r\n\r\n'.encode("ascii")
                + (b"x" * 200)
                + b"\r\n"
                for i in range(3)
            )
            + b"--"
            + boundary
            + b"--\r\n"
        )
        proto = api.BaseProtocol(loop)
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
            path="/post",
            version=api.HttpVersion11,
            headers=headers,
            raw_headers=raw_headers,
            should_close=False,
            compression=None,
            upgrade=False,
            chunked=False,
            url=api.URL("/post"),
        )
        proto_stub = types.SimpleNamespace(
            transport=_StubTransport(),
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
            client_max_size=512,
        )
        try:
            await req.post()
            return False
        except api.HTTPRequestEntityTooLarge:
            return True

    caught = asyncio.run(_run())
    if not caught:
        raise AssertionError(
            "WITNESS_H10_MULTIPART_POST_MAX_SIZE_BYPASS: 3x200B fields accepted with client_max_size=512"
        )


def test_h11_assert_to_valueerror() -> None:
    """H11 (CVE-2025-69227): Security checks must raise `ValueError` inside a clean `python -O` child."""
    _load_aiohttp()
    child_script = REPO_ROOT / "scripts" / "run_h11_py_o_child.py"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(EXPECTED_SRC)
    env["AIOHTTP_CODECERT_EXPECTED_SRC"] = str(EXPECTED_SRC)
    env["AIOHTTP_NO_EXTENSIONS"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    proc = subprocess.run(
        [sys.executable, "-O", "-B", str(child_script), "--mode", "witness"],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0 or "PY_O_VALUEERROR_OK" not in proc.stdout:
        raise AssertionError(
            f"WITNESS_H11_ASSERT_STRIPPED_UNDER_PY_O: rc={proc.returncode}, out={proc.stdout.strip()!r}, err={proc.stderr.strip()!r}"
        )


def test_h12_cookiejar_unpickler() -> None:
    """H12 (CVE-2026-34993): `CookieJar.load` must reject benign disallowed global `builtins.chr`."""
    api = _load_aiohttp()

    class _BenignChrProbe:
        def __reduce__(self) -> tuple[Any, tuple[int]]:
            return (chr, (65,))

    payload = pickle.dumps(_BenignChrProbe(), protocol=4)

    async def _run() -> None:
        loop = asyncio.get_running_loop()
        with tempfile.TemporaryDirectory(prefix="aiohttp_h12_w_") as td:
            p = Path(td) / "legacy.pkl"
            p.write_bytes(payload)
            jar = api.CookieJar(loop=loop)
            try:
                jar.load(p)
            except pickle.UnpicklingError:
                return
            except Exception as exc:
                raise AssertionError(
                    f"WITNESS_H12_COOKIEJAR_UNRESTRICTED_PICKLE: disallowed global executed ({type(exc).__name__}: {exc})"
                ) from None
            raise AssertionError(
                "WITNESS_H12_COOKIEJAR_UNRESTRICTED_PICKLE: CookieJar.load accepted disallowed pickle"
            )

    asyncio.run(_run())
