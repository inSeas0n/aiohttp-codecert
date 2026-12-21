#!/usr/bin/env python3
"""Clean `python -O` (`__debug__ == False`) Child Subprocess Runner for H11 (CVE-2025-69227).

Invoked strictly with `python -O -B scripts/run_h11_py_o_child.py` so Python strips every
`assert` statement at bytecode compilation, verifying that `aiohttp/multipart.py` and
`aiohttp/web_request.py` raise explicit `ValueError` instead of relying on stripped asserts.
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import json
import os
import sys
import types
from pathlib import Path
from typing import Any, cast

os.environ.setdefault("AIOHTTP_NO_EXTENSIONS", "1")
os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
os.environ.setdefault("PYTHONUTF8", "1")


def _load_aiohttp() -> Any:
    if __debug__:
        raise RuntimeError("Expected python -O (__debug__ == False)")
    expected_src = Path(os.environ["AIOHTTP_CODECERT_EXPECTED_SRC"]).resolve()
    if str(expected_src) not in sys.path:
        sys.path.insert(0, str(expected_src))

    import aiohttp
    from aiohttp import hdrs
    from aiohttp import http_parser as hp_mod
    from aiohttp.base_protocol import BaseProtocol
    from aiohttp.http_parser import RawRequestMessage
    from aiohttp.http_writer import HttpVersion11
    from aiohttp.multipart import BodyPartReader
    from aiohttp.streams import StreamReader
    from aiohttp.web_request import BaseRequest

    multidict_mod = importlib.import_module("multidict")
    yarl_mod = importlib.import_module("yarl")

    actual = Path(aiohttp.__file__).resolve()
    if not actual.is_relative_to(expected_src):
        raise RuntimeError(f"Origin lock violation: {actual}")
    if hp_mod.NO_EXTENSIONS is not True:
        raise RuntimeError(f"Expected NO_EXTENSIONS=True, got {hp_mod.NO_EXTENSIONS!r}")
    return types.SimpleNamespace(
        hdrs=hdrs,
        BaseProtocol=BaseProtocol,
        RawRequestMessage=RawRequestMessage,
        HttpVersion11=HttpVersion11,
        BodyPartReader=BodyPartReader,
        StreamReader=StreamReader,
        BaseRequest=BaseRequest,
        CIMultiDict=multidict_mod.CIMultiDict,
        CIMultiDictProxy=multidict_mod.CIMultiDictProxy,
        URL=yarl_mod.URL,
    )


def _patch(obj: Any, attr: str, value: Any) -> None:
    setattr(obj, attr, value)


def _make_proto_stub() -> Any:
    return types.SimpleNamespace(
        transport=None,
        ssl_context=None,
        peername=("127.0.0.1", 0),
        sockname=("127.0.0.1", 8080),
        max_field_size=8190,
        max_headers=128,
        force_close=lambda: None,
    )


async def _eval_one(api: Any, v: dict[str, Any]) -> bool:
    loop = asyncio.get_running_loop()
    proto = api.BaseProtocol(loop)
    kind = str(v["check_kind"])

    if kind == "eof_crlf":
        stream = api.StreamReader(proto, limit=4096, loop=loop)
        stream.feed_data(b"hello" + bytes(int(b) for b in v["tail_bytes"]))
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
        cd = 'form-data; name="ok"' if bool(v["has_name"]) else "form-data"
        body = (
            b"--"
            + boundary
            + b"\r\nContent-Disposition: "
            + cd.encode("ascii")
            + b"\r\n\r\nval\r\n--"
            + boundary
            + b"--\r\n"
        )
        stream = api.StreamReader(proto, limit=4096, loop=loop)
        stream.feed_data(body)
        stream.feed_eof()
        headers = api.CIMultiDictProxy(
            api.CIMultiDict([(api.hdrs.CONTENT_TYPE, "multipart/form-data; boundary=b11")])
        )
        raw_headers = tuple((k.encode("ascii"), val.encode("ascii")) for k, val in headers.items())
        msg = api.RawRequestMessage(
            "POST",
            "/f",
            api.HttpVersion11,
            headers,
            raw_headers,
            False,
            None,
            False,
            False,
            api.URL("/f"),
        )
        req = api.BaseRequest(
            msg,
            stream,
            _make_proto_stub(),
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
    part = api.BodyPartReader(b"--b", api.CIMultiDictProxy(api.CIMultiDict()), stream)
    _patch(part, "_prev_chunk", b"")
    _patch(part, "_content_eof", max(0, int(v["eof_count"]) - 1))
    try:
        await part._read_chunk_from_stream(64)
        return True
    except ValueError:
        return False


async def _run_witness(api: Any) -> int:
    # 1. Malformed EOF trailing bytes (not CRLF) on BodyPartReader.read_chunk
    ok1 = await _eval_one(api, {"check_kind": "eof_crlf", "tail_bytes": [88, 88, 13, 10]})
    if ok1:
        print("BYPASS_EOF_CRLF")
        return 10
    # 2. Missing multipart field name in BaseRequest.post
    ok2 = await _eval_one(api, {"check_kind": "field_name", "has_name": False})
    if ok2:
        print("BYPASS_MISSING_NAME")
        return 11
    print("PY_O_VALUEERROR_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run H11 python -O verification child")
    parser.add_argument("--mode", required=True, choices=("parity", "witness"))
    parser.add_argument("--vectors-json", default="[]")
    args = parser.parse_args()

    api = _load_aiohttp()
    if args.mode == "witness":
        return asyncio.run(_run_witness(api))

    vecs = cast(list[dict[str, Any]], json.loads(args.vectors_json))

    async def _run_batch() -> dict[str, bool]:
        out: dict[str, bool] = {}
        for v in vecs:
            out[str(v["vector_id"])] = await _eval_one(api, v)
        return out

    result = asyncio.run(_run_batch())
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
