# H09: `CVE-2026-54278` (`GHSA-g3cq-j2xw-wf74`)

- **Upstream fix commit:** `4f7480e474cccc6a8cc2c92ad3f17a31dedf8232`
- **Reverse patch:** `patches/H09_stream_read_nowait_reentrant.diff` (`sha256:f84c2362e17e0cfdbfe02a905368d132ebb5a39e3f0ab93121f4477f07e35210`)
- **Witness token:** `WITNESS_H09_STREAM_REENTRANT_DRAIN_OVERFLOW`
- **Disproof theorem:** `AiohttpCodeCert.BugInjection.Historical.H09.h09_buggy_drains_reentrant_stream_refill`
