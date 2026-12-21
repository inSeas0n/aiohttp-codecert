# H06: `CVE-2026-54273` (`GHSA-4fvr-rgm6-gqmc`)

- **Upstream fix commit:** `dfdfa9d5aad5d21f91c79fb2ceeba0f8046cb6cf`
- **Reverse patch:** `patches/H06_http_pipeline_queue_bound.diff` (`sha256:99aee6ae550e3d4efe1aa86912b6baca421e5ca301e4222a83ea4035f7c47e84`)
- **Witness token:** `WITNESS_H06_PIPELINE_QUEUE_UNBOUNDED`
- **Disproof theorem:** `AiohttpCodeCert.BugInjection.Historical.H06.h06_buggy_allows_unbounded_pipeline_queue`
