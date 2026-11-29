#!/usr/bin/env python3
"""Foundation Profile SPI 验证器：进程外调用 Foundation 公共入口 verifyProjectProfile。

职责：
- 项目根 profile.json 只通过公共入口
  ``verifyProjectProfile({projectRoot, profileRelPath})`` 校验；
- 生产 SPI 运行闭包只来自当前平台包 ``platform-manifest.json`` 所绑定的
  ``foundation/profile-spi/``；环境变量不能替换该 authority；
- 直接单元测试可通过函数参数注入一个完整临时平台根下的闭包；
- 通过 ``conformance_check.foundation_node_runtime()`` 使用受控
  Node 22 入口（绝对路径、无符号链接路径链、版本 >=22.22.2 <23）；
- SPI 缺失、入口为符号链接、Node 失败、非 JSON 输出、非对象结果、
  以及任何非 SPE0000 结果全部失败关闭。

边界：
- ``verifyProfile()`` 只用于 Profile 提供者描述符；项目 Profile
  永远不走该入口，也不把项目文档转换成描述符；
- Audit 不复制 Foundation 的 Schema、摘要算法或自加严规则，
  只做领域编排与失败关闭判定。
"""
from __future__ import annotations

import atexit
import base64
import hashlib
import json
import re
import select
import subprocess
import threading
from pathlib import Path
from typing import Any

import conformance_check as foundation_bridge

SCRIPTS_DIR = Path(__file__).resolve().parent

REQUIRED_FOUNDATION_PACKAGES = (
    "skill-family-contracts",
    "skill-family-harness-node",
    "skill-family-engineering-kit",
)

SPI_ENTRY_RELATIVE = (
    "node_modules/skill-family-engineering-kit/profile-spi/index.mjs"
)
SPI_PROVENANCE_RELATIVE = "foundation-profile-spi-projection.json"
SPI_PROVENANCE_KIND = "skill-family.foundation-profile-spi-projection"
PLATFORM_MANIFEST_RELATIVE = "platform-manifest.json"
FOUNDATION_RUNNER_RELATIVE = "foundation/quickstart-profile/runner.mjs"
PROFILE_SPI_ROOT_RELATIVE = "foundation/profile-spi"
PROFILE_SPI_PROJECTION_PATH = (
    f"{PROFILE_SPI_ROOT_RELATIVE}/{SPI_PROVENANCE_RELATIVE}"
)
PROFILE_SPI_ENTRY_PATH = f"{PROFILE_SPI_ROOT_RELATIVE}/{SPI_ENTRY_RELATIVE}"
FOUNDATION_PROJECTION_PATH = (
    "foundation/quickstart-profile/foundation-projection.json"
)
FOUNDATION_BUNDLE_ROOT = "foundation/quickstart-profile"
FOUNDATION_MECHANISMS_PATH = (
    "foundation/quickstart-profile/mechanisms-cli.mjs"
)
SPI_INVOCATION_TIMEOUT_SECONDS = 60
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class VerificationError(RuntimeError):
    """验证失败，携带稳定错误码。"""
    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail)
        self.code = code


def _reject_symlink(path: Path, code: str) -> None:
    """Map the canonical host's trust-boundary failure into Audit vocabulary."""
    try:
        foundation_bridge._check_path_chain_no_symlinks(path, code)
    except RuntimeError as exc:
        raise VerificationError(code, str(exc)) from exc


def _production_platform_root() -> Path | None:
    """Find only the real platform package that contains this script."""
    for ancestor in SCRIPTS_DIR.parents:
        marker = ancestor / PLATFORM_MANIFEST_RELATIVE
        if marker.is_symlink():
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_MISSING",
                f"平台清单是符号链接: {marker}",
            )
        if marker.is_file():
            return ancestor
    return None


def _injected_platform_root(profile_spi_root: Path) -> Path:
    root = Path(profile_spi_root)
    if not root.is_absolute():
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_MISSING",
            "测试注入的 Profile SPI 闭包必须是绝对路径",
        )
    if root.name != "profile-spi" or root.parent.name != "foundation":
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_MISSING",
            "测试注入必须指向完整平台根下的 foundation/profile-spi",
        )
    return root.parent.parent


def _foundation_mechanism(platform_root: Path, request: dict[str, Any]) -> dict[str, Any]:
    runner = platform_root / FOUNDATION_RUNNER_RELATIVE
    try:
        result = foundation_bridge.call_foundation_mechanism(runner, request)
    except RuntimeError as exc:
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            f"平台 Foundation 机制不可用: {exc}",
        ) from exc
    if not isinstance(result, dict):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "平台 Foundation 机制返回非对象",
        )
    return result


def _strict_read_json(
    platform_root: Path, relative: str, expected_sha256: str | None = None
) -> dict[str, Any]:
    if expected_sha256 is None:
        closure = _foundation_mechanism(platform_root, {
            "operation": "resource-closure",
            "root": str(platform_root),
            "resources": [{"path": relative, "role": "input"}],
        })
        resources = closure.get("resources")
        if not isinstance(resources, list) or len(resources) != 1:
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
                f"Foundation resource-closure 未返回唯一资源: {relative}",
            )
        expected_sha256 = resources[0].get("sha256")
    if not isinstance(expected_sha256, str) or not HEX64.fullmatch(expected_sha256):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            f"authority 摘要无效: {relative}",
        )
    strict = _foundation_mechanism(platform_root, {
        "operation": "read-file-strict",
        "root": str(platform_root),
        "path": relative,
        "encoding": "utf8",
        "expectedSha256": expected_sha256,
    })
    content = strict.get("content")
    if not isinstance(content, str):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            f"authority 不是 UTF-8 文本: {relative}",
        )
    try:
        value = json.loads(content)
    except json.JSONDecodeError as exc:
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            f"authority 不是合法 JSON: {relative}",
        ) from exc
    if not isinstance(value, dict):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            f"authority 不是 JSON 对象: {relative}",
        )
    return value


def _validate_profile_spi_authority(platform_root: Path, root: Path) -> dict[str, tuple[int, int]]:
    manifest = _strict_read_json(platform_root, PLATFORM_MANIFEST_RELATIVE)
    foundation_projection = manifest.get("foundationProjection")
    profile_spi = (
        foundation_projection.get("profileSpi")
        if isinstance(foundation_projection, dict)
        else None
    )
    files = manifest.get("files")
    if (
        not isinstance(foundation_projection, dict)
        or not isinstance(profile_spi, dict)
        or not isinstance(files, list)
        or profile_spi.get("path") != PROFILE_SPI_PROJECTION_PATH
        or profile_spi.get("entry") != PROFILE_SPI_ENTRY_PATH
        or PROFILE_SPI_PROJECTION_PATH not in files
        or PROFILE_SPI_ENTRY_PATH not in files
        or root != platform_root / PROFILE_SPI_ROOT_RELATIVE
    ):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "platform-manifest 未精确绑定 Profile SPI 路径",
        )
    bundle_expected = _validate_foundation_bundle_authority(
        platform_root, foundation_projection, files
    )
    projection_digest = profile_spi.get("projectionSha256")
    provenance = _strict_read_json(
        platform_root, PROFILE_SPI_PROJECTION_PATH, projection_digest
    )
    source = provenance.get("source")
    packages = provenance.get("packages")
    profile = provenance.get("profile")
    declared_source = foundation_projection.get("source")
    declared_profile = foundation_projection.get("profile")
    receipt_sha256 = profile_spi.get("receiptSha256")
    if (
        provenance.get("kind") != SPI_PROVENANCE_KIND
        or provenance.get("schemaVersion") != 1
        or provenance.get("entry") != SPI_ENTRY_RELATIVE
        or provenance.get("closureSha256") != profile_spi.get("closureSha256")
        or not isinstance(source, dict)
        or {
            "repository": source.get("repository"),
            "baseCommit": source.get("baseCommit"),
        }
        != declared_source
        or not isinstance(profile, dict)
        or not isinstance(declared_profile, dict)
        or {"id": profile.get("id"), "version": profile.get("version")}
        != {"id": declared_profile.get("id"), "version": declared_profile.get("version")}
        or not isinstance(receipt_sha256, str)
        or not HEX64.fullmatch(receipt_sha256)
        or source.get("receiptSha256") != receipt_sha256
        or not _foundation_package_records_well_formed(packages)
    ):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Profile SPI provenance 与平台 Foundation authority 不匹配",
        )
    records = provenance.get("files")
    if (
        not isinstance(records, list)
        or provenance.get("fileCount") != len(records)
        or not records
    ):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Profile SPI 闭包文件清单无效",
        )
    expected: dict[str, str] = {}
    for record in records:
        relative = record.get("path") if isinstance(record, dict) else None
        digest = record.get("sha256") if isinstance(record, dict) else None
        if (
            not isinstance(relative, str)
            or not isinstance(digest, str)
            or not HEX64.fullmatch(digest)
            or relative in expected
            or f"{PROFILE_SPI_ROOT_RELATIVE}/{relative}" not in files
        ):
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
                "Profile SPI 闭包文件记录无效",
            )
        expected[relative] = digest
    if SPI_ENTRY_RELATIVE not in expected:
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Profile SPI 入口未被闭包摘要覆盖",
        )
    observed = _foundation_mechanism(platform_root, {
        "operation": "resource-closure",
        "root": str(root),
        "resources": [
            {"path": relative, "role": "input"}
            for relative in expected
        ],
    }).get("resources")
    if (
        not isinstance(observed, list)
        or {item.get("path"): item.get("sha256") for item in observed}
        != expected
    ):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Profile SPI 闭包真实文件摘要漂移",
        )
    digest_result = _foundation_mechanism(platform_root, {
        "operation": "digest-document",
        "document": records,
    })
    if digest_result.get("digest") != provenance.get("closureSha256"):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Profile SPI 闭包清单摘要漂移",
        )
    _validate_closure_package_identity(platform_root, packages, expected)
    snapshot: dict[str, tuple[int, int]] = {}
    tracked_paths = [
        platform_root / PLATFORM_MANIFEST_RELATIVE,
        platform_root / PROFILE_SPI_PROJECTION_PATH,
        platform_root / FOUNDATION_PROJECTION_PATH,
        *(root / relative for relative in expected),
        *(platform_root / FOUNDATION_BUNDLE_ROOT / relative for relative in bundle_expected),
    ]
    for tracked in tracked_paths:
        snapshot[str(tracked.resolve())] = foundation_bridge._bundle_snapshot_note(tracked)
    return snapshot


def _foundation_package_records_well_formed(packages: object) -> bool:
    """Require the complete package set, unique names, field types, and digest shape.

    Version equality is not decided here. The same verified closure's
    package.json is the identity source.
    """
    if not isinstance(packages, list):
        return False
    names = [item.get("name") for item in packages if isinstance(item, dict)]
    if names != sorted(REQUIRED_FOUNDATION_PACKAGES):
        return False
    for item in packages:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not isinstance(item.get("version"), str)
            or not isinstance(item.get("sha256"), str)
            or not HEX64.fullmatch(item["sha256"])
        ):
            return False
    return True


def _validate_closure_package_identity(
    platform_root: Path,
    packages: list[dict[str, Any]],
    closure_files: dict[str, str],
) -> None:
    """Match each declared package to node_modules/<name>/package.json.

    The read uses the existing strict-read entry and that member's closure
    digest. A missing record, digest drift, or name/version mismatch fails
    closed. This does not consult foundation-pin.json, environment variables,
    or a caller-supplied version.
    """
    for item in packages:
        name = item["name"]
        relative = f"node_modules/{name}/package.json"
        digest = closure_files.get(relative)
        if not isinstance(digest, str):
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
                f"闭包缺少包身份文件: {relative}",
            )
        document = _strict_read_json(
            platform_root,
            f"{PROFILE_SPI_ROOT_RELATIVE}/{relative}",
            digest,
        )
        if document.get("name") != name or document.get("version") != item["version"]:
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
                "闭包内 package.json 身份与声明不一致: " + name,
            )


def _validate_foundation_bundle_authority(
    platform_root: Path,
    foundation_projection: dict[str, Any],
    manifest_files: list[Any],
) -> dict[str, str]:
    """Bind the manifest's Foundation identity to the real managed Bundle."""
    if not all(isinstance(item, str) for item in manifest_files):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "platform-manifest files 必须是路径字符串",
        )
    manifest_file_set = set(manifest_files)
    required = {
        FOUNDATION_PROJECTION_PATH,
        FOUNDATION_RUNNER_RELATIVE,
        FOUNDATION_MECHANISMS_PATH,
    }
    if (
        foundation_projection.get("path") != FOUNDATION_PROJECTION_PATH
        or not required.issubset(manifest_file_set)
    ):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "platform-manifest 未绑定固定 Foundation Bundle 入口",
        )
    provenance = _strict_read_json(platform_root, FOUNDATION_PROJECTION_PATH)
    payload = provenance.get("payload")
    records = payload.get("files") if isinstance(payload, dict) else None
    declared_profile = foundation_projection.get("profile")
    declared_source = foundation_projection.get("source")
    if (
        provenance.get("kind") != "skill-family.foundation-projection"
        or provenance.get("schemaVersion") != 1
        or not isinstance(payload, dict)
        or payload.get("digest") != foundation_projection.get("bundleDigest")
        or provenance.get("profile") != declared_profile
        or not isinstance(provenance.get("source"), dict)
        or {
            "repository": provenance["source"].get("repository"),
            "baseCommit": provenance["source"].get("baseCommit"),
        }
        != declared_source
        or not isinstance(records, list)
        or not records
    ):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Foundation projection 与 platform-manifest 身份不匹配",
        )
    expected: dict[str, str] = {}
    for record in records:
        relative = record.get("path") if isinstance(record, dict) else None
        digest = record.get("sha256") if isinstance(record, dict) else None
        platform_relative = (
            f"{FOUNDATION_BUNDLE_ROOT}/{relative}"
            if isinstance(relative, str)
            else None
        )
        if (
            not isinstance(relative, str)
            or not isinstance(digest, str)
            or not HEX64.fullmatch(digest)
            or relative in expected
            or platform_relative not in manifest_file_set
        ):
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
                "Foundation payload 未被 platform-manifest 完整覆盖",
            )
        expected[relative] = digest
    if not {"runner.mjs", "mechanisms-cli.mjs"}.issubset(expected):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Foundation payload 缺少固定执行入口",
        )
    observed = _foundation_mechanism(platform_root, {
        "operation": "resource-closure",
        "root": str(platform_root / FOUNDATION_BUNDLE_ROOT),
        "resources": [
            {"path": relative, "role": "input"}
            for relative in expected
        ],
    }).get("resources")
    if (
        not isinstance(observed, list)
        or {item.get("path"): item.get("sha256") for item in observed}
        != expected
    ):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Foundation Bundle 真实成员摘要漂移",
        )
    digest_result = _foundation_mechanism(platform_root, {
        "operation": "digest-document",
        "document": records,
    })
    if digest_result.get("digest") != foundation_projection.get("bundleDigest"):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_AUTHORITY_INVALID",
            "Foundation Bundle payload 摘要漂移",
        )
    return expected


_SPI_AUTHORITY_CACHE: dict[tuple[str, str], tuple[dict[str, tuple[int, int]], str]] = {}
_CLOSURE_WORKER: dict | None = None
_CLOSURE_WORKER_LOCK = threading.Lock()
_CLOSURE_WORKER_STARTUP_TIMEOUT = 120.0
_CLOSURE_WORKER_REQUEST_TIMEOUT = 120.0

_CLOSURE_WORKER_SOURCE = r"""
import { pathToFileURL } from "node:url";

const entryUri = process.argv[1];
let entryModPromise = null;
let harnessModPromise = null;
let contractsModPromise = null;

const getEntryMod = () => (entryModPromise ??= import(entryUri));
const getHarnessMod = () => (harnessModPromise ??= import("skill-family-harness-node"));
const getContractsMod = () => (contractsModPromise ??= import("skill-family-contracts"));

function stdoutLine(text) {
  return new Promise((resolve, reject) => {
    process.stdout.write(text, (err) => (err ? reject(err) : resolve()));
  });
}

async function handle(req) {
  const { op, argv = [], payload = null } = req;
  if (op === "verify_project_profile") {
    const { verifyProjectProfile } = await getEntryMod();
    return await verifyProjectProfile({ projectRoot: argv[0], profileRelPath: argv[1] });
  }
  if (op === "verify_profile") {
    const { verifyProfile } = await getEntryMod();
    return await verifyProfile({ profileRoot: argv[0], descriptorRelPath: argv[1] });
  }
  if (op === "estimate_tokens") {
    const { estimateTokens } = await getHarnessMod();
    return estimateTokens(payload);
  }
  if (op === "contracts_authority") {
    const { loadRegistry, MANDATORY_RULES, CHECK_TYPES, CONTRACTS_VERSION } = await getContractsMod();
    const registry = loadRegistry();
    return {
      contractsVersion: CONTRACTS_VERSION,
      schemas: registry.schemas.map((entry) => ({
        object: entry.object,
        $id: entry.$id,
        file: entry.file,
      })),
      protocols: registry.protocols,
      mandatoryRuleIds: MANDATORY_RULES.map((rule) => rule.ruleId),
      checkTypes: CHECK_TYPES,
    };
  }
  if (op === "check_contracts_operation") {
    const { checkOperation } = await getContractsMod();
    return checkOperation(argv[0], JSON.parse(payload));
  }
  if (op === "describe_audit_surface") {
    const { describeAuditSurface, digestAuditSurface } = await getContractsMod();
    const surface = describeAuditSurface();
    return {
      kind: surface.kind,
      schemaVersion: surface.schemaVersion,
      contractsVersion: surface.contractsVersion,
      auditSurfaceVersion: surface.auditSurfaceVersion,
      contractObjects: surface.contractObjects,
      mandatoryRuleIds: surface.mandatoryRuleIds,
      checkTypes: surface.checkTypes,
      surfaceDigest: digestAuditSurface(surface),
    };
  }
  if (op === "describe_baseline_pin") {
    const { describeBaselinePin } = await getContractsMod();
    const frozenAt = argv[0];
    const note = argv[1];
    const supersedes = argv[2] === "__audit_none__" ? null : argv[2];
    const provenance = argv[3] === "__audit_none__" ? undefined : argv[3];
    return describeBaselinePin({ frozenAt, note, supersedes, provenance });
  }
  if (op === "verify_baseline_pin") {
    const { verifyBaselinePin } = await getContractsMod();
    return verifyBaselinePin(JSON.parse(payload));
  }
  if (op === "collect_unresolved_refs") {
    const { collectUnresolvedRefs } = await getContractsMod();
    return { unresolved: collectUnresolvedRefs(JSON.parse(payload)) };
  }
  if (op === "contracts_version") {
    const { CONTRACTS_VERSION } = await getContractsMod();
    return { version: CONTRACTS_VERSION };
  }
  throw new Error(`UNKNOWN_CLOSURE_OP:${op}`);
}

await stdoutLine(JSON.stringify({ ready: true }) + "\n");
let buffer = Buffer.alloc(0);
for await (const chunk of process.stdin) {
  buffer = Buffer.concat([buffer, Buffer.from(chunk)]);
  let nl;
  while ((nl = buffer.indexOf(10)) !== -1) {
    const frame = buffer.subarray(0, nl);
    buffer = buffer.subarray(nl + 1);
    try {
      const req = JSON.parse(Buffer.from(frame.toString("utf8"), "base64").toString("utf8"));
      const result = await handle(req);
      await stdoutLine(JSON.stringify({ ok: true, result }) + "\n");
    } catch (err) {
      await stdoutLine(JSON.stringify({
        ok: false,
        error: err instanceof Error ? err.stack || err.message : String(err),
      }) + "\n");
    }
  }
}
process.exit(0);
"""


def _snapshot_digest(snapshot: dict[str, tuple[int, int]]) -> str:
    return hashlib.sha256(
        json.dumps(sorted(snapshot.items()), separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _read_closure_worker_line(proc, timeout: float) -> bytes | None:
    if timeout is not None:
        ready, _, _ = select.select([proc.stdout], [], [], timeout)
        if not ready:
            raise TimeoutError(f"Profile SPI closure worker did not respond within {timeout:.0f}s")
    return proc.stdout.readline()


def _terminate_closure_proc(proc) -> None:
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _close_closure_pipes(proc) -> None:
    for stream in ("stdin", "stdout", "stderr"):
        try:
            getattr(proc, stream).close()
        except Exception:
            pass


def _shutdown_closure_worker() -> None:
    global _CLOSURE_WORKER
    try:
        _CLOSURE_WORKER_LOCK.acquire(timeout=10)
    except Exception:
        return
    try:
        current = _CLOSURE_WORKER
        _CLOSURE_WORKER = None
        if current is not None:
            _terminate_closure_proc(current["proc"])
            _close_closure_pipes(current["proc"])
    finally:
        _CLOSURE_WORKER_LOCK.release()


atexit.register(_shutdown_closure_worker)


def _closure_signature(closure_root: Path) -> str:
    resolved_root = str(closure_root.resolve())
    for (plat_key, root_key), (snapshot, sig) in _SPI_AUTHORITY_CACHE.items():
        if root_key == resolved_root and foundation_bridge._bundle_snapshot_matches(snapshot):
            return f"{plat_key}:{sig}"
    return f"uncached:{resolved_root}"


def _run_closure_worker_op(
    node_path: Path,
    closure_root: Path,
    entry: Path,
    op: str,
    argv: list[str],
    payload: str | None = None,
) -> dict[str, Any]:
    global _CLOSURE_WORKER
    resolved_closure = closure_root.resolve()
    resolved_entry = entry.resolve()
    closure_sig = _closure_signature(closure_root)
    with _CLOSURE_WORKER_LOCK:
        current = _CLOSURE_WORKER
        if current is not None and (
            current["node_path"] != node_path
            or current["closure_root"] != resolved_closure
            or current["entry"] != resolved_entry
            or current["closure_sig"] != closure_sig
            or current["proc"].poll() is not None
        ):
            _terminate_closure_proc(current["proc"])
            _close_closure_pipes(current["proc"])
            _CLOSURE_WORKER = None
            current = None
        if current is None:
            proc = subprocess.Popen(
                [
                    str(node_path),
                    "--input-type=module",
                    "-e",
                    _CLOSURE_WORKER_SOURCE,
                    resolved_entry.as_uri(),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(resolved_closure),
            )
            try:
                ready_line = _read_closure_worker_line(proc, _CLOSURE_WORKER_STARTUP_TIMEOUT)
            except TimeoutError as exc:
                _terminate_closure_proc(proc)
                _close_closure_pipes(proc)
                raise VerificationError(
                    "FOUNDATION_PROFILE_SPI_FAILED", f"闭包 Node worker 启动超时: {exc}"
                ) from exc
            if not ready_line:
                _terminate_closure_proc(proc)
                detail = ""
                try:
                    detail = (proc.stderr.read() or b"").decode("utf-8", errors="replace")
                except Exception:
                    pass
                _close_closure_pipes(proc)
                raise VerificationError(
                    "FOUNDATION_PROFILE_SPI_FAILED",
                    detail.strip() or "闭包 Node worker 启动失败",
                )
            try:
                ready = json.loads(ready_line.decode("utf-8", errors="strict")).get("ready")
            except (UnicodeDecodeError, json.JSONDecodeError):
                ready = None
            if ready is not True:
                _terminate_closure_proc(proc)
                _close_closure_pipes(proc)
                raise VerificationError(
                    "FOUNDATION_PROFILE_SPI_FAILED", "闭包 Node worker 握手无效"
                )
            current = {
                "node_path": node_path,
                "closure_root": resolved_closure,
                "entry": resolved_entry,
                "closure_sig": closure_sig,
                "proc": proc,
            }
            _CLOSURE_WORKER = current

        proc = current["proc"]
        req_bytes = json.dumps(
            {"op": op, "argv": argv, "payload": payload}, ensure_ascii=False
        ).encode("utf-8")
        frame = base64.b64encode(req_bytes).decode("ascii") + "\n"
        try:
            assert proc.stdin is not None
            proc.stdin.write(frame.encode("ascii"))
            proc.stdin.flush()
            response_line = _read_closure_worker_line(proc, _CLOSURE_WORKER_REQUEST_TIMEOUT)
        except (BrokenPipeError, OSError, TimeoutError) as exc:
            _terminate_closure_proc(proc)
            _close_closure_pipes(proc)
            _CLOSURE_WORKER = None
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_FAILED", f"闭包 Node 调用失败: {exc}"
            ) from exc
        if not response_line:
            _terminate_closure_proc(proc)
            detail = ""
            try:
                detail = (proc.stderr.read() or b"").decode("utf-8", errors="replace")
            except Exception:
                pass
            _close_closure_pipes(proc)
            _CLOSURE_WORKER = None
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_FAILED",
                f"闭包 Node 进程异常退出: {detail.strip()[:512]}",
            )
        try:
            response = json.loads(response_line.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _terminate_closure_proc(proc)
            _close_closure_pipes(proc)
            _CLOSURE_WORKER = None
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_FAILED", f"闭包输出不是合法 JSON: {exc}"
            ) from exc
        if not isinstance(response, dict) or response.get("ok") is not True:
            detail = str(response.get("error") if isinstance(response, dict) else response)
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_FAILED",
                f"闭包 Node 调用失败: {detail[:512]}",
            )
        value = response.get("result")
        if not isinstance(value, dict):
            raise VerificationError(
                "FOUNDATION_PROFILE_SPI_FAILED", "闭包返回非对象结果"
            )
        return value


_CLOSURE_SCRIPT_OPS: dict[str, str] = {
    (
        "const { verifyProfile } = await import(process.argv[1]); "
        "const r = await verifyProfile({profileRoot: process.argv[2], "
        "descriptorRelPath: process.argv[3]}); "
        "process.stdout.write(JSON.stringify(r));"
    ): "verify_profile",
    (
        "import { estimateTokens } from 'skill-family-harness-node'; "
        "process.stdin.setEncoding('utf8'); "
        "let raw = ''; for await (const chunk of process.stdin) raw += chunk; "
        "process.stdout.write(JSON.stringify(estimateTokens(raw)));"
    ): "estimate_tokens",
    (
        "import { loadRegistry, MANDATORY_RULES, CHECK_TYPES, CONTRACTS_VERSION } "
        "from 'skill-family-contracts'; "
        "const registry = loadRegistry(); "
        "process.stdout.write(JSON.stringify({"
        "contractsVersion: CONTRACTS_VERSION,"
        "schemas: registry.schemas.map((entry) => "
        "({object: entry.object, $id: entry.$id, file: entry.file})),"
        "protocols: registry.protocols,"
        "mandatoryRuleIds: MANDATORY_RULES.map((rule) => rule.ruleId),"
        "checkTypes: CHECK_TYPES,"
        "}));"
    ): "contracts_authority",
    (
        "import { checkOperation } from 'skill-family-contracts'; "
        "let raw = ''; for await (const chunk of process.stdin) raw += chunk; "
        "const params = JSON.parse(raw); "
        "process.stdout.write(JSON.stringify(checkOperation(process.argv[2], params)));"
    ): "check_contracts_operation",
    (
        "import { describeAuditSurface, digestAuditSurface } from "
        "'skill-family-contracts'; "
        "const surface = describeAuditSurface(); "
        "process.stdout.write(JSON.stringify({"
        "kind: surface.kind,"
        "schemaVersion: surface.schemaVersion,"
        "contractsVersion: surface.contractsVersion,"
        "auditSurfaceVersion: surface.auditSurfaceVersion,"
        "contractObjects: surface.contractObjects,"
        "mandatoryRuleIds: surface.mandatoryRuleIds,"
        "checkTypes: surface.checkTypes,"
        "surfaceDigest: digestAuditSurface(surface),"
        "}));"
    ): "describe_audit_surface",
    (
        "import { describeBaselinePin } from 'skill-family-contracts'; "
        "const frozenAt = process.argv[2]; "
        "const note = process.argv[3]; "
        "const supersedes = process.argv[4] === '__audit_none__' "
        "? null : process.argv[4]; "
        "const provenance = process.argv[5] === '__audit_none__' "
        "? undefined : process.argv[5]; "
        "process.stdout.write(JSON.stringify("
        "describeBaselinePin({frozenAt, note, supersedes, provenance})));"
    ): "describe_baseline_pin",
    (
        "import { verifyBaselinePin } from 'skill-family-contracts'; "
        "let raw = ''; for await (const chunk of process.stdin) raw += chunk; "
        "process.stdout.write(JSON.stringify(verifyBaselinePin(JSON.parse(raw))));"
    ): "verify_baseline_pin",
    (
        "import { collectUnresolvedRefs } from 'skill-family-contracts'; "
        "process.stdin.setEncoding('utf8'); "
        "let raw = ''; for await (const chunk of process.stdin) raw += chunk; "
        "process.stdout.write(JSON.stringify({unresolved: "
        "collectUnresolvedRefs(JSON.parse(raw))}));"
    ): "collect_unresolved_refs",
    (
        "import { CONTRACTS_VERSION } from 'skill-family-contracts'; "
        "process.stdout.write(JSON.stringify({version: CONTRACTS_VERSION}));"
    ): "contracts_version",
}


def resolve_profile_spi_entry(
    profile_spi_root: Path | None = None,
) -> tuple[Path, Path]:
    """Return ``(closure_root, entry)`` after full containment validation."""
    platform_root = (
        _injected_platform_root(profile_spi_root)
        if profile_spi_root is not None
        else _production_platform_root()
    )
    if platform_root is None:
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_MISSING",
            "当前脚本不在具有 platform-manifest.json 的平台包内",
        )
    root = platform_root / PROFILE_SPI_ROOT_RELATIVE
    if root.is_symlink() or not root.is_dir():
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_MISSING",
            f"Profile SPI 运行闭包根不存在或为符号链接: {root}",
        )
    _reject_symlink(root, "FOUNDATION_PROFILE_SPI_PATH_SYMLINK")
    entry = root / SPI_ENTRY_RELATIVE
    if entry.is_symlink() or not entry.is_file():
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_MISSING",
            f"Profile SPI 入口缺失或为符号链接: {entry}",
        )
    _reject_symlink(entry, "FOUNDATION_PROFILE_SPI_PATH_SYMLINK")
    cache_key = (str(platform_root.resolve()), str(root.resolve()))
    cached = _SPI_AUTHORITY_CACHE.get(cache_key)
    if cached is not None and foundation_bridge._bundle_snapshot_matches(cached[0]):
        return root, entry
    snapshot = _validate_profile_spi_authority(platform_root, root)
    _SPI_AUTHORITY_CACHE[cache_key] = (snapshot, _snapshot_digest(snapshot))
    return root, entry


def verify_project_profile(
    project_root: Path,
    profile_rel_path: str = "profile.json",
    *,
    profile_spi_root: Path | None = None,
) -> dict[str, Any]:
    """Verify a project-root profile through Foundation Profile SPI v3.

    ``verifyProfile`` is intentionally not used here: it is descriptor-only.
    Every failure mode returns a closed result carrying a stable Audit code;
    the caller decides the domain consequence.
    """
    project_root = Path(project_root).resolve()
    try:
        closure_root, entry = resolve_profile_spi_entry(profile_spi_root)
    except VerificationError as exc:
        return {
            "foundation_profile_complete": False,
            "code": exc.code,
            "blockers": [str(exc)],
        }
    try:
        node_path, node_version = foundation_bridge.foundation_node_runtime()
    except RuntimeError as exc:
        return {
            "foundation_profile_complete": False,
            "code": "FOUNDATION_NODE_UNAVAILABLE",
            "blockers": [str(exc)],
        }
    try:
        result = _run_closure_worker_op(
            node_path,
            closure_root,
            entry,
            "verify_project_profile",
            [str(project_root), profile_rel_path],
        )
    except VerificationError as exc:
        return {
            "foundation_profile_complete": False,
            "code": exc.code,
            "blockers": [str(exc)],
        }
    result["foundation_profile_complete"] = result.get("code") == "SPE0000"
    result["node_version"] = node_version
    result["closure_root"] = str(closure_root)
    if not result["foundation_profile_complete"]:
        result.setdefault("blockers", []).append(
            "Foundation Profile SPI 拒绝项目 Profile: "
            f"code={result.get('code')} reason={result.get('reason', '')}"
        )
    return result


# ---------------------------------------------------------------------------
# 固定公共入口调用支持（P3 第二批 Foundation/MIGRATE 候选函数消费）
#
# 与 verify_project_profile 共用同一闭包解析、同一 Node 22 运行时与失败关闭
# 语义：任何 Foundation 根入口都只能通过这里在已验证 Profile SPI 闭包内执行。
# 所有新函数统一返回关闭字典：成功携带真实 Foundation 输出并追加
# ``authority_ok: True``；基础设施失败返回
# ``{"authority_ok": False, "code": <稳定码>, "blockers": [...]}``。
# 错误码只使用 Foundation 既有稳定码（SPI_RESULT_CODES / FOUNDATION_* /
# SFC20xx / AUD-*），本模块不复制、不新增第二套码表。
# ---------------------------------------------------------------------------


def _invoke_closure_entry(
    script: str,
    argv: list[str],
    *,
    payload: str | None = None,
    profile_spi_root: Path | None = None,
) -> dict[str, Any]:
    """在已验证 Profile SPI 闭包内执行固定 Node 脚本并返回 JSON 对象结果。

    argv 之前总是插入 SPI 入口 URI（脚本用不到时可以忽略）；cwd 固定在闭包
    根，使裸说明符 ``skill-family-harness-node`` / ``skill-family-contracts``
    只解析受管闭包内的真实包。任何失败都以 VerificationError 失败关闭。
    """
    closure_root, entry = resolve_profile_spi_entry(profile_spi_root)
    try:
        node_path, node_version = foundation_bridge.foundation_node_runtime()
    except RuntimeError as exc:
        raise VerificationError(
            "FOUNDATION_NODE_UNAVAILABLE", str(exc)
        ) from exc
    op = _CLOSURE_SCRIPT_OPS.get(script)
    if op is not None:
        value = _run_closure_worker_op(
            node_path, closure_root, entry, op, argv, payload=payload
        )
        value["node_version"] = node_version
        value["closure_root"] = str(closure_root)
        return value
    try:
        completed = subprocess.run(
            [
                str(node_path),
                "--input-type=module",
                "-e",
                script,
                entry.as_uri(),
                *argv,
            ],
            input=payload.encode("utf-8") if payload is not None else None,
            capture_output=True,
            timeout=SPI_INVOCATION_TIMEOUT_SECONDS,
            cwd=str(closure_root),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_FAILED", f"闭包 Node 调用失败: {exc}"
        ) from exc
    stdout = completed.stdout.decode("utf-8", errors="replace")
    stderr = completed.stderr.decode("utf-8", errors="replace")
    if completed.returncode != 0:
        detail = (stderr or stdout).strip()
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_FAILED",
            f"闭包 Node 进程退出码 {completed.returncode}: {detail[:512]}",
        )
    try:
        value = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_FAILED",
            f"闭包输出不是合法 JSON: {stdout[:256]}",
        ) from exc
    if not isinstance(value, dict):
        raise VerificationError(
            "FOUNDATION_PROFILE_SPI_FAILED", "闭包返回非对象结果"
        )
    value["node_version"] = node_version
    value["closure_root"] = str(closure_root)
    return value


def _closed_failure(code: str, detail: str) -> dict[str, Any]:
    return {"authority_ok": False, "code": code, "blockers": [detail]}


def verify_profile(
    profile_root: Path,
    descriptor_rel_path: str = "profile.json",
    *,
    profile_spi_root: Path | None = None,
) -> dict[str, Any]:
    """Provider descriptor 只通过公共 ``verifyProfile`` 入口校验（固定调用）。

    与 verify_project_profile 平行；任何失败模式都返回携带稳定 Foundation
    错误码的关闭结果，调用方决定领域后果。绝不用 verifyProjectProfile 校验
    descriptor，也绝不用文件名猜测载体类型。
    """
    script = (
        "const { verifyProfile } = await import(process.argv[1]); "
        "const r = await verifyProfile({profileRoot: process.argv[2], "
        "descriptorRelPath: process.argv[3]}); "
        "process.stdout.write(JSON.stringify(r));"
    )
    try:
        result = _invoke_closure_entry(
            script,
            [str(Path(profile_root).resolve()), descriptor_rel_path],
            profile_spi_root=profile_spi_root,
        )
    except VerificationError as exc:
        return _closed_failure(exc.code, str(exc))
    result["authority_ok"] = result.get("code") == "SPE0000"
    if not result["authority_ok"]:
        result.setdefault("blockers", []).append(
            "Foundation Profile SPI 拒绝 provider descriptor: "
            f"code={result.get('code')} reason={result.get('reason', '')}"
        )
    return result


def estimate_tokens(
    text: str, *, profile_spi_root: Path | None = None
) -> dict[str, Any]:
    """用真实 ``estimateTokens`` 重放输入文本，返回真实估算记录。

    记录携带真实估算器身份（estimator.id/version）、算法、分词明细与 tokens
    输出，供机械候选函数与消费者记录逐项比对；绝不手写估算器元数据。

    （SFA-814 批次传输修复：文本改经 stdin payload 异步流读取。上下文文本是
    规范 JSON 序列化文档，体积可超过进程 argv 单参上限（macOS ~1MB，E2BIG）；
    且 harness 导入会把 fd 0 切到 O_NONBLOCK，同步 readFileSync(0) 在管道尚未
    填满时必然 EAGAIN —— 异步流读取对阻塞/非阻塞 stdin 均稳定。payload 传输
    与流拼接不改变任何估算语义与输出字节。）
    """
    script = (
        "import { estimateTokens } from 'skill-family-harness-node'; "
        "process.stdin.setEncoding('utf8'); "
        "let raw = ''; for await (const chunk of process.stdin) raw += chunk; "
        "process.stdout.write(JSON.stringify(estimateTokens(raw)));"
    )
    try:
        result = _invoke_closure_entry(
            script, [], payload=text, profile_spi_root=profile_spi_root
        )
    except VerificationError as exc:
        return _closed_failure(exc.code, str(exc))
    result["authority_ok"] = True
    return result


def contracts_authority(*, profile_spi_root: Path | None = None) -> dict[str, Any]:
    """Contracts 根导出的真实 registry、mandatory rules 与检查入口。

    只投影 registry 的对象身份（object/$id/file）与协议、mandatory 规则 ID、
    检查类型和合同版本；不复制完整对象清单，完整 schema 由 Foundation 闭包
    持有。返回 ``schemas`` 每项为 {"object", "$id", "file"}。
    """
    script = (
        "import { loadRegistry, MANDATORY_RULES, CHECK_TYPES, CONTRACTS_VERSION } "
        "from 'skill-family-contracts'; "
        "const registry = loadRegistry(); "
        "process.stdout.write(JSON.stringify({"
        "contractsVersion: CONTRACTS_VERSION,"
        "schemas: registry.schemas.map((entry) => "
        "({object: entry.object, $id: entry.$id, file: entry.file})),"
        "protocols: registry.protocols,"
        "mandatoryRuleIds: MANDATORY_RULES.map((rule) => rule.ruleId),"
        "checkTypes: CHECK_TYPES,"
        "}));"
    )
    try:
        result = _invoke_closure_entry(
            script, [], profile_spi_root=profile_spi_root
        )
    except VerificationError as exc:
        return _closed_failure(exc.code, str(exc))
    result["authority_ok"] = True
    return result


def check_contracts_operation(
    operation: str, params: dict[str, Any], *, profile_spi_root: Path | None = None
) -> dict[str, Any]:
    """真实 ``checkOperation`` 对消费者实际参数的检查结果。

    返回 {ok, code, errors}（code 为 null / SFC2002 / SFC2003）。参数经
    stdin 传递，避免命令行长度与转义问题。
    """
    script = (
        "import { checkOperation } from 'skill-family-contracts'; "
        "let raw = ''; for await (const chunk of process.stdin) raw += chunk; "
        "const params = JSON.parse(raw); "
        "process.stdout.write(JSON.stringify(checkOperation(process.argv[2], params)));"
    )
    try:
        result = _invoke_closure_entry(
            script,
            [operation],
            payload=json.dumps(params, ensure_ascii=False),
            profile_spi_root=profile_spi_root,
        )
    except VerificationError as exc:
        return _closed_failure(exc.code, str(exc))
    result["authority_ok"] = True
    return result


def describe_audit_surface(*, profile_spi_root: Path | None = None) -> dict[str, Any]:
    """真实 Audit Surface 三坐标与摘要（describeAuditSurface + digestAuditSurface）。

    摘要一律由 Foundation 计算；Audit 不实现 canonical JSON 或 digest。
    """
    script = (
        "import { describeAuditSurface, digestAuditSurface } from "
        "'skill-family-contracts'; "
        "const surface = describeAuditSurface(); "
        "process.stdout.write(JSON.stringify({"
        "kind: surface.kind,"
        "schemaVersion: surface.schemaVersion,"
        "contractsVersion: surface.contractsVersion,"
        "auditSurfaceVersion: surface.auditSurfaceVersion,"
        "contractObjects: surface.contractObjects,"
        "mandatoryRuleIds: surface.mandatoryRuleIds,"
        "checkTypes: surface.checkTypes,"
        "surfaceDigest: digestAuditSurface(surface),"
        "}));"
    )
    try:
        result = _invoke_closure_entry(
            script, [], profile_spi_root=profile_spi_root
        )
    except VerificationError as exc:
        return _closed_failure(exc.code, str(exc))
    result["authority_ok"] = True
    return result


def describe_baseline_pin(
    frozen_at: str,
    note: str,
    *,
    supersedes: str | None = None,
    provenance: str | None = None,
    profile_spi_root: Path | None = None,
) -> dict[str, Any]:
    """用真实 ``describeBaselinePin`` 物化预期 baseline pin。

    枚举字段（frozenAt/note/supersedes/provenance）与默认值语义由 Foundation
    公共入口决定；摘要由 Foundation 计算。frozenAt 或 note 非法时 Foundation
    抛出 TypeError，本函数以 FOUNDATION_PROFILE_SPI_FAILED 失败关闭返回。
    """
    script = (
        "import { describeBaselinePin } from 'skill-family-contracts'; "
        "const frozenAt = process.argv[2]; "
        "const note = process.argv[3]; "
        "const supersedes = process.argv[4] === '__audit_none__' "
        "? null : process.argv[4]; "
        "const provenance = process.argv[5] === '__audit_none__' "
        "? undefined : process.argv[5]; "
        "process.stdout.write(JSON.stringify("
        "describeBaselinePin({frozenAt, note, supersedes, provenance})));"
    )
    try:
        result = _invoke_closure_entry(
            script,
            [
                frozen_at,
                note,
                supersedes if supersedes is not None else "__audit_none__",
                provenance if provenance is not None else "__audit_none__",
            ],
            profile_spi_root=profile_spi_root,
        )
    except VerificationError as exc:
        return _closed_failure(exc.code, str(exc))
    result["authority_ok"] = True
    return result


def verify_baseline_pin(
    pin: dict[str, Any], *, profile_spi_root: Path | None = None
) -> dict[str, Any]:
    """真实 ``verifyBaselinePin`` 校验结果（{ok, findings}）。

    findings 使用 Foundation 命名空间码 AUD-LOCK-001 / AUD-BASE-001；
    Audit 不解释、不改写。
    """
    script = (
        "import { verifyBaselinePin } from 'skill-family-contracts'; "
        "let raw = ''; for await (const chunk of process.stdin) raw += chunk; "
        "process.stdout.write(JSON.stringify(verifyBaselinePin(JSON.parse(raw))));"
    )
    try:
        result = _invoke_closure_entry(
            script,
            [],
            payload=json.dumps(pin, ensure_ascii=False),
            profile_spi_root=profile_spi_root,
        )
    except VerificationError as exc:
        return _closed_failure(exc.code, str(exc))
    result["authority_ok"] = True
    return result
