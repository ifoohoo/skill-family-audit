#!/usr/bin/env python3
"""第一档静态符合性检查器：8 条规则全覆盖。

Foundation 机制传输层（C04 perf-worker 前置批，2026-09-07）：从"每请求 spawn
一个 CLI 进程"改为"一个常驻 Node worker 进程内反复调用冻结 bundle 官方导出的
``runMechanismCli``"。语义等价论证与频率摊薄裁决见 EV
``c04-perf-worker-prerequisite-20260907/design-adjudication.md`` §3（用户 D1–D4
逐字授权在档）。本模块只承载传输层；校验链（路径链/符号链接/文件/provenance/
receipt/import-closure 全量 sha256/版本区间）一字不弱化，频率按授权摊薄：
node 运行时与 bundle 每 checker 进程校验一次（内容级缓存，见各函数 docstring），
self-check 由"每请求一次独立 spawn"改为"worker 启动时一次 + fail-closed"。
"""
from __future__ import annotations

import argparse
import atexit
import base64
import hashlib
import io
import json
import os
import re
import select
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

import resolve_spec_release as spec_release_resolver

CHECKER_METHOD_ID = "skill-family-audit:conformance-audit"
CHECKER_VERSION = "0.4.0-conformance-repair"
RULE_FIELDS = {"ruleId", "revisionDigest", "description", "applicability", "checkType", "failureImpact", "remediation"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
FAMILY_NAME_RE = re.compile(r"^[a-z][a-z0-9-]+$")
FRONTMATTER_BOUNDARY = re.compile(r"^---\s*$")
_MATERIAL_SCAN_MAX_BYTES = 16 * 1024 * 1024
_MATERIAL_OOXML_MAX_ENTRIES = 512
_MATERIAL_FINDING_LIMIT = 64
_MATERIAL_FINDING_TEXT_LIMIT = 160
_MATERIAL_TEXT_SUFFIXES = frozenset({
    ".bak", ".bpmn", ".c", ".cc", ".cfg", ".cjs", ".conf", ".cpp", ".css",
    ".csv", ".dot", ".drawio", ".err", ".example", ".gyp", ".h", ".htm",
    ".html", ".ini", ".java", ".js", ".json", ".jsonl", ".jsx", ".log",
    ".md", ".mdx", ".mjs", ".mmd", ".patch", ".prompt", ".properties",
    ".py", ".rst", ".sh", ".sql", ".svg", ".toml", ".ts", ".tsv", ".tsx",
    ".txt", ".vue", ".xml", ".yaml", ".yml",
})
_MATERIAL_TEXT_NAMES = frozenset({
    ".editorconfig", ".gitignore", ".gitkeep", ".node-version", ".nojekyll",
    ".npmrc", ".nvmrc", "Dockerfile", "LICENSE", "Makefile", "NOTICE",
    "VERSION",
})
_MATERIAL_OOXML_SUFFIXES = frozenset({".docx", ".pptx", ".xlsx"})
_MATERIAL_OOXML_REQUIRED_PREFIX = {
    ".docx": "word/",
    ".pptx": "ppt/",
    ".xlsx": "xl/",
}
_MATERIAL_OOXML_TEXT_SUFFIXES = frozenset({".csv", ".rels", ".txt", ".vml", ".xml"})
_MATERIAL_OOXML_MEDIA_SUFFIXES = frozenset({
    ".emf", ".gif", ".ico", ".jpeg", ".jpg", ".otf",
    ".png", ".ttf", ".webp", ".wmf", ".woff", ".woff2",
})
_MATERIAL_OOXML_FORBIDDEN_INNER_SUFFIXES = frozenset({
    ".7z", ".bin", ".bz2", ".class", ".dll", ".docm", ".dylib", ".exe",
    ".gz", ".jar", ".js", ".msi", ".node", ".ps1", ".py", ".rar", ".sh",
    ".so", ".tar", ".tgz", ".vbs", ".xlsm", ".xz", ".zip",
})
_VERIFIED_MEDIA_OR_FONT_SUFFIXES = frozenset({
    ".gif", ".ico", ".jpeg", ".jpg", ".otf", ".png",
    ".ttf", ".webp", ".woff", ".woff2",
})
_MANAGED_PREBUILD_ARCH_DIRS = frozenset({
    "darwin-arm64", "darwin-x64", "linux-arm64-gnu", "linux-arm64-musl",
    "linux-x64-gnu", "linux-x64-musl", "win32-arm64-msvc", "win32-x64",
    "win32-x64-msvc",
})
_ASCII_PRINTABLE_RUN = re.compile(rb"[ -~]{16,}")
_PLACEHOLDER_PATTERN = re.compile(
    r"(?i)\b(?:dummy|example|placeholder|synthetic|test)[-_ ]?"
    r"(?:secret|token|password|api[-_ ]?key)\b"
)
_CREDENTIAL_SHAPED_PATTERN = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"sk_(?:live|test)_[A-Za-z0-9]{16,})\b"
)
FOUNDATION_PROFILE_EXPECTED = {"id": "quickstart-profile", "version": 2}
FOUNDATION_RECEIPT_KIND = "skill-family.source-authority-receipt"
NODE_VERSION_MIN = (22, 22, 2)
NODE_VERSION_EXCLUSIVE_MAX = (23, 0, 0)
NODE_VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)")
FOUNDATION_FIXED_ENTRIES = frozenset({
    "runner.mjs",
    "validators.mjs",
    "mechanisms-cli.mjs",
    "adoption-cli.mjs",
})


class FoundationNodeRuntimeError(RuntimeError):
    """The explicitly bound Foundation Node runtime is not trustworthy."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(detail)
        self.code = code


# ---------------------------------------------------------------------------
# C04 常驻 worker 传输层（实现规格：delegation-perf-worker.md §3.1）
#
# 启动命令形态（argv 索引经实测修正，见代码下方说明与终报）：
#   node --input-type=module -e '<worker 源码>' <node 自身路径> <cli 绝对路径>
# process.argv = [node, node-自身路径(argv[1]), cli 路径(argv[2])]。argv[1] 必须是
# 一个真实存在的、不等于 cli realpath 的文件：mechanisms-cli.mjs 底部 main guard
# 比较 realpathSync(import.meta.url) 与 realpathSync(process.argv[1])——若 argv[1]
# 恰好是 cli 自身，导入该模块会触发 main guard（顶层 await 并发消费真实 stdin，
# 造成死锁与帧损坏）；argv[1] 若不存在则 guard 内 realpathSync 抛 ENOENT 使模块
# 求值失败。此处取 node 自身路径作 argv[1]（spawn 时刻必然存在且恒不等于 cli）。
# 传入路径一律经 Popen argv 传递，不经 shell，无引号注入面。
#
# worker 协议（纯传输内握手，非新观察合同）：
#   1. 启动即导入 cli（路径来自 argv[2]，worker 不自行选路），随后以注入流执行
#      一次 {"operation":"self-check","params":{}}（与移除的每请求 self-check
#      请求字节逐字节相同）；valid!==true 或返回码非 0 → stderr 记因后退非零
#      （fail-closed），不进入帧循环。
#   2. self-check 通过后向 stdout 回写一行 {"ready":true}（启动握手；使 Python
#      侧能把"启动失败"与旧的 FOUNDATION_CLI_SELF_CHECK_FAILED 语义对应）。
#   3. 之后按行读 stdin 帧：每帧 = base64(精确请求字节)；解码后以注入流调用
#      runMechanismCli，回写一行 {"code":<0|2>,"out_b64":…,"err_b64":…}，out/err
#      为 CLI 形态下 stdout/stderr 的精确字节（逐字节与旧 subprocess 形态相同）。
#   4. 帧内未捕获异常 → 回写错误帧（code=2 + worker_error 封套）后退非零。
# ---------------------------------------------------------------------------

_FOUNDATION_WORKER_STARTUP_TIMEOUT = 120.0
_FOUNDATION_WORKER_REQUEST_TIMEOUT = 300.0
_WORKER_READY_PREFIX = '{"ready":true}'

_FOUNDATION_WORKER_SOURCE = r"""
const { pathToFileURL } = await import("node:url");
const { Readable, Writable } = await import("node:stream");
const { createHash } = await import("node:crypto");
const { appendFileSync, writeSync } = await import("node:fs");

const TRACE_PATH = process.env.SFA_AUDIT_MECHANISM_TRACE || "";
const cliPath = process.argv[2];
if (!cliPath) {
  writeSync(2, JSON.stringify({ worker_error: "missing cli path argv" }) + "\n");
  process.exit(3);
}
function stdoutLine(text) {
  // 帧输出一律走 process.stdout.write（node 内部处理非阻塞 pipe fd 的
  // 背压/部分写/EAGAIN）；fs.writeSync 对 stdout pipe 是单次非阻塞写，
  // 大帧（>pipe 容量）会部分写截断或抛 EAGAIN（见 c04 传输修复记录）。
  return new Promise((resolve, reject) => {
    process.stdout.write(text, (err) => (err ? reject(err) : resolve()));
  });
}
function traceLine(reqBuf, code, outBuf, errBuf) {
  if (!TRACE_PATH) return;
  try {
    const line =
      JSON.stringify({
        req_b64: reqBuf.toString("base64"),
        code: code,
        out_sha256: createHash("sha256").update(outBuf).digest("hex"),
        out_len: outBuf.length,
        err_sha256: createHash("sha256").update(errBuf).digest("hex"),
      }) + "\n";
    appendFileSync(TRACE_PATH, line, "utf8");
  } catch (_err) {
    /* trace is best-effort; never affects the request path */
  }
}
let runMechanismCli;
try {
  const mod = await import(pathToFileURL(cliPath).href);
  runMechanismCli = mod.runMechanismCli;
} catch (cause) {
  writeSync(2, JSON.stringify({
    worker_error: "cli import failed",
    message: String((cause && cause.message) || cause),
  }) + "\n");
  process.exit(3);
}
if (typeof runMechanismCli !== "function") {
  writeSync(2, JSON.stringify({ worker_error: "cli exports no runMechanismCli" }) + "\n");
  process.exit(3);
}
async function executeOnce(requestBytes) {
  const outChunks = [];
  const errChunks = [];
  const output = new Writable({
    write(chunk, _enc, cb) { outChunks.push(Buffer.from(chunk)); cb(); },
  });
  const error = new Writable({
    write(chunk, _enc, cb) { errChunks.push(Buffer.from(chunk)); cb(); },
  });
  const code = await runMechanismCli({
    input: Readable.from([Buffer.from(requestBytes)]),
    output: output,
    error: error,
  });
  return {
    code: code,
    out: Buffer.concat(outChunks),
    err: Buffer.concat(errChunks),
  };
}
const selfCheckRequest = Buffer.from(
  JSON.stringify({ operation: "self-check", params: {} }),
  "utf8"
);
let selfCheck;
try {
  selfCheck = await executeOnce(selfCheckRequest);
} catch (cause) {
  const message = String((cause && cause.message) || cause);
  traceLine(selfCheckRequest, -1, Buffer.alloc(0), Buffer.from(message, "utf8"));
  writeSync(2, JSON.stringify({ worker_error: "self-check crashed", message: message }) + "\n");
  process.exit(4);
}
traceLine(selfCheckRequest, selfCheck.code, selfCheck.out, selfCheck.err);
let selfCheckValid = false;
try {
  const parsed = JSON.parse(selfCheck.out.toString("utf8"));
  selfCheckValid = Boolean(parsed && parsed.valid === true);
} catch (_err) {
  selfCheckValid = false;
}
if (selfCheck.code !== 0 || !selfCheckValid) {
  writeSync(2, JSON.stringify({
    worker_error: "self-check failed",
    code: selfCheck.code,
    err: selfCheck.err.toString("utf8").slice(0, 4000),
  }) + "\n");
  process.exit(4);
}
await stdoutLine(JSON.stringify({ ready: true }) + "\n");
let buffer = Buffer.alloc(0);
for await (const chunk of process.stdin) {
  buffer = Buffer.concat([buffer, Buffer.from(chunk)]);
  let nl;
  while ((nl = buffer.indexOf(10)) !== -1) {
    const frame = buffer.subarray(0, nl);
    buffer = buffer.subarray(nl + 1);
    let requestBytes;
    try {
      requestBytes = Buffer.from(frame.toString("utf8"), "base64");
    } catch (_err) {
      writeSync(2, JSON.stringify({ worker_error: "bad base64 frame" }) + "\n");
      process.exit(5);
    }
    let outcome;
    try {
      outcome = await executeOnce(requestBytes);
    } catch (cause) {
      const message = String((cause && cause.message) || cause);
      const errBuf = Buffer.from(JSON.stringify({ worker_error: true, message: message }), "utf8");
      await stdoutLine(JSON.stringify({
        code: 2,
        out_b64: "",
        err_b64: errBuf.toString("base64"),
      }) + "\n");
      process.exit(6);
    }
    // Trace 只由 Python 侧传输层每请求追加（design §3.4）；worker 只写启动
    // self-check 一条（worker 内部事件，Python 侧不可见）。
    await stdoutLine(JSON.stringify({
      code: outcome.code,
      out_b64: outcome.out.toString("base64"),
      err_b64: outcome.err.toString("base64"),
    }) + "\n");
  }
}
process.exit(0);
"""


# 每进程状态：node 运行时缓存 / bundle 校验缓存 / 常驻 worker。
# 缓存不跨进程（模块状态即进程状态）；失败结果一律不缓存（负例每次重新全量校验）。
_NODE_RUNTIME_CACHE: dict[str, tuple[Path, str]] = {}
# 缓存值 = (entry, 全量校验闭包元数据快照 {resolved path: (st_mtime_ns, st_size)})。
# 哨兵覆盖首次全量链实际读取/校验的每个文件（入口/foundation-projection.json/
# receipt 源 foundation-handoff.json 或 foundation-pin.json/import-closure 全部成员）；
# 快照任一成员 stat 失配即视为内容可能变化并重跑与首次逐字节相同的全量链
# （R-G4 修复裁决 2026-09-07：入口单文件哨兵放过了只改闭包其他成员的篡改序列）。
_BUNDLE_VERIFY_CACHE: dict[str, tuple[Path, dict[str, tuple[int, int]]]] = {}
_FOUNDATION_WORKER: dict | None = None  # {node_path, cli, proc, trace_path}
_FOUNDATION_WORKER_LOCK = threading.Lock()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _bundle_snapshot_note(path: Path) -> tuple[int, int]:
    """取 (st_mtime_ns, st_size) 元数据哨兵；stat 失败以 (-1,-1) 全不匹配表示，
    使任何成员缺失/不可读都触发重跑全量链（fail-closed 语义）。"""
    try:
        s = path.stat()
    except OSError:
        return (-1, -1)
    return (s.st_mtime_ns, s.st_size)


def _bundle_snapshot_matches(snapshot: dict[str, tuple[int, int]]) -> bool:
    """快照全部成员当前 stat 与记录一致才命中；任一成员变化即触发重跑。"""
    for recorded_path, expected in snapshot.items():
        if _bundle_snapshot_note(Path(recorded_path)) != expected:
            return False
    return True


def _check_path_chain_no_symlinks(path: Path, error_code: str = "FOUNDATION_RUNNER_SYMLINK") -> None:
    """检查路径完整链上无符号链接：对原始绝对路径逐段执行 lstat 风格检查。

    不调用 resolve()，避免中间层符号链接被消解后逃逸检查。
    任一已存在路径分量或最终入口为符号链接即失败关闭。
    """
    if not path.is_absolute():
        raise RuntimeError(error_code)
    current = path
    while current != current.parent:
        if current.is_symlink():
            raise RuntimeError(error_code)
        current = current.parent


def verify_foundation_bundle(entry_ref: str) -> Path:
    """Verify one fixed entry's static import closure before Node imports it.

    频率（C04 授权摊薄 + R-G4 修复裁决 2026-09-07，design-adjudication.md
    §3.2）：完整校验链（符号链接路径链/provenance/receipt/payload 摘要/
    import-closure 全量 sha256）对同一 resolved realpath 每 checker 进程首次
    调用执行一次；此后该 realpath 的校验结果按内容级缓存复用。缓存命中带全量
    校验闭包元数据快照哨兵：首次全量链执行时对每个实际读取/校验的文件（入口、
    foundation-projection.json、receipt 源 foundation-handoff.json 或
    foundation-pin.json、import-closure 全部成员）记录 (resolved path,
    st_mtime_ns, st_size)；命中条件 = 入口 stat 匹配且快照全部成员 stat 均与
    当前一致才直接返回；任一成员变化都视为内容可能变化，重跑与首次完全相同的
    全量校验链（校验链一字不弱化；首校验失败照抛原错误码且不入缓存）。语义代价
    （如实记录）：同进程内 mtime+size 双保持的恶意篡改不探测——旧形态每请求
    全哈希已按 §3.2 摊薄取代，本快照哨兵为对该已接受风险的收紧，堵住测试序列
    式普通篡改（只改入口以外闭包成员、不改入口元数据）在缓存期不被发现的缺口。
    """
    raw = Path(entry_ref).expanduser()
    symlink_error = (
        "FOUNDATION_RUNNER_SYMLINK"
        if raw.name == "runner.mjs"
        else "FOUNDATION_BUNDLE_MEMBER_SYMLINK"
    )
    invalid_error = (
        "FOUNDATION_RUNNER_INVALID"
        if raw.name == "runner.mjs"
        else "FOUNDATION_ENTRY_INVALID"
    )
    _check_path_chain_no_symlinks(raw, symlink_error)
    if not raw.is_file() or raw.name not in FOUNDATION_FIXED_ENTRIES:
        raise RuntimeError(invalid_error)
    entry = raw.resolve(strict=True)
    if not entry.is_file():
        raise RuntimeError(invalid_error)
    try:
        entry_stat = entry.stat()
    except OSError:
        entry_stat = None
    cached = _BUNDLE_VERIFY_CACHE.get(str(entry))
    if cached is not None and entry_stat is not None:
        cached_entry, cached_snapshot = cached
        if (
            cached_entry == entry
            and entry_stat.st_mtime_ns
            == cached_snapshot.get(str(entry), (-1, -1))[0]
            and entry_stat.st_size
            == cached_snapshot.get(str(entry), (-1, -1))[1]
            and _bundle_snapshot_matches(cached_snapshot)
        ):
            return cached_entry

    snapshot: dict[str, tuple[int, int]] = {}

    def _note(path: Path) -> None:
        """记录校验闭包成员当前 (st_mtime_ns, st_size)；stat 先于该文件内容读取。"""
        snapshot[str(path)] = _bundle_snapshot_note(path)

    bundle_root = entry.parent
    provenance_raw = bundle_root / "foundation-projection.json"
    for member in (provenance_raw, entry):
        _check_path_chain_no_symlinks(member, "FOUNDATION_BUNDLE_MEMBER_SYMLINK")
        if not member.is_file():
            raise RuntimeError("FOUNDATION_BUNDLE_MEMBER_MISSING")

    provenance_path = provenance_raw.resolve(strict=True)
    _note(provenance_path)
    provenance = _load(provenance_path)
    if provenance.get("kind") != "skill-family.foundation-projection":
        raise RuntimeError("FOUNDATION_BUNDLE_PROVENANCE_INVALID")
    profile = provenance.get("profile")
    if (
        not isinstance(profile, dict)
        or profile.get("id") != FOUNDATION_PROFILE_EXPECTED["id"]
        or profile.get("version") != FOUNDATION_PROFILE_EXPECTED["version"]
    ):
        raise RuntimeError("FOUNDATION_BUNDLE_PROVENANCE_INVALID")
    payload = provenance.get("payload")
    files = payload.get("files") if isinstance(payload, dict) else None
    if not isinstance(files, list) or not files:
        raise RuntimeError("FOUNDATION_BUNDLE_PAYLOAD_INVALID")
    declared: dict[str, str] = {}
    for record in files:
        relative = record.get("path") if isinstance(record, dict) else None
        digest = record.get("sha256") if isinstance(record, dict) else None
        if (
            not isinstance(relative, str)
            or not isinstance(digest, str)
            or relative in declared
        ):
            raise RuntimeError("FOUNDATION_BUNDLE_PAYLOAD_INVALID")
        declared[relative] = digest
    source = provenance.get("source")
    if not isinstance(source, dict):
        raise RuntimeError("FOUNDATION_RECEIPT_INVALID")
    handoff_raw = bundle_root.parent / "foundation-handoff.json"
    pin_raw = bundle_root.parent / "foundation-pin.json"
    if handoff_raw.is_file():
        _check_path_chain_no_symlinks(handoff_raw, "FOUNDATION_RECEIPT_INVALID")
        _note(handoff_raw.resolve(strict=True))
        handoff = _load(handoff_raw)
        receipt = handoff.get("receipt")
        if (
            handoff.get("kind") != "skill-family-audit.foundation-handoff"
            or handoff.get("schemaVersion") != 2
            or handoff.get("source") != {
                "repository": source.get("repository"),
                "baseCommit": source.get("baseCommit"),
            }
            or not isinstance(receipt, dict)
            or set(receipt) != {"kind", "sha256"}
            or receipt.get("kind") != FOUNDATION_RECEIPT_KIND
            or not HEX64.fullmatch(receipt.get("sha256", ""))
            or handoff.get("payloadDigest") != payload.get("digest")
            or handoff.get("provenanceDigest") != _sha256(provenance_raw)
        ):
            raise RuntimeError("FOUNDATION_RECEIPT_INVALID")
    else:
        _check_path_chain_no_symlinks(pin_raw, "FOUNDATION_RECEIPT_INVALID")
        if not pin_raw.is_file():
            raise RuntimeError("FOUNDATION_RECEIPT_INVALID")
        _note(pin_raw.resolve(strict=True))
        pin = _load(pin_raw)
        pin_profile = pin.get("profile")
        pin_source = pin.get("source")
        if (
            pin.get("schemaVersion") != "1.0"
            or not isinstance(pin_profile, dict)
            or {key: pin_profile.get(key) for key in ("id", "version")} != {
                "id": profile.get("id"), "version": profile.get("version")
            }
            or not isinstance(pin_source, dict)
            or {
                "repository": pin_source.get("repository"),
                "baseCommit": pin_source.get("baseCommit"),
            } != {
                "repository": source.get("repository"),
                "baseCommit": source.get("baseCommit"),
            }
            or pin.get("bundle", {}).get("payloadSha256") != payload.get("digest")
        ):
            raise RuntimeError("FOUNDATION_RECEIPT_INVALID")

    pending = [entry]
    checked: set[str] = set()
    import_pattern = re.compile(r'(?:from\s*|import\s*)["\'](\.[^"\']+)["\']')
    while pending:
        member = pending.pop()
        _check_path_chain_no_symlinks(member, "FOUNDATION_BUNDLE_MEMBER_SYMLINK")
        if not member.is_file():
            raise RuntimeError("FOUNDATION_BUNDLE_MEMBER_MISSING")
        resolved = member.resolve(strict=True)
        try:
            relative = resolved.relative_to(bundle_root).as_posix()
        except ValueError as exc:
            raise RuntimeError("FOUNDATION_BUNDLE_IMPORT_ESCAPE") from exc
        if relative in checked:
            continue
        _note(resolved)
        if declared.get(relative) != _sha256(resolved):
            raise RuntimeError("FOUNDATION_BUNDLE_MEMBER_DIGEST_MISMATCH")
        checked.add(relative)
        if resolved.suffix == ".mjs":
            source = resolved.read_text(encoding="utf-8")
            pending.extend(resolved.parent / match for match in import_pattern.findall(source))
    _note(entry)  # 入口幂等兜底入快照（闭包循环已记录；此处保证存储态含入口）
    _BUNDLE_VERIFY_CACHE[str(entry)] = (entry, snapshot)
    return entry


def _reject_ambiguous_runner_role() -> None:
    if "SFA_FOUNDATION_RUNNER_REF" in os.environ:
        raise RuntimeError("FOUNDATION_RUNNER_ROLE_AMBIGUOUS")


def _package_root() -> Path | None:
    """从本脚本位置向上寻找包根（以 generated/platforms 目录存在为标识）。

    plugin-src 源树与 generated 平台投影树中的脚本副本都能定位到同一个包根；
    找不到时返回 None（例如被仓外独立安装时）。仓外安装没有 generated/platforms
    时，自身平台根若有合格 runner 就用它，否则候选仍为空。
    """
    here = Path(__file__).resolve(strict=True)
    for ancestor in (here.parent, *here.parents):
        if (ancestor / "generated" / "platforms").is_dir():
            return ancestor
    return None


def _host_platform_root() -> Path | None:
    """返回当前执行副本所属的受管平台根（自身 runner marker 的最近祖先）。

    plugin-src 源树脚本不属于任何平台副本时返回 None（调用方回退到仓内全量
    候选，保持确定性排序）。任何路径分量或入口为符号链接即视为不成立，
    与 ``_check_path_chain_no_symlinks`` 的失败关闭语义一致。
    """
    here = Path(__file__).resolve(strict=True)
    for ancestor in (here.parent, *here.parents):
        marker = ancestor / "foundation" / "quickstart-profile" / "runner.mjs"
        if marker.is_file() and not marker.is_symlink():
            return ancestor
    return None


def _default_audit_bundle_candidates() -> list[Path]:
    """仓内默认可发现的 Audit Foundation Bundle 候选（确定性排序）。

    候选来自仓库自身受管平台投影 ``generated/platforms/<platform>/foundation/
    quickstart-profile/runner.mjs``；当执行副本本身位于某个平台投影内时（如
    codex 投影脚本在未显式绑定 runner 的环境下运行），该副本所属平台的
    runner 前置到候选首位（去重后仍保留其余仓内候选），避免 host gate 把
    本平台 caller 误判为其它平台的越界调用；plugin-src 源树执行不属于任何
    平台副本，候选顺序不变。仓外安装没有 generated/platforms 时，自身平台根
    若有合格 runner（普通文件且不是符号链接）就只采用这一份，否则候选仍为空。
    任何候选在使用前仍经过 ``verify_foundation_bundle``
    全量校验（provenance、receipt、payload 摘要、import 闭包），默认推断不放宽
    任何校验。
    """
    root = _package_root()
    if root is None:
        own_root = _host_platform_root()
        if own_root is None:
            return []
        own_runner = own_root / "foundation" / "quickstart-profile" / "runner.mjs"
        if own_runner.is_file() and not own_runner.is_symlink():
            return [own_runner]
        return []
    platforms = root / "generated" / "platforms"
    candidates: list[Path] = []
    if platforms.is_dir() and not platforms.is_symlink():
        for platform_dir in sorted(platforms.iterdir(), key=lambda item: item.name):
            runner = platform_dir / "foundation" / "quickstart-profile" / "runner.mjs"
            if runner.is_file() and not runner.is_symlink():
                candidates.append(runner)
    own_root = _host_platform_root()
    if own_root is not None:
        own_runner = own_root / "foundation" / "quickstart-profile" / "runner.mjs"
        if own_runner.is_file() and not own_runner.is_symlink():
            candidates = [
                own_runner,
                *(candidate for candidate in candidates if candidate != own_runner),
            ]
    return candidates


def foundation_runner() -> Path:
    """Resolve only Audit's Bundle for schemas, canonical data and closures."""
    _reject_ambiguous_runner_role()
    configured = os.environ.get("SFA_AUDIT_BUNDLE_RUNNER_REF")
    if configured:
        return verify_foundation_bundle(configured)
    # D2 仓内默认可发现绑定：显式 env 优先；未显式绑定时按确定性顺序尝试仓内
    # 受管投影 Bundle，每个候选都走完整 verify_foundation_bundle 校验。
    candidate_errors: list[str] = []
    for candidate in _default_audit_bundle_candidates():
        try:
            return verify_foundation_bundle(str(candidate))
        except RuntimeError as exc:
            candidate_errors.append(f"{candidate}: {exc}")
    detail = (
        f"（仓内默认候选校验失败: {'; '.join(candidate_errors)}）"
        if candidate_errors
        else "（未找到仓内默认 Bundle；可运行工作区 scripts/setup-self-audit-env.sh 生成显式绑定）"
    )
    raise RuntimeError(
        "FOUNDATION_AUDIT_RUNNER_MISSING: 需要通过 SFA_AUDIT_BUNDLE_RUNNER_REF 显式绑定 Audit 的受管 Foundation Bundle"
        + detail
    )


def _validate_node_runtime(raw: Path) -> tuple[Path, str]:
    """对单个 Node 运行时入口执行全量校验（路径链、文件、版本区间）。

    频率（C04 授权摊薄，design-adjudication.md §3.2；用户 D2 明文授权）：同一
    入口路径每 checker 进程只 spawn 一次 ``node --version`` 做完整校验，成功结果
    (path, version) 按 str(raw) 缓存；失败仍抛 FoundationNodeRuntimeError 原错误码
    且不缓存（负例每次重新全量校验）。缓存不跨进程；env 读取本身不缓存。
    """
    cached = _NODE_RUNTIME_CACHE.get(str(raw))
    if cached is not None:
        return cached
    if not raw.is_absolute():
        raise FoundationNodeRuntimeError(
            "FOUNDATION_NODE_NOT_ABSOLUTE", f"Node.js 入口必须是绝对路径: {raw}"
        )
    try:
        _check_path_chain_no_symlinks(raw, "NODE_PATH_SYMLINK")
    except RuntimeError as exc:
        raise FoundationNodeRuntimeError(
            "NODE_PATH_SYMLINK", f"Node.js 路径链包含符号链接: {raw}"
        ) from exc
    if not raw.is_file():
        raise FoundationNodeRuntimeError(
            "FOUNDATION_NODE_MISSING_FILE", f"Node.js 入口文件不存在: {raw}"
        )
    try:
        completed = subprocess.run(
            [str(raw), "--version"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise FoundationNodeRuntimeError(
            "FOUNDATION_NODE_UNAVAILABLE", f"Node.js 版本探测失败: {exc}"
        ) from exc
    if completed.returncode != 0:
        raise FoundationNodeRuntimeError(
            "FOUNDATION_NODE_UNAVAILABLE",
            f"Node.js --version 失败: {completed.stderr.strip()}",
        )
    version = completed.stdout.strip()
    match = NODE_VERSION_RE.match(version)
    if not match:
        raise FoundationNodeRuntimeError(
            "FOUNDATION_NODE_VERSION_UNPARSEABLE", f"Node.js 版本字符串无法解析: {version}"
        )
    parsed = tuple(int(match.group(index)) for index in range(1, 4))
    if parsed < NODE_VERSION_MIN or parsed >= NODE_VERSION_EXCLUSIVE_MAX:
        raise FoundationNodeRuntimeError(
            "FOUNDATION_NODE_VERSION_INCOMPATIBLE",
            f"Node.js 版本 {version} 不在 >=22.22.2 <23 范围内",
        )
    _NODE_RUNTIME_CACHE[str(raw)] = (raw, version)
    return raw, version


def _default_node_candidates() -> list[Path]:
    """主机上默认可发现的 Node 22 运行时候选（确定性排序）。

    候选只来自受版本约束限定的常规安装位置（Homebrew Cellar 的 node@22、
    nvm 的 v22.* 安装），每个候选在使用前都经过与显式绑定完全相同的全量
    校验（绝对路径、无符号链接路径链、入口文件存在、版本 >=22.22.2 <23），
    默认推断不放宽任何校验。
    """
    candidates: list[Path] = []
    cellar_roots = [Path("/opt/homebrew/Cellar/node@22"), Path("/usr/local/Cellar/node@22")]
    for cellar in cellar_roots:
        if cellar.is_dir() and not cellar.is_symlink():
            for version_dir in sorted(cellar.iterdir(), key=lambda item: item.name):
                entry = version_dir / "bin" / "node"
                if entry.is_file() and not entry.is_symlink():
                    candidates.append(entry)
    fnm_root = Path.home() / ".local" / "share" / "fnm" / "node-versions"
    if fnm_root.is_dir() and not fnm_root.is_symlink():
        for version_dir in sorted(fnm_root.iterdir(), key=lambda item: item.name):
            if not version_dir.name.startswith("v22"):
                continue
            entry = version_dir / "installation" / "bin" / "node"
            if entry.is_file() and not entry.is_symlink():
                candidates.append(entry)
    nvm_root = Path.home() / ".nvm" / "versions" / "node"
    if nvm_root.is_dir() and not nvm_root.is_symlink():
        for version_dir in sorted(nvm_root.iterdir(), key=lambda item: item.name):
            if not version_dir.name.startswith("v22"):
                continue
            entry = version_dir / "bin" / "node"
            if entry.is_file() and not entry.is_symlink():
                candidates.append(entry)
    return candidates


def foundation_node_runtime() -> tuple[Path, str]:
    """Resolve the explicit, real Node 22 runtime used by every Bundle CLI."""
    ref = os.environ.get("SFA_FOUNDATION_NODE")
    if ref:
        return _validate_node_runtime(Path(ref))
    # D2 仓内默认可发现绑定：显式 env 优先；未显式绑定时按确定性顺序探测
    # 主机常规 Node 22 安装位置，每个候选都走与显式绑定相同的全量校验。
    candidate_errors: list[str] = []
    for candidate in _default_node_candidates():
        try:
            return _validate_node_runtime(candidate)
        except FoundationNodeRuntimeError as exc:
            candidate_errors.append(f"{candidate}: {exc.code}")
    detail = (
        f"（默认候选校验失败: {'; '.join(candidate_errors)}）"
        if candidate_errors
        else "（未找到默认 Node 22 候选；可运行工作区 scripts/setup-self-audit-env.sh 生成显式绑定）"
    )
    raise FoundationNodeRuntimeError(
        "FOUNDATION_NODE_MISSING",
        "SFA_FOUNDATION_NODE 环境变量未设置" + detail,
    )


def professional_providers_manifest() -> Path:
    """Locate the single professional-provider catalog for this runtime layout."""
    platform_root = _host_platform_root()
    if platform_root is not None:
        for name in ("platform-manifest.json", "manifest.json"):
            candidate = platform_root / name
            if candidate.is_file() and not candidate.is_symlink():
                return candidate
    package_root = _package_root()
    if package_root is not None:
        candidate = package_root / "plugin-src" / "manifest.json"
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    raise RuntimeError("PROFESSIONAL_PROVIDERS_MISSING")


def professional_proof_script() -> Path:
    platform_root = _host_platform_root()
    if platform_root is not None:
        script = platform_root / "shared/scripts/professional_proof.mjs"
        if script.is_file() and not script.is_symlink():
            return script
    script = Path(__file__).resolve().parents[3] / "shared/scripts/professional_proof.mjs"
    if script.is_symlink() or not script.is_file():
        raise RuntimeError("PROFESSIONAL_PROOF_SCRIPT_MISSING")
    return script


def load_professional_provider_rows(manifest_path: Path | None = None) -> list[dict]:
    path = manifest_path if manifest_path is not None else professional_providers_manifest()
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("PROFESSIONAL_PROVIDERS_MISSING")
    document = json.loads(path.read_text(encoding="utf-8"))
    rows = document.get("professionalProviders") if isinstance(document, dict) else None
    if not isinstance(rows, list) or not rows:
        raise RuntimeError("PROFESSIONAL_PROVIDERS_MISSING")
    return rows


def _reject_nested_commands(value: object, label: str) -> None:
    if value is None:
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _reject_nested_commands(item, f"{label}[{index}]")
        return
    if isinstance(value, dict):
        if "command" in value:
            raise RuntimeError(f"PROFESSIONAL_PROOF_COMMAND_REJECTED:{label}")
        for key, child in value.items():
            _reject_nested_commands(child, f"{label}.{key}")


def _professional_entry_ref(row: dict, action: str) -> str:
    if action == "scan":
        return str(row.get("scanEntryRef") or "")
    if action == "refresh":
        return str(row.get("refreshEntryRef") or "")
    return str(row.get("readEntryRef") or "")


def _provider_identity(provider: object) -> tuple[str, str, str] | None:
    if not isinstance(provider, dict):
        return None
    ident = provider.get("id")
    version = provider.get("version")
    entry = provider.get("entry")
    if (
        not isinstance(ident, str) or not ident
        or not isinstance(version, str) or not version
        or not isinstance(entry, str) or not entry
    ):
        return None
    return ident, version, entry


def _reader_provider_matches(proof: dict | None, reader_result: dict | None) -> bool:
    """Top-level reader provider id/version/entry must match the proof provider."""
    if not isinstance(proof, dict) or not isinstance(reader_result, dict):
        return False
    proof_identity = _provider_identity(proof.get("provider"))
    if proof_identity is None:
        return False
    return proof_identity == _provider_identity(reader_result.get("provider"))


def _professional_objects_align(proof: dict | None, conclusion: object) -> bool:
    """Same-version consumption compares the unrewritten proof object."""
    return isinstance(proof, dict) and isinstance(conclusion, dict) and proof == conclusion


def _read_professional_proof_document(proof_root: str, proof_path: str) -> dict:
    result = _foundation({
        "operation": "read-file-strict",
        "root": proof_root,
        "path": proof_path,
        "encoding": "utf8",
    })
    content = result.get("content")
    if not isinstance(content, str):
        raise RuntimeError("PROFESSIONAL_PROOF_UNREADABLE")
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"PROFESSIONAL_PROOF_UNREADABLE:{exc}") from exc
    if not isinstance(document, dict):
        raise RuntimeError("PROFESSIONAL_PROOF_UNREADABLE")
    _reject_nested_commands(document, "proof")
    return document


_PROOF_WORKER: dict | None = None
_PROOF_WORKER_LOCK = threading.Lock()
_PROOF_WORKER_SOURCE = r"""
const { pathToFileURL } = await import("node:url");
const scriptPath = process.argv[2];
const mod = await import(pathToFileURL(scriptPath).href);
if (typeof mod.consumeProfessionalProof !== "function") {
  process.stdout.write(JSON.stringify({ unsupported: true }) + "\n");
  process.exit(3);
}
function stdoutLine(text) {
  return new Promise((resolve, reject) => {
    process.stdout.write(text, (err) => (err ? reject(err) : resolve()));
  });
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
      const doc = JSON.parse(Buffer.from(frame.toString("utf8"), "base64").toString("utf8"));
      const out = mod.consumeProfessionalProof(doc);
      await stdoutLine(JSON.stringify({ code: 0, out }) + "\n");
    } catch (err) {
      await stdoutLine(JSON.stringify({
        code: 2,
        err: err instanceof Error ? err.message : String(err),
      }) + "\n");
    }
  }
}
process.exit(0);
"""


def _shutdown_proof_worker() -> None:
    global _PROOF_WORKER
    try:
        _PROOF_WORKER_LOCK.acquire(timeout=10)
    except Exception:
        return
    try:
        current = _PROOF_WORKER
        _PROOF_WORKER = None
        if current is not None:
            _terminate_worker_proc(current["proc"])
            for stream in ("stdin", "stdout", "stderr"):
                try:
                    getattr(current["proc"], stream).close()
                except Exception:
                    pass
    finally:
        _PROOF_WORKER_LOCK.release()


atexit.register(_shutdown_proof_worker)


def _run_professional_proof(node: Path, script_path: Path, adapter_input: dict) -> dict:
    global _PROOF_WORKER
    resolved_script = script_path.resolve()
    try:
        st = resolved_script.stat()
        script_sig = (st.st_mtime_ns, st.st_size)
    except OSError:
        script_sig = (-1, -1)

    with _PROOF_WORKER_LOCK:
        current = _PROOF_WORKER
        if current is not None and (
            current["node_path"] != node
            or current["script_path"] != resolved_script
            or current["script_sig"] != script_sig
            or current["proc"].poll() is not None
        ):
            _terminate_worker_proc(current["proc"])
            for stream in ("stdin", "stdout", "stderr"):
                try:
                    getattr(current["proc"], stream).close()
                except Exception:
                    pass
            _PROOF_WORKER = None
            current = None
        if current is None:
            proc = subprocess.Popen(
                [
                    str(node),
                    "--input-type=module",
                    "-e",
                    _PROOF_WORKER_SOURCE,
                    str(node),
                    str(resolved_script),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                ready_line = _read_worker_line(proc, _FOUNDATION_WORKER_STARTUP_TIMEOUT)
            except TimeoutError:
                _terminate_worker_proc(proc)
                ready_line = b""
            parsed_ready = None
            if ready_line:
                try:
                    parsed_ready = json.loads(ready_line.decode("utf-8", errors="strict"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed_ready = None
            if isinstance(parsed_ready, dict) and parsed_ready.get("unsupported") is True:
                _terminate_worker_proc(proc)
                for stream in ("stdin", "stdout", "stderr"):
                    try:
                        getattr(proc, stream).close()
                    except Exception:
                        pass
                current = None
            elif isinstance(parsed_ready, dict) and parsed_ready.get("ready") is True:
                current = {
                    "node_path": node,
                    "script_path": resolved_script,
                    "script_sig": script_sig,
                    "proc": proc,
                }
                _PROOF_WORKER = current
            else:
                _terminate_worker_proc(proc)
                detail = _drain_worker_stderr(proc)
                for stream in ("stdin", "stdout", "stderr"):
                    try:
                        getattr(proc, stream).close()
                    except Exception:
                        pass
                if detail.strip():
                    raise RuntimeError("PROFESSIONAL_PROOF_FAILED:" + detail.strip())
                current = None

        if current is not None:
            proc = current["proc"]
            frame = (
                base64.b64encode(
                    json.dumps(adapter_input, ensure_ascii=False).encode("utf-8")
                ).decode("ascii")
                + "\n"
            )
            try:
                assert proc.stdin is not None
                proc.stdin.write(frame.encode("ascii"))
                proc.stdin.flush()
                response_line = _read_worker_line(proc, _FOUNDATION_WORKER_REQUEST_TIMEOUT)
            except (BrokenPipeError, OSError, TimeoutError) as exc:
                _terminate_worker_proc(proc)
                _PROOF_WORKER = None
                raise RuntimeError(f"PROFESSIONAL_PROOF_FAILED:{exc}") from exc
            if not response_line:
                _terminate_worker_proc(proc)
                detail = _drain_worker_stderr(proc)
                _PROOF_WORKER = None
                raise RuntimeError("PROFESSIONAL_PROOF_FAILED:" + (detail.strip() or "worker exited"))
            response = json.loads(response_line.decode("utf-8", errors="strict"))
            if response.get("code") != 0:
                raise RuntimeError("PROFESSIONAL_PROOF_FAILED:" + str(response.get("err") or response.get("code")))
            document = response.get("out")
            if not isinstance(document, dict) or "command" in document:
                raise RuntimeError("PROFESSIONAL_PROOF_OUTPUT_INVALID")
            return document

    completed = subprocess.run(
        [str(node), str(script_path)],
        input=json.dumps(adapter_input, ensure_ascii=False),
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(
            "PROFESSIONAL_PROOF_FAILED:"
            + (completed.stderr.strip() or completed.stdout.strip() or str(completed.returncode))
        )
    document = json.loads(completed.stdout)
    if not isinstance(document, dict) or "command" in document:
        raise RuntimeError("PROFESSIONAL_PROOF_OUTPUT_INVALID")
    return document


def consume_professional_proof(payload: dict) -> dict:
    """Derive identity from a locatable proof and apply version policy.

    Hand-filled status, version, baseline or four-field pass summaries are
    not consumption inputs. Audit does not execute proof commands, redo
    professional checks, or authenticate authors.
    """
    try:
        if not isinstance(payload, dict):
            raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:root")
        _reject_nested_commands(payload, "input")
        allowed = {
            "action",
            "applicable",
            "entry_available",
            "proof_path",
            "proof_root",
            "provider_id",
            "reader_result",
            "selected",
        }
        unknown = sorted(set(payload) - allowed)
        if unknown:
            raise RuntimeError("PROFESSIONAL_PROOF_UNKNOWN_FIELD:" + ",".join(unknown))
        provider_id = payload.get("provider_id")
        action = payload.get("action")
        if not isinstance(provider_id, str) or not provider_id:
            raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:provider_id")
        if not isinstance(action, str) or not action:
            raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:action")
        for name in ("selected", "applicable", "entry_available"):
            if not isinstance(payload.get(name), bool):
                raise RuntimeError(f"PROFESSIONAL_PROOF_INPUT_INVALID:{name}")
        rows = load_professional_provider_rows()
        matches = [
            row for row in rows
            if isinstance(row, dict) and row.get("id") == provider_id
        ]
        if len(matches) != 1:
            raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:provider_id")
        row = matches[0]
        baseline = row.get("baselineVersion")
        family_id = row.get("familyId")
        if not isinstance(baseline, str) or not baseline:
            raise RuntimeError("PROFESSIONAL_PROVIDERS_MISSING")
        if not isinstance(family_id, str) or not family_id:
            raise RuntimeError("PROFESSIONAL_PROVIDERS_MISSING")
        proof_root = payload.get("proof_root")
        proof_path = payload.get("proof_path")
        proof_present = False
        identity_matched = False
        proof_version = None
        proof_document = None
        if proof_root is not None or proof_path is not None:
            if not isinstance(proof_root, str) or not proof_root:
                raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:proof_root")
            if not isinstance(proof_path, str) or not proof_path:
                raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:proof_path")
            try:
                proof_document = _read_professional_proof_document(proof_root, proof_path)
            except RuntimeError as exc:
                message = str(exc)
                if not (
                    "PROFESSIONAL_PROOF_UNREADABLE" in message
                    or "SFC2004" in message
                    or "missing-resource" in message
                    or "does not exist" in message
                ):
                    raise
                raw_reader = payload.get("reader_result")
                reader_status = "unavailable"
                reason = "严格读取失败：文件不可读取。"
                if (
                    isinstance(raw_reader, dict)
                    and raw_reader.get("status") in {"pass", "not_pass"}
                ):
                    reader_status = raw_reader["status"]
                elif message.startswith("PROFESSIONAL_PROOF_UNREADABLE:"):
                    reason = "严格读取失败：证明不是合法 JSON。"
                    if (
                        isinstance(raw_reader, dict)
                        and raw_reader.get("status") == "unavailable"
                        and isinstance(raw_reader.get("reason"), str)
                        and raw_reader["reason"]
                    ):
                        reason += "专业读取器原因：" + raw_reader["reason"]
                return {
                    "baseline_version": baseline,
                    "does_not_certify_author": False,
                    "does_not_mean_rescan": False,
                    "entry_ref": _professional_entry_ref(row, action),
                    "mode": "reused_proof" if action == "reuse" else "missing_entry",
                    "provider_id": provider_id,
                    "reader_status": reader_status,
                    "reason": reason,
                    "refresh_suggested": False,
                    "status": "not_pass",
                    "version_relation": "absent",
                }
            provider = proof_document.get("provider")
            if isinstance(provider, dict):
                observed_id = provider.get("id")
                observed_version = provider.get("version")
                if isinstance(observed_version, str) and observed_version:
                    proof_present = True
                    proof_version = observed_version
                identity_matched = observed_id == family_id
        reader_result = payload.get("reader_result")
        reader_status = None
        reader_reason = None
        reader_conclusion = None
        if reader_result is not None:
            if not isinstance(reader_result, dict):
                raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:reader_result")
            _reject_nested_commands(reader_result, "reader_result")
            status_value = reader_result.get("status")
            if status_value is not None and status_value not in {
                "pass", "not_pass", "unavailable",
            }:
                raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:reader_result.status")
            reader_status = status_value
            if isinstance(reader_result.get("reason"), str) and reader_result["reason"]:
                reader_reason = reader_result["reason"]
            conclusion = reader_result.get("conclusion")
            if conclusion is not None and not isinstance(conclusion, dict):
                raise RuntimeError("PROFESSIONAL_PROOF_INPUT_INVALID:reader_result.conclusion")
            if isinstance(conclusion, dict):
                _reject_nested_commands(conclusion, "reader_result.conclusion")
                reader_conclusion = conclusion
        adapter_input = {
            "provider_id": provider_id,
            "baseline_version": baseline,
            "selected": payload["selected"],
            "applicable": payload["applicable"],
            "entry_available": payload["entry_available"],
            "action": action,
            "proof_present": proof_present,
            "identity_matched": identity_matched if proof_present else True,
            "proof_version": proof_version,
            "reader_status": reader_status,
            "entry_ref": _professional_entry_ref(row, action),
        }
        node, _ = foundation_node_runtime()
        document = _run_professional_proof(node, professional_proof_script(), adapter_input)
        if document.get("version_relation") == "same":
            conclusions_align = (
                isinstance(proof_document, dict)
                and _professional_objects_align(proof_document, reader_conclusion)
            )
            providers_align = _reader_provider_matches(
                proof_document,
                reader_result if isinstance(reader_result, dict) else None,
            )
            if document.get("reader_status") != "unavailable" and not conclusions_align:
                document["status"] = "not_pass"
                document["mode"] = "missing_proof"
                document["reason"] = (
                    "同版本须有完整原读取结论，并与严格读取的证明对象一致。"
                )
            elif not providers_align:
                document["status"] = "not_pass"
                document["mode"] = "missing_proof"
                document["reason"] = (
                    "读取返回的顶层 provider 与证明原 provider 身份不一致。"
                )
            elif (
                reader_reason
                and document.get("reader_status") in {"not_pass", "unavailable"}
            ):
                document["reason"] = reader_reason
        if isinstance(proof_document, dict):
            document["conclusion"] = proof_document
        elif isinstance(reader_conclusion, dict):
            document["conclusion"] = reader_conclusion
        return document
    except TypeError as exc:
        raise RuntimeError(f"PROFESSIONAL_PROOF_INPUT_INVALID:{exc}") from exc


def call_foundation_cli(runner: Path, cli_name: str, request: dict) -> object:
    """Call one fixed CLI from the already verified managed Bundle.

    self-check（C04 授权摊薄，design-adjudication.md §3.2）：由"每请求独立 spawn
    一次 self-check"改为"常驻 worker 启动时一次 + fail-closed"——worker 在进入帧
    循环前以注入流执行逐字节相同的 self-check 请求，valid!==true 或返回码非 0
    即退非零（Python 侧映射为 FOUNDATION_CLI_SELF_CHECK_FAILED）。
    verify_foundation_bundle 与 foundation_node_runtime 在此仍逐请求调用，但内部
    缓存使完整校验链只在每进程首次（或内容元数据变化时）执行。
    """
    if cli_name != "mechanisms-cli.mjs":
        raise RuntimeError("FOUNDATION_CLI_NOT_ALLOWED")
    runner = verify_foundation_bundle(str(runner))
    cli = verify_foundation_bundle(str(runner.parent / cli_name))
    node_path, _node_version = foundation_node_runtime()
    return _run_foundation_cli(node_path, cli, request)


def _trace_transport_request(
    trace_path: str, request_bytes: bytes, code: int, out_bytes: bytes, err_bytes: bytes
) -> None:
    """SFA_AUDIT_MECHANISM_TRACE=<path> 观测 trace（可选；默认 off 零行为差异）。

    NDJSON 行：{"req_b64","code","out_sha256","out_len","err_sha256"}；帧内容与
    CLI 形态请求/响应字节一一对应（V5 等价差分的真实请求流来源）。best-effort，
    任何写失败不影响请求路径。
    """
    if not trace_path:
        return
    try:
        with open(trace_path, "a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "req_b64": base64.b64encode(request_bytes).decode("ascii"),
                        "code": code,
                        "out_sha256": hashlib.sha256(out_bytes).hexdigest(),
                        "out_len": len(out_bytes),
                        "err_sha256": hashlib.sha256(err_bytes).hexdigest(),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
    except OSError:
        return


def _drain_worker_stderr(proc) -> str:
    try:
        return (proc.stderr.read() or b"").decode("utf-8", errors="replace")
    except Exception:
        return ""


def _read_worker_line(proc, timeout: float) -> bytes | None:
    """Read one newline-terminated line from the worker stdout; None on EOF.

    timeout=None 时阻塞读（与旧 subprocess.run 无超时语义一致）；超时抛
    TimeoutError 由调用方按 fail-closed 处理。
    """
    if timeout is not None:
        ready, _, _ = select.select([proc.stdout], [], [], timeout)
        if not ready:
            raise TimeoutError(f"Foundation CLI worker did not respond within {timeout:.0f}s")
    return proc.stdout.readline()


def _terminate_worker_proc(proc) -> None:
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _ensure_foundation_worker(node_path: Path, cli: Path) -> dict:
    """Start (or reuse) the resident Node worker; must be called under the lock.

    worker 启动 = spawn + 启动 self-check + ready 握手。启动失败（import 失败、
    self-check 非 valid、超时、进程早退）一律 fail-closed：非 ready 退出即抛
    RuntimeError，其中 self-check 失败映射为旧的 FOUNDATION_CLI_SELF_CHECK_FAILED
    语义（错误码/消息不变）。worker 参数（node/cli）变化时重启（进程内同时只
    保留一个 worker）。
    """
    global _FOUNDATION_WORKER
    current = _FOUNDATION_WORKER
    if current is not None and (
        current["node_path"] != node_path or current["cli"] != cli
    ):
        _terminate_worker_proc(current["proc"])
        current = None
        _FOUNDATION_WORKER = None
    if current is not None:
        proc = current["proc"]
        if proc.poll() is None:
            return current
        _drain_worker_stderr(proc)
        current = None
        _FOUNDATION_WORKER = None
    trace_path = os.environ.get("SFA_AUDIT_MECHANISM_TRACE", "")
    proc = subprocess.Popen(
        [
            str(node_path),
            "--input-type=module",
            "-e",
            _FOUNDATION_WORKER_SOURCE,
            str(node_path),  # argv[1]：真实存在的非 cli 文件（见模块顶部说明）
            str(cli),        # argv[2]：cli 绝对路径（worker 按此导入，不自行选路）
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        ready_line = _read_worker_line(proc, _FOUNDATION_WORKER_STARTUP_TIMEOUT)
    except TimeoutError as exc:
        _terminate_worker_proc(proc)
        raise RuntimeError(
            f"Foundation CLI worker startup timed out: {exc}"
        ) from exc
    if not ready_line:
        _terminate_worker_proc(proc)
        detail = _drain_worker_stderr(proc)
        if "self-check" in detail:
            raise RuntimeError("FOUNDATION_CLI_SELF_CHECK_FAILED")
        raise RuntimeError(detail.strip() or "Foundation CLI worker failed to start")
    try:
        ready = json.loads(ready_line.decode("utf-8", errors="strict")).get("ready")
    except (UnicodeDecodeError, json.JSONDecodeError):
        ready = None
    if ready is not True:
        _terminate_worker_proc(proc)
        raise RuntimeError("Foundation CLI worker returned an invalid ready frame")
    worker = {"node_path": node_path, "cli": cli, "proc": proc, "trace_path": trace_path}
    _FOUNDATION_WORKER = worker
    return worker


def _shutdown_foundation_worker() -> None:
    """atexit：终止常驻 worker，关闭管道。"""
    global _FOUNDATION_WORKER
    _shutdown_proof_worker()
    try:
        _FOUNDATION_WORKER_LOCK.acquire(timeout=10)
    except Exception:
        return
    try:
        current = _FOUNDATION_WORKER
        _FOUNDATION_WORKER = None
        if current is not None:
            _terminate_worker_proc(current["proc"])
            for stream in ("stdin", "stdout", "stderr"):
                try:
                    getattr(current["proc"], stream).close()
                except Exception:
                    pass
    finally:
        _FOUNDATION_WORKER_LOCK.release()


atexit.register(_shutdown_foundation_worker)


def _run_foundation_cli(node_path: Path, cli: Path, request: dict) -> object:
    """Call one fixed CLI via the resident worker.

    签名与返回/异常语义与旧 subprocess 形态不变：request 以
    ``base64(json.dumps(request, ensure_ascii=False).encode("utf-8"))`` 一行写入
    worker 管道（base64 解码后与旧 CLI stdin 字节逐字节相同），读一行响应帧；
    out/err 字节解码走原有的 utf-8 strict decode / returncode!=0 → RuntimeError /
    JSONDecodeError → RuntimeError 路径。worker 死亡、帧损坏、管道断裂、超时 →
    RuntimeError fail-closed（后续调用自动重启 worker）。
    """
    with _FOUNDATION_WORKER_LOCK:
        worker = _ensure_foundation_worker(node_path, cli)
        proc = worker["proc"]
        request_bytes = json.dumps(request, ensure_ascii=False).encode("utf-8")
        frame = base64.b64encode(request_bytes).decode("ascii") + "\n"
        try:
            assert proc.stdin is not None
            proc.stdin.write(frame.encode("ascii"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            _terminate_worker_proc(proc)
            raise RuntimeError(f"Foundation CLI worker pipe write failed: {exc}") from exc
        try:
            response_line = _read_worker_line(
                proc, _FOUNDATION_WORKER_REQUEST_TIMEOUT
            )
        except TimeoutError as exc:
            _terminate_worker_proc(proc)
            operation = request.get("operation")
            if type(operation) is not str or re.fullmatch(
                r"[A-Za-z][A-Za-z0-9_.-]{0,63}", operation
            ) is None:
                operation = "<unknown>"
            raise RuntimeError(
                f"Foundation CLI worker request timed out: {exc} (operation={operation})"
            ) from exc
        if not response_line:
            _terminate_worker_proc(proc)
            detail = _drain_worker_stderr(proc)
            raise RuntimeError(
                detail.strip()
                or "Foundation CLI worker terminated unexpectedly during a request"
            )
        try:
            response_frame = json.loads(
                response_line.decode("utf-8", errors="strict")
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _terminate_worker_proc(proc)
            raise RuntimeError("Foundation CLI returned an invalid response frame") from exc
        if not isinstance(response_frame, dict):
            _terminate_worker_proc(proc)
            raise RuntimeError("Foundation CLI returned an invalid response frame")
        code = response_frame.get("code")
        try:
            out_bytes = base64.b64decode(response_frame["out_b64"])
            err_bytes = base64.b64decode(response_frame["err_b64"])
        except (KeyError, TypeError, ValueError) as exc:
            _terminate_worker_proc(proc)
            raise RuntimeError("Foundation CLI returned an invalid response frame") from exc
        if not isinstance(code, int):
            _terminate_worker_proc(proc)
            raise RuntimeError("Foundation CLI returned an invalid response frame")
        _trace_transport_request(
            worker["trace_path"], request_bytes, code, out_bytes, err_bytes
        )
    # 以下解码/判定路径与旧 subprocess 形态逐字相同。
    try:
        stdout = out_bytes.decode("utf-8", errors="strict")
        stderr = err_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RuntimeError("Foundation CLI returned invalid UTF-8") from exc
    if code != 0:
        raise RuntimeError(stderr.strip() or "Foundation CLI failed")
    try:
        return json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Foundation CLI returned invalid JSON") from exc


def call_foundation_mechanism(runner: Path, request: dict) -> dict:
    """Invoke one of the Bundle's fixed, domain-neutral mechanisms."""
    operation = str(request.get("operation", ""))
    params = (
        {"document": request.get("document")}
        if operation in {"canonical-json", "digest-document"}
        else {key: value for key, value in request.items() if key != "operation"}
    )
    result = call_foundation_cli(
        runner,
        "mechanisms-cli.mjs",
        {"operation": operation, "params": params},
    )
    if operation == "canonical-json":
        if (
            not isinstance(result, dict)
            or set(result) != {"text"}
            or not isinstance(result.get("text"), str)
        ):
            raise RuntimeError("Foundation canonical-json returned invalid response")
        return result
    if not isinstance(result, dict):
        raise RuntimeError("Foundation mechanism returned non-object")
    return result


def _foundation(request: dict) -> dict:
    return call_foundation_mechanism(foundation_runner(), request)


def _digest(value: object) -> str:
    return str(
        _foundation({"operation": "digest-document", "document": value})["digest"]
    )


def _file_digest(path: Path) -> str:
    closure = _foundation({
        "operation": "resource-closure",
        "root": str(path.parent),
        "resources": [{"path": path.name, "role": "input"}],
    })
    return str(closure["resources"][0]["sha256"])


def foundation_host_for(module_file: str, runner: Path | None = None) -> object:
    """Return this single host only to a sibling in the same managed platform tree."""
    caller = Path(module_file).resolve(strict=True)
    host_file = Path(__file__).resolve(strict=True)
    verified_runner = (
        foundation_runner()
        if runner is None
        else verify_foundation_bundle(str(runner))
    )
    platform_root = verified_runner.parents[2]
    same_platform = (
        platform_root in host_file.parents and platform_root in caller.parents
    )
    source_root = next(
        (ancestor for ancestor in host_file.parents if ancestor.name == "plugin-src"),
        None,
    )
    same_source = (
        source_root is not None
        and source_root in caller.parents
        and platform_root.parent == source_root.parent / "generated" / "platforms"
    )
    if not (same_platform or same_source):
        raise RuntimeError("FOUNDATION_HOST_CALLER_OUTSIDE_PLATFORM")
    return sys.modules.get(__name__) or sys.modules.get("conformance_check")


def _relative_name(value: str) -> str:
    return Path(value).name if value else ""


def _checker_summary() -> dict:
    return {"method_id": CHECKER_METHOD_ID, "version": CHECKER_VERSION,
            "content_digest": _file_digest(Path(__file__).resolve())}


def _result(status: str, reason: str = "", index: dict | None = None, target: str = "") -> dict:
    index = index or {}
    active = index.get("activeSpecRelease") or {}
    return {"status": status, "summary": "规范检查被阻断" if status == "BLOCKED" else "规范检查失败",
            "error_code": reason, "counts": {"total": 0, "pass": 0, "fail": 0, "not_run": 0, "blocked": int(status == "BLOCKED"), "evidence_missing": 0},
            "rule_results": [], "scan_summary": {"skill_files": [], "agent_files": [], "script_files": [], "manifest_files": []},
            "input_summary": {"target": _relative_name(target), "target_is_relative": True},
            "rule_release_summary": {"release_id": active.get("releaseId", ""), "release_digest": active.get("contentDigest", ""), "rule_manifest_digest": active.get("ruleManifestDigest", "")},
            "checker_summary": _checker_summary(), "warnings": [], "blocked_reason": reason}


def _blocked(code: str, index: dict | None = None, target: str = "") -> dict:
    return _result("BLOCKED", code, index, target)


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_formal_release_object(path: Path, *, missing: dict | None) -> tuple[dict | None, str | None]:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        return None, "SPEC_PACKAGE_INVALID_JSON"
    if not path.exists():
        return missing, None
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, "SPEC_PACKAGE_INVALID_JSON"
    if not isinstance(value, dict):
        return None, "SPEC_PACKAGE_INVALID_JSON"
    return value, None


def _official_external_consumer_directory(release_root: Path) -> Path | None:
    """官方消费目录来自解析器固定的双文件父目录，不另设路径真源。"""
    parents = {
        Path(relative).parent.as_posix()
        for relative in spec_release_resolver.EXTERNAL_CONSUMER_FILES
    }
    if len(parents) != 1:
        return None
    relative = next(iter(parents))
    if relative in {"", "."}:
        return None
    root = release_root.resolve()
    official = (root / relative).resolve()
    if official != root and root not in official.parents:
        return None
    return official


def external_consumer_binding_error(package: Path, resolved: dict) -> str | None:
    """外部消费者前提：active 对象、官方 EXTERNAL_SCOPE、精确 spec 目录。

    上游解析器仍可激活其他合法 scope。这里只拒绝把该结果当作外部规范消费，
    也不接受同一 release 根下替换后的消费目录。
    """
    active = resolved.get("active_release")
    if resolved.get("status") != "active" or not isinstance(active, dict):
        return str(resolved.get("reason") or "no_approval_receipt")
    if active.get("scope") != spec_release_resolver.EXTERNAL_SCOPE:
        return "external_consumer_scope_mismatch"
    official = _official_external_consumer_directory(package.resolve().parent)
    if official is None or package.resolve() != official:
        return "external_consumer_directory_mismatch"
    return None


def _formal_release_activation(package: Path) -> tuple[dict | None, str | None]:
    """用显式 release_root 调用上游解析器。不读取环境变量、缓存或解析器默认根。"""
    release_root = package.resolve().parent
    release_index, error = _read_formal_release_object(
        release_root / spec_release_resolver.EXTERNAL_RELEASE_INDEX_PATH,
        missing={},
    )
    if error:
        return None, error
    receipt, error = _read_formal_release_object(
        release_root / spec_release_resolver.GOVERNANCE_APPROVAL_RECEIPT_PATH,
        missing=None,
    )
    if error:
        return None, error
    resolved = spec_release_resolver.resolve_spec_release(
        release_index, receipt, release_root
    )
    binding_error = external_consumer_binding_error(package, resolved)
    if binding_error:
        return None, binding_error
    return resolved["active_release"], None


def _load_bundled_rules() -> tuple[dict, dict, dict]:
    """Read only this executing Skill's bundled rules and existing trust anchors."""
    error = "BUNDLED_RULES_INVALID"
    try:
        script = Path(__file__).absolute()
        _check_path_chain_no_symlinks(script, error)
        skill = script.parent.parent
        refs = skill / "refs"
        source_root = skill.parent.parent
        if source_root.name == "plugin-src":
            identity_path = source_root / "manifest.json"
            routing_path = source_root.parent / "governance/rules/first-tier-execution-routing.json"
            _check_path_chain_no_symlinks(identity_path, error)
            identity = _load(identity_path)
            entries = identity.get("internalSkills", [])
            if not any(
                row.get("methodId") == CHECKER_METHOD_ID
                and source_root / row.get("sourceDir", "") == skill
                for row in entries
            ):
                raise ValueError(error)
            source_digest = hashlib.sha256(identity_path.read_bytes()).hexdigest()
        else:
            platform = next((parent for parent in skill.parents
                             if (parent / "platform-manifest.json").exists()), None)
            if platform is None:
                raise ValueError(error)
            identity_path = platform / "platform-manifest.json"
            _check_path_chain_no_symlinks(identity_path, error)
            identity = _load(identity_path)
            mapping = [row for row in identity.get("logicalMappings", [])
                       if row.get("logicalName") == CHECKER_METHOD_ID]
            if len(mapping) != 1 or platform / mapping[0].get("path", "") != skill / "SKILL.md":
                raise ValueError(error)
            descriptor_path = platform / identity["platformManifest"]
            _check_path_chain_no_symlinks(descriptor_path, error)
            descriptor_path.relative_to(platform)
            if ".." in descriptor_path.parts:
                raise ValueError(error)
            descriptor = _load(descriptor_path)
            if descriptor.get("version") != identity.get("version"):
                raise ValueError(error)
            source_digest = identity.get("sourceDigest")
            if not HEX64.fullmatch(str(source_digest)):
                raise ValueError(error)
            routing_path = refs / "first-tier-execution-routing.json"
        _check_path_chain_no_symlinks(identity_path, error)
        if identity.get("familyId") != "skill-family-audit" or not re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?", str(identity.get("version"))
        ):
            raise ValueError(error)
        paths = [refs / "applicable-rules.json", refs / "conformance-trust-policy.json",
                 refs / "canonical-rule-projection.json", routing_path]
        for path in paths:
            _check_path_chain_no_symlinks(path, error)
        manifest, trust, projection, routing = [_load(path) for path in paths]
        generated = routing["generated_from"]
        expected = trust["canonical_rule_projection"]
        projection_digest = hashlib.sha256(paths[2].read_bytes()).hexdigest()
        rules_digest = hashlib.sha256(paths[0].read_bytes()).hexdigest()
        if (manifest.get("checkerMethodId") != CHECKER_METHOD_ID
            or generated["applicable_rules_sha256"] != rules_digest
            or generated["canonical_rule_projection_sha256"] != projection_digest
            or expected["digest"] != projection_digest
            or generated["canonical_rule_inventory_sha256"] != projection["source_digest"]
            or any(expected[key] != projection[key]
                   for key in ("source_digest", "business_digest", "total_rules"))
            or len(projection["rules"]) != expected["total_rules"]):
            raise ValueError(error)
        if source_root.name != "plugin-src":
            # The platform builder hashes this complete managed payload, excluding
            # its own manifest and interpreter caches. Use the same published
            # Foundation resource operation; do not create a second digest format.
            resources = [
                {"path": path.relative_to(platform).as_posix(), "role": "input"}
                for path in sorted(platform.rglob("*"))
                if path.is_file()
                and path != identity_path
                and not any(part in {"__pycache__", ".DS_Store", ".pytest_cache"}
                            for part in path.relative_to(platform).parts)
                and path.suffix not in {".pyc", ".pyo"}
            ]
            runner = verify_foundation_bundle(
                str(platform / "foundation/quickstart-profile/runner.mjs")
            )
            closure = call_foundation_mechanism(runner, {
                "operation": "resource-closure", "root": str(platform),
                "resources": resources,
            })
            if closure.get("digest") != identity.get("projectionDigest"):
                raise ValueError(error)
        return {"bundledRules": {"familyId": identity["familyId"],
                                 "version": identity["version"], "sourceDigest": source_digest,
                                 "ruleManifestDigest": rules_digest}}, manifest, trust
    except (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration, RuntimeError) as exc:
        raise ValueError(error) from exc


def _self_audit_target_error(package: Path, target: Path | None) -> str | None:
    """An explicit self-audit input cannot confer trust on an external target."""
    root = _package_root()
    if root is None or target is None:
        return "SELF_AUDIT_TARGET_REQUIRED"
    root = root.resolve()
    target = target.resolve()
    if target != root and root not in target.parents:
        return "SELF_AUDIT_TARGET_REQUIRED"
    return verify_self_audit_freshness(package)


def _validate_package(
    package: Path, test_fixture: bool, target: Path | None = None
) -> tuple[dict | None, dict | None, str | None, dict | None]:
    index_path, rules_path = package / "authority-index.json", package / "applicable-rules.json"
    if not index_path.is_file() or not rules_path.is_file():
        return None, None, "SPEC_PACKAGE_INCOMPLETE", None
    try:
        index, manifest = _load(index_path), _load(rules_path)
    except (OSError, json.JSONDecodeError):
        return None, None, "SPEC_PACKAGE_INVALID_JSON", None
    if index.get("test_fixture") is True and not test_fixture:
        return index, None, "EXTERNAL_SPEC_REQUIRES_TEST_FIXTURE", None
    if test_fixture and index.get("test_fixture") is not True:
        return index, None, "SPEC_PACKAGE_NOT_TEST_FIXTURE", None
    # 自审与显式测试夹具沿用原分支，不进入正式批准链，也不能取得发布资格。
    if index.get("test_fixture") is True:
        return index, manifest, None, None
    if index.get("selfAudit") is True:
        error = _self_audit_target_error(package, target)
        return index, manifest if error is None else None, error, None
    active_release, error = _formal_release_activation(package)
    if error:
        return index, None, error, None
    return index, manifest, None, active_release


SELF_AUDIT_SPEC_SUBPATH = ("spec", "self-audit")


def self_audit_spec_package_default(product_root: Path | None = None) -> Path | None:
    """发现已选产品根下的仓内自审规范包。

    审计路径必须传入已明确选中的产品根，不得从安装缓存或当前目录猜测工作区。
    省略 product_root 时仅定位运行中 checker 自身的包根（供 checker 内部
    refs 锚定与既有无参调用）；仓外独立安装且未给出产品根时返回 None。
    仅当 authority-index.json 与 applicable-rules.json 同时存在时返回目录。
    """
    root = Path(product_root) if product_root is not None else _package_root()
    if root is None:
        return None
    spec_dir = root.joinpath(*SELF_AUDIT_SPEC_SUBPATH)
    if (
        (spec_dir / "authority-index.json").is_file()
        and (spec_dir / "applicable-rules.json").is_file()
    ):
        return spec_dir
    return None


def _refs_root() -> Path:
    """统一锚定源树 refs，使 generated 投影副本中的脚本也校验同一权威数据。"""
    root = _package_root()
    if root is None:
        return Path(__file__).resolve().parent.parent / "refs"
    return root / "plugin-src" / "skills" / "skill-family-audit-conformance" / "refs"


def verify_self_audit_freshness(spec_dir: Path) -> str | None:
    """校验自审规范包摘要新鲜性；陈旧或非法时返回错误码。

    默认发现路径只接受 ``selfAudit: true`` 的规范包（外部规范必须显式
    --spec-package 提供）；记录摘要必须与当前 refs 权威数据对齐，包内
    applicable-rules.json 必须与 refs 字节一致。任何漂移都拒绝使用。
    """
    try:
        index = _load(spec_dir / "authority-index.json")
    except (OSError, json.JSONDecodeError):
        return "SELF_AUDIT_SPEC_INVALID"
    if index.get("selfAudit") is not True:
        return "SELF_AUDIT_SPEC_REJECTED"
    recorded = index.get("recordedDigests")
    if not isinstance(recorded, dict):
        return "SELF_AUDIT_SPEC_INVALID"
    refs = _refs_root()
    root = _package_root()
    anchored_files = {
        "conformance_trust_policy": refs / "conformance-trust-policy.json",
        "canonical_rule_projection": refs / "canonical-rule-projection.json",
    }
    if root is not None:
        anchored_files["canonical_rule_inventory"] = (
            root / "governance" / "rules" / "canonical-rule-inventory.json"
        )
        anchored_files["governance_axis_adjudication_records"] = (
            root / "spec" / "packages" / "skill-development"
            / "governance-axis-adjudication-records.json"
        )
    for key, path in anchored_files.items():
        expected_digest = recorded.get(key)
        if not isinstance(expected_digest, str) or not HEX64.fullmatch(expected_digest):
            return "SELF_AUDIT_SPEC_INVALID"
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != expected_digest:
            return "SELF_AUDIT_SPEC_STALE"
    tp_record = recorded.get("trust_policy_projection")
    if not isinstance(tp_record, dict):
        return "SELF_AUDIT_SPEC_INVALID"
    try:
        trust = _load(refs / "conformance-trust-policy.json")
        projection = _load(refs / "canonical-rule-projection.json")
    except (OSError, json.JSONDecodeError):
        return "SELF_AUDIT_SPEC_STALE"
    live = trust.get("canonical_rule_projection", {})
    for field in ("digest", "source_digest", "business_digest", "total_rules"):
        if tp_record.get(field) != live.get(field):
            return "SELF_AUDIT_SPEC_STALE"
    if (
        projection.get("source_digest") != live.get("source_digest")
        or projection.get("business_digest") != live.get("business_digest")
    ):
        return "SELF_AUDIT_SPEC_STALE"
    refs_manifest_path = refs / "applicable-rules.json"
    spec_manifest_path = spec_dir / "applicable-rules.json"
    if not refs_manifest_path.is_file() or not spec_manifest_path.is_file():
        return "SELF_AUDIT_SPEC_STALE"
    refs_manifest_bytes = refs_manifest_path.read_bytes()
    spec_manifest_bytes = spec_manifest_path.read_bytes()
    if (
        recorded.get("refs_applicable_rules") != hashlib.sha256(refs_manifest_bytes).hexdigest()
        or recorded.get("spec_applicable_rules") != hashlib.sha256(spec_manifest_bytes).hexdigest()
        or spec_manifest_bytes != refs_manifest_bytes
    ):
        return "SELF_AUDIT_SPEC_STALE"
    return None


#: 敏感值脱敏材料的来源编号。它自身已按来源去向表退出，承接关系只从权威数据
#: 读取，不在代码里复制（见 _secret_redaction_material_state）。
SECRET_REDACTION_RULE_ID = "SFA-SECRET-003"


def _redaction_source_disposition(source_id: str) -> dict | None:
    """只读权威库存去向表，返回该来源编号的退出与承接条目。"""
    path = Path(__file__).resolve().parent.parent / "refs" / "canonical-rule-projection.json"
    try:
        inventory = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    dispositions = inventory.get("source_dispositions")
    if not isinstance(dispositions, list):
        return None
    for item in dispositions:
        if isinstance(item, dict) and item.get("source_id") == source_id:
            return item
    return None


def _secret_redaction_material_state(
    *,
    projection: dict | None = None,
    disposition: dict | None = None,
) -> dict:
    """解析脱敏材料检查的权威状态。

    权威依据只有两处：投影内该编号的生命周期与修订摘要，以及库存
    ``source_dispositions`` 中该编号的去向与承接条目；承接关系不在此处推断。

    - ``resolved``：投影内仍有该编号的合法修订摘要，按它标注脱敏依据；
    - ``successor_implemented``：该编号已按去向表退出，承接者已进入投影且不再
      是 RETAINED_UNIMPLEMENTED——恢复正常检查路径，不再报告能力缺口；
    - ``retired_unimplemented``：承接者仍为 RETAINED_UNIMPLEMENTED——不再向
      目标索要已退出编号的材料（VALIDATION §2.9：退出编号只解释去向，不运行
      旧检查），只披露 Audit 侧能力缺口，不静默跳过；
    - ``unavailable``：其余情形维持失败关闭。
    """
    if projection is None:
        authority = Path(__file__).resolve().parent.parent / "refs" / "canonical-rule-projection.json"
        try:
            projection = json.loads(authority.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {"status": "unavailable", "reason": "redaction_authority_unreadable"}
    rows = projection.get("rules")
    if not isinstance(rows, list):
        return {"status": "unavailable", "reason": "redaction_authority_invalid"}
    lifecycle = {
        row.get("canonical_id"): row.get("lifecycle_status")
        for row in rows
        if isinstance(row, dict) and isinstance(row.get("canonical_id"), str)
    }
    for row in rows:
        if isinstance(row, dict) and row.get("canonical_id") == SECRET_REDACTION_RULE_ID:
            revision = row.get("revision_digest")
            if isinstance(revision, str) and HEX64.fullmatch(revision):
                return {
                    "status": "resolved",
                    "rule_id": SECRET_REDACTION_RULE_ID,
                    "revision_digest": revision,
                }
            return {"status": "unavailable", "reason": "redaction_revision_invalid"}
    if disposition is None:
        dispositions = projection.get("source_dispositions")
        if isinstance(dispositions, list):
            disposition = next((row for row in dispositions if isinstance(row, dict)
                                and row.get("source_id") == SECRET_REDACTION_RULE_ID), None)
    if not isinstance(disposition, dict):
        return {"status": "unavailable", "reason": "redaction_rule_disposition_absent"}
    successors = sorted(
        carrier
        for carrier in disposition.get("carried_by") or []
        if isinstance(carrier, str) and carrier
    )
    if not successors or disposition.get("carried_by_status") != "effective":
        return {"status": "unavailable", "reason": "redaction_successor_unregistered"}
    if any(lifecycle.get(carrier) == "RETAINED_UNIMPLEMENTED" for carrier in successors):
        return {
            "status": "retired_unimplemented",
            "rule_id": SECRET_REDACTION_RULE_ID,
            "destination": disposition.get("destination"),
            "successors": successors,
            "capability_gap": {
                "capability_gap": "secret_redaction_material_unimplemented",
                "retired_rule_id": SECRET_REDACTION_RULE_ID,
                "destination": disposition.get("destination"),
                "successors": successors,
                "successor_status": "RETAINED_UNIMPLEMENTED",
            },
        }
    if all(lifecycle.get(carrier) in {"ACTIVE_MECHANICAL", "ACTIVE_SEMANTIC"}
           for carrier in successors):
        return {
            "status": "successor_implemented",
            "rule_id": SECRET_REDACTION_RULE_ID,
            "destination": disposition.get("destination"),
            "successors": successors,
        }
    return {"status": "unavailable", "reason": "redaction_successor_state_unknown"}


def _has_archive_or_exec_magic(payload: bytes) -> bool:
    if payload.startswith((
        b"PK\x03\x04",
        b"PK\x05\x06",
        b"PK\x07\x08",
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ\x00",
        b"7z\xbc\xaf\x27\x1c",
        b"Rar!\x1a\x07",
        b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
        b"\x7fELF",
        b"MZ",
        b"\xcf\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
    )):
        return True
    return False


def _has_verified_media_or_font_magic(suffix: str, payload: bytes) -> bool:
    if suffix in {".png", ".jpg", ".jpeg"}:
        return payload.startswith(b"\x89PNG\r\n\x1a\n") or payload.startswith(b"\xff\xd8\xff")
    if suffix == ".gif":
        return payload.startswith((b"GIF87a", b"GIF89a"))
    if suffix == ".webp":
        return len(payload) >= 12 and payload[:4] == b"RIFF" and payload[8:12] == b"WEBP"
    if suffix == ".ico":
        if len(payload) < 22 or payload[:4] != b"\x00\x00\x01\x00":
            return False
        count = int.from_bytes(payload[4:6], "little")
        return 1 <= count <= 64 and len(payload) >= 6 + 16 * count
    if suffix == ".woff":
        return len(payload) >= 44 and payload.startswith(b"wOFF")
    if suffix == ".woff2":
        return len(payload) >= 48 and payload.startswith(b"wOF2")
    if suffix == ".ttf":
        return len(payload) >= 12 and payload.startswith((b"\x00\x01\x00\x00", b"true"))
    if suffix == ".otf":
        return len(payload) >= 12 and payload.startswith(b"OTTO")
    if suffix == ".emf":
        return len(payload) >= 44 and payload[:4] == b"\x01\x00\x00\x00" and payload[40:44] == b" EMF"
    if suffix == ".wmf":
        return len(payload) >= 22 and payload.startswith((b"\xd7\xcd\xc6\x9a", b"\x01\x00\x09\x00"))
    return False


def _has_native_shared_object_magic(payload: bytes) -> bool:
    if payload.startswith((
        b"\xcf\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xce",
        b"\x7fELF",
    )):
        return True
    if payload.startswith(b"\xca\xfe\xba\xbe"):
        if len(payload) < 28:
            return False
        nfat_arch = int.from_bytes(payload[4:8], "big")
        cputype = int.from_bytes(payload[8:12], "big")
        return 1 <= nfat_arch <= 8 and cputype in {7, 12, 0x01000007, 0x0100000C}
    if len(payload) >= 64 and payload[:2] == b"MZ":
        e_lfanew = int.from_bytes(payload[0x3C:0x40], "little")
        return 0x40 <= e_lfanew <= len(payload) - 4 and payload[e_lfanew:e_lfanew + 4] == b"PE\x00\x00"
    return False


def _is_managed_native_prebuild_path(relative_path: str) -> bool:
    parts = [seg for seg in relative_path.replace("\\", "/").split("/") if seg]
    if len(parts) < 3 or not parts[-1].lower().endswith(".node"):
        return False
    for idx, seg in enumerate(parts[:-2]):
        if seg == "prebuilds" and parts[idx + 1] in _MANAGED_PREBUILD_ARCH_DIRS:
            return True
    return False


def _extract_ascii_printable_text(payload: bytes) -> str:
    return "\n".join(seg.decode("ascii") for seg in _ASCII_PRINTABLE_RUN.findall(payload))


def _decode_strict_xml_or_text(raw_entry: bytes) -> tuple[str | None, str | None]:
    if raw_entry.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return None, "material_encoding_not_supported"
    if raw_entry.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            decoded = raw_entry.decode("utf-16", errors="strict")
        except UnicodeDecodeError:
            return None, "material_encoding_not_supported"
        if "\x00" in decoded:
            return None, "material_encoding_not_supported"
        return decoded, None
    try:
        decoded = raw_entry.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError:
        return None, "material_encoding_not_supported"
    if "\x00" in decoded:
        return None, "material_encoding_not_supported"
    return decoded, None


def _read_bounded_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, remaining_budget: int) -> tuple[bytes | None, str | None]:
    if remaining_budget < 0 or info.file_size > remaining_budget:
        return None, "material_size_not_supported"
    buf = bytearray()
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > remaining_budget:
                return None, "material_size_not_supported"
    return bytes(buf), None


def _validate_ooxml_xml_root(xml_text: str, expected_local_name: str, expected_ns: str | None = None) -> bool:
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return False
    try:
        root_el = ET.fromstring(xml_text)
    except ET.ParseError:
        return False
    tag = root_el.tag
    if tag.startswith("{") and "}" in tag:
        ns, local = tag[1:].split("}", 1)
    else:
        ns, local = "", tag
    if local != expected_local_name:
        return False
    if expected_ns is not None and ns != expected_ns:
        return False
    return True


def _normalize_pdf_name_tokens(region: bytes) -> bytes | None:
    invalid = False

    def _replace_name(match: re.Match[bytes]) -> bytes:
        nonlocal invalid
        body = match.group(1)
        if b"#" not in body:
            return match.group(0)
        out = bytearray(b"/")
        i = 0
        n = len(body)
        while i < n:
            if body[i:i + 1] == b"#":
                hex_pair = body[i + 1:i + 3]
                if len(hex_pair) != 2 or not re.fullmatch(rb"[0-9A-Fa-f]{2}", hex_pair):
                    invalid = True
                    return match.group(0)
                val = int(hex_pair, 16)
                if val < 0x21 or val > 0x7E or bytes([val]) in b"/<>[]()%":
                    invalid = True
                    return match.group(0)
                out.append(val)
                i += 3
            else:
                out.append(body[i])
                i += 1
        return bytes(out)

    normalized = re.sub(rb"/([^\s/<>\[\]()%]+)", _replace_name, region)
    return None if invalid else normalized


def _strip_nested_pdf_dicts(dict_inner: bytes) -> bytes | None:
    out = bytearray()
    depth = 0
    i = 0
    n = len(dict_inner)
    while i < n:
        two = dict_inner[i:i + 2]
        if two == b"<<":
            depth += 1
            i += 2
        elif two == b">>":
            if depth == 0:
                return None
            depth -= 1
            i += 2
        else:
            if depth == 0:
                out.append(dict_inner[i])
            i += 1
    if depth != 0:
        return None
    return bytes(out)


def _extract_balanced_pdf_stream_dict(payload: bytes, stream_idx: int) -> bytes | None:
    ws_trimmed_end = stream_idx
    while ws_trimmed_end > 0 and payload[ws_trimmed_end - 1:ws_trimmed_end] in {
        b" ", b"\t", b"\r", b"\n", b"\x0c", b"\x00"
    }:
        ws_trimmed_end -= 1
    if ws_trimmed_end < 4 or payload[ws_trimmed_end - 2:ws_trimmed_end] != b">>":
        return None
    close_inner_end = ws_trimmed_end - 2
    limit = max(0, close_inner_end - 65536)
    depth = 1
    i = close_inner_end - 1
    while i >= limit:
        if i > limit and payload[i - 1:i + 1] == b">>":
            depth += 1
            i -= 2
            continue
        if i > limit and payload[i - 1:i + 1] == b"<<":
            depth -= 1
            if depth == 0:
                return payload[i + 1:close_inner_end]
            i -= 2
            continue
        i -= 1
    return None


def _extract_pdf_hex_and_text_tokens(stream_bytes: bytes) -> str:
    pieces = [_extract_ascii_printable_text(stream_bytes)]
    for m in re.finditer(rb"<([0-9A-Fa-f\s]{16,})>", stream_bytes):
        hex_clean = re.sub(rb"\s+", b"", m.group(1))
        if len(hex_clean) % 2 == 1:
            hex_clean += b"0"
        try:
            raw = bytes.fromhex(hex_clean.decode("ascii"))
        except ValueError:
            continue
        if raw.startswith((b"\xfe\xff", b"\xff\xfe")):
            try:
                pieces.append(raw.decode("utf-16", errors="ignore"))
                continue
            except Exception:
                pass
        pieces.append(_extract_ascii_printable_text(raw))
    return "\n".join(p for p in pieces if p)


def _extract_pdf_text(payload: bytes) -> tuple[str | None, str | None]:
    if not payload.startswith(b"%PDF-") or b"%%EOF" not in payload[-4096:]:
        return None, "material_type_not_supported"
    total_expanded = len(payload)
    if total_expanded > _MATERIAL_SCAN_MAX_BYTES:
        return None, "material_size_not_supported"
    chunks: list[str] = [_extract_pdf_hex_and_text_tokens(payload)]
    pos = 0
    while True:
        idx = payload.find(b"stream", pos)
        if idx == -1:
            break
        before_ok = idx == 0 or payload[idx - 1:idx] in {b" ", b"\t", b"\r", b"\n", b"\x0c", b"\x00", b">"}
        after_nl = payload[idx + 6:idx + 8] == b"\r\n" or payload[idx + 6:idx + 7] in {b"\n", b"\r"}
        if not (before_ok and after_nl):
            pos = idx + 6
            continue
        non_stream_slice = _normalize_pdf_name_tokens(payload[pos:idx])
        if non_stream_slice is None or re.search(rb"/Encrypt\b", non_stream_slice):
            return None, "material_type_not_supported"
        end_idx = payload.find(b"endstream", idx + 7)
        if end_idx == -1:
            return None, "material_type_not_supported"
        raw_dict = _extract_balanced_pdf_stream_dict(payload, idx)
        if raw_dict is None:
            return None, "material_type_not_supported"
        norm_dict = _normalize_pdf_name_tokens(raw_dict)
        if norm_dict is None:
            return None, "material_type_not_supported"
        if re.search(rb"/(?:Crypt|DecodeParms|DP)\b", norm_dict):
            return None, "material_type_not_supported"
        top_dict = _strip_nested_pdf_dicts(norm_dict)
        if top_dict is None or re.search(rb"/F\b", top_dict):
            return None, "material_type_not_supported"
        filter_key_count = len(re.findall(rb"/Filter\b", top_dict))
        filters: list[bytes] = []
        if filter_key_count > 1:
            return None, "material_type_not_supported"
        if filter_key_count == 1:
            fm = re.search(rb"/Filter\s*(?:/([^\s/<>\[\]()%]+)|\[\s*([^\]]*)\])", top_dict)
            if fm is None:
                return None, "material_type_not_supported"
            if fm.group(1) is not None:
                filters = [fm.group(1)]
            else:
                arr_body = fm.group(2).strip()
                if not arr_body or not re.fullmatch(rb"(?:/[^\s/<>\[\]()%]+\s*)+", arr_body):
                    return None, "material_type_not_supported"
                filters = re.findall(rb"/([^\s/<>\[\]()%]+)", arr_body)
        data_start = idx + (8 if payload[idx + 6:idx + 8] == b"\r\n" else 7)
        raw_stream = payload[data_start:end_idx]
        if raw_stream.endswith(b"\r\n"):
            raw_stream = raw_stream[:-2]
        elif raw_stream.endswith((b"\n", b"\r")):
            raw_stream = raw_stream[:-1]
        if not filters:
            chunks.append(_extract_pdf_hex_and_text_tokens(raw_stream))
        elif filters == [b"FlateDecode"]:
            remaining = _MATERIAL_SCAN_MAX_BYTES - total_expanded
            if remaining <= 0:
                return None, "material_size_not_supported"
            try:
                decomp = zlib.decompressobj()
                inflated = decomp.decompress(raw_stream, remaining + 1)
                if decomp.unconsumed_tail or len(inflated) > remaining:
                    return None, "material_size_not_supported"
                inflated += decomp.flush()
                if len(inflated) > remaining:
                    return None, "material_size_not_supported"
            except zlib.error:
                return None, "material_type_not_supported"
            total_expanded += len(inflated)
            chunks.append(_extract_pdf_hex_and_text_tokens(inflated))
        elif filters == [b"DCTDecode"] and raw_stream.startswith(b"\xff\xd8\xff"):
            chunks.append(_extract_ascii_printable_text(raw_stream))
        else:
            return None, "material_type_not_supported"
        pos = end_idx + 9
    tail_non_stream = _normalize_pdf_name_tokens(payload[pos:])
    if tail_non_stream is None or re.search(rb"/Encrypt\b", tail_non_stream):
        return None, "material_type_not_supported"
    return "\n".join(c for c in chunks if c), None


def _extract_ooxml_text(payload: bytes, outer_suffix: str) -> tuple[str | None, str | None]:
    required_prefix = _MATERIAL_OOXML_REQUIRED_PREFIX.get(outer_suffix)
    if not required_prefix:
        return None, "material_type_not_supported"
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            infos = zf.infolist()
            if not infos or len(infos) > _MATERIAL_OOXML_MAX_ENTRIES:
                return None, "material_type_not_supported"
            total_uncompressed = 0
            chunks: list[str] = []
            content_types_valid = False
            root_rels_valid = False
            has_package_part = False
            for info in infos:
                if info.is_dir():
                    continue
                if info.flag_bits & 0x1:
                    return None, "material_type_not_supported"
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    return None, "material_type_not_supported"
                inner_name = info.filename.replace("\\", "/")
                if inner_name.startswith("/") or "//" in inner_name:
                    return None, "material_type_not_supported"
                parts = [seg for seg in inner_name.split("/") if seg]
                if not parts or "." in parts or ".." in parts:
                    return None, "material_type_not_supported"
                if inner_name.startswith(required_prefix):
                    has_package_part = True
                inner_path = Path(inner_name)
                inner_suffix = inner_path.suffix.lower()
                if inner_suffix in _MATERIAL_OOXML_FORBIDDEN_INNER_SUFFIXES or inner_path.name.lower() == "vbaproject.bin":
                    return None, "material_type_not_supported"
                remaining = _MATERIAL_SCAN_MAX_BYTES - total_uncompressed
                raw_entry, read_err = _read_bounded_zip_entry(zf, info, remaining)
                if read_err is not None or raw_entry is None:
                    return None, read_err or "material_size_not_supported"
                total_uncompressed += len(raw_entry)
                if _has_archive_or_exec_magic(raw_entry):
                    return None, "material_type_not_supported"
                if (
                    inner_suffix in _MATERIAL_OOXML_TEXT_SUFFIXES
                    or inner_path.name in {"[Content_Types].xml", ".rels"}
                    or inner_path.name.endswith(".rels")
                ):
                    decoded_text, enc_err = _decode_strict_xml_or_text(raw_entry)
                    if enc_err is not None or decoded_text is None:
                        return None, enc_err or "material_encoding_not_supported"
                    if inner_suffix in {".xml", ".rels", ".vml"} or inner_path.name.endswith(".rels") or inner_path.name == "[Content_Types].xml":
                        upper_entry = decoded_text.upper()
                        if "<!DOCTYPE" in upper_entry or "<!ENTITY" in upper_entry:
                            return None, "material_type_not_supported"
                    if inner_name == "[Content_Types].xml":
                        if not _validate_ooxml_xml_root(
                            decoded_text,
                            "Types",
                            "http://schemas.openxmlformats.org/package/2006/content-types",
                        ):
                            return None, "material_type_not_supported"
                        content_types_valid = True
                    elif inner_name == "_rels/.rels":
                        if not _validate_ooxml_xml_root(
                            decoded_text,
                            "Relationships",
                            "http://schemas.openxmlformats.org/package/2006/relationships",
                        ):
                            return None, "material_type_not_supported"
                        root_rels_valid = True
                    chunks.append(decoded_text)
                elif inner_suffix in _MATERIAL_OOXML_MEDIA_SUFFIXES and _has_verified_media_or_font_magic(
                    inner_suffix, raw_entry
                ):
                    chunks.append(_extract_ascii_printable_text(raw_entry))
                else:
                    return None, "material_type_not_supported"
            if not (content_types_valid and root_rels_valid and has_package_part):
                return None, "material_type_not_supported"
            return "\n".join(chunks), None
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return None, "material_type_not_supported"


def _bounded_material_observation(
    target: Path,
    relative_paths: list[str],
    *,
    secret_revision_digest: str | None = None,
) -> dict:
    """Inspect only enumerated Audit text materials and emit redacted facts."""
    if secret_revision_digest is not None:
        redaction_state = {
            "status": "resolved",
            "rule_id": SECRET_REDACTION_RULE_ID,
            "revision_digest": secret_revision_digest,
        }
    else:
        redaction_state = _secret_redaction_material_state()
    revision = redaction_state.get("revision_digest")
    if not isinstance(revision, str) or not HEX64.fullmatch(revision):
        revision = None
    records: list[dict] = []
    findings: list[dict] = []
    unavailable: list[dict] = []
    truncated = False
    root = target if target.is_dir() else target.parent
    for relative in sorted(set(relative_paths)):
        path = root / relative
        if path.is_symlink():
            unavailable.append({"path": relative, "reason": "symlink_not_supported"})
            continue
        suffix = path.suffix.lower()
        is_text_candidate = path.name in _MATERIAL_TEXT_NAMES or suffix in _MATERIAL_TEXT_SUFFIXES
        is_ooxml_candidate = suffix in _MATERIAL_OOXML_SUFFIXES
        is_pdf_candidate = suffix == ".pdf"
        is_media_or_font_candidate = suffix in _VERIFIED_MEDIA_OR_FONT_SUFFIXES
        is_prebuild_candidate = _is_managed_native_prebuild_path(relative)
        if not (
            is_text_candidate
            or is_ooxml_candidate
            or is_pdf_candidate
            or is_media_or_font_candidate
            or is_prebuild_candidate
        ):
            unavailable.append({
                "path": relative,
                "reason": "material_type_not_supported",
            })
            continue
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(root.resolve(strict=True))
            payload = resolved.read_bytes()
        except (OSError, ValueError):
            unavailable.append({"path": relative, "reason": "material_unavailable"})
            continue
        digest = hashlib.sha256(payload).hexdigest()
        if len(payload) > _MATERIAL_SCAN_MAX_BYTES:
            unavailable.append({
                "path": relative,
                "reason": "material_size_not_supported",
                "content_sha256": digest,
            })
            continue
        if is_ooxml_candidate:
            extracted_text, ooxml_err = _extract_ooxml_text(payload, suffix)
            if ooxml_err is not None or extracted_text is None:
                entry = {"path": relative, "reason": ooxml_err or "material_type_not_supported"}
                if ooxml_err in {"material_size_not_supported", "material_encoding_not_supported"}:
                    entry["content_sha256"] = digest
                unavailable.append(entry)
                continue
            text = extracted_text
        elif is_pdf_candidate:
            extracted_pdf, pdf_err = _extract_pdf_text(payload)
            if pdf_err is not None or extracted_pdf is None:
                entry = {"path": relative, "reason": pdf_err or "material_type_not_supported"}
                if pdf_err == "material_size_not_supported":
                    entry["content_sha256"] = digest
                unavailable.append(entry)
                continue
            text = extracted_pdf
        elif is_media_or_font_candidate:
            if _has_archive_or_exec_magic(payload) or not _has_verified_media_or_font_magic(suffix, payload):
                unavailable.append({
                    "path": relative,
                    "reason": "material_type_not_supported",
                })
                continue
            text = _extract_ascii_printable_text(payload)
        elif is_prebuild_candidate:
            if not _has_native_shared_object_magic(payload):
                unavailable.append({
                    "path": relative,
                    "reason": "material_type_not_supported",
                })
                continue
            text = _extract_ascii_printable_text(payload)
        else:
            try:
                text = payload.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                unavailable.append({
                    "path": relative,
                    "reason": "material_encoding_not_supported",
                    "content_sha256": digest,
                })
                continue
        classifications: list[str] = []
        placeholder_matches = list(_PLACEHOLDER_PATTERN.finditer(text))
        sensitive_matches = list(_CREDENTIAL_SHAPED_PATTERN.finditer(text))
        if placeholder_matches:
            classifications.append("placeholder-or-synthetic")
        if sensitive_matches:
            classifications.append("credential-shaped-or-sensitive")
        if not classifications:
            classifications.append("no-sensitive-shape-observed")
        records.append({
            "path": relative,
            "content_sha256": digest,
            "classifications": classifications,
            "placeholder_or_synthetic_match_present": bool(placeholder_matches),
            "credential_shaped_or_sensitive_match_present": bool(sensitive_matches),
        })
        for match in sensitive_matches:
            if len(findings) >= _MATERIAL_FINDING_LIMIT:
                truncated = True
                break
            line = text.count("\n", 0, match.start()) + 1
            summary = "credential-shaped or sensitive material exists; matched value redacted"
            summary = summary[:_MATERIAL_FINDING_TEXT_LIMIT]
            findings.append({
                "canonical_rule_id": SECRET_REDACTION_RULE_ID,
                "location": {"path": relative, "line": line},
                "content_sha256": digest,
                "category": "credential-shaped-or-sensitive",
                "match_present": True,
                "forensic_reference": f"sha256:{digest}#L{line}",
                "summary": summary,
                "summary_char_count": len(summary),
                "summary_limit": _MATERIAL_FINDING_TEXT_LIMIT,
                "truncated": False,
                "redaction_rule_version": (
                    f"{SECRET_REDACTION_RULE_ID}@{revision}" if revision else None
                ),
                "redaction_applied": True,
            })
        if truncated:
            break
    redaction_authority_status = redaction_state.get("status")
    redaction_capability_gap = redaction_state.get("capability_gap")
    if not isinstance(redaction_capability_gap, dict):
        redaction_capability_gap = None
    # 已退出编号的承接者未实现时，缺口归 Audit 侧能力：不伪装成目标证据缺失
    # （那等于继续索要已退出规则的材料），也不静默跳过——缺口随本 payload 与
    # 运行级 warnings 显式披露。未知或不可用权威状态仍失败关闭。
    status = "PASS"
    if unavailable or (
        revision is None
        and redaction_authority_status
        not in {"retired_unimplemented", "successor_implemented"}
    ):
        status = "EVIDENCE_MISSING"
    return {
        "scanner": {
            "method_id": CHECKER_METHOD_ID,
            "version": CHECKER_VERSION,
        },
        "scope": "enumerated-audit-text-materials-only",
        "status": status,
        "paths": records,
        "path_count": len(records),
        "unavailable": unavailable,
        "findings": findings,
        "finding_count": len(findings),
        "finding_limit": _MATERIAL_FINDING_LIMIT,
        "truncated": truncated,
        "credential_shaped_or_sensitive_match_present": bool(findings),
        "absence_claim_scope": "scanned_paths_only",
        "redaction_rule_version": (
            f"{SECRET_REDACTION_RULE_ID}@{revision}" if revision else None
        ),
        "redaction_applied": bool(findings),
        "redaction_authority_status": redaction_authority_status,
        "redaction_capability_gap": redaction_capability_gap,
    }


def _scan(
    target: Path,
    *,
    secret_revision_digest: str | None = None,
    excluded_paths: set[Path] | None = None,
) -> dict:
    result = {
        "skill_files": [],
        "agent_files": [],
        "script_files": [],
        "manifest_files": [],
        "material_files": [],
    }
    walk_root = target if target.is_dir() else target.parent
    excluded = {path.resolve() for path in (excluded_paths or set())}
    for root, dirs, files in os.walk(walk_root):
        retained_dirs = []
        for dirname in dirs:
            if dirname in {
                ".git",
                ".pytest_cache",
                "node_modules",
                "__pycache__",
                ".codex",
                ".release-skill",
                ".workbuddy",
                ".qoder",
                ".artifact-graph",
                ".skill-failure-auditor",
                ".glaf4-dev",
                ".runs",
                ".evidence",
                "_scratch",
            }:
                continue
            path = Path(root) / dirname
            if path.is_symlink():
                result["material_files"].append(
                    path.relative_to(walk_root).as_posix()
                )
                continue
            retained_dirs.append(dirname)
        dirs[:] = retained_dirs
        for filename in files:
            if filename == ".DS_Store" or filename.endswith((".pyc", ".pyo")):
                continue
            path = Path(root) / filename
            if path.resolve() in excluded:
                continue
            if target.is_file() and path != target:
                continue
            rel = path.relative_to(walk_root).as_posix()
            result["material_files"].append(rel)
            if filename == "SKILL.md": result["skill_files"].append(rel)
            elif filename.endswith((".py", ".sh")): result["script_files"].append(rel)
            elif filename.endswith(".md") and "agent" in filename.lower(): result["agent_files"].append(rel)
            elif filename == "manifest.json" or filename.endswith(".plugin.json"): result["manifest_files"].append(rel)
    result["material_security"] = _bounded_material_observation(
        target,
        result["material_files"],
        secret_revision_digest=secret_revision_digest,
    )
    return result


def _parse_frontmatter(content: str) -> tuple[dict | None, str | None]:
    """解析 YAML frontmatter，返回 (data, error)。最小实现：只支持简单键值对。"""
    lines = content.split("\n")
    if not lines or not FRONTMATTER_BOUNDARY.match(lines[0]):
        return None, "no_frontmatter_boundary"
    end_idx = None
    for i in range(1, len(lines)):
        if FRONTMATTER_BOUNDARY.match(lines[i]):
            end_idx = i
            break
    if end_idx is None:
        return None, "unclosed_frontmatter"
    fm_lines = lines[1:end_idx]
    data = {}
    for line in fm_lines:
        raw_line = line
        line = line.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if raw_line[:1].isspace():
            return None, "unsupported_nested_frontmatter"
        if ":" not in line:
            return None, "malformed_frontmatter_line"
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if not key:
            return None, "empty_frontmatter_key"
        if key in data:
            return None, f"duplicate_key:{key}"
        if value.startswith('"') != value.endswith('"'):
            return None, f"unclosed_quote:{key}"
        if value.startswith("'") != value.endswith("'"):
            return None, f"unclosed_quote:{key}"
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        elif value.startswith("'") and value.endswith("'"):
            value = value[1:-1]
        elif value.lower() in ("true", "yes"):
            value = True
        elif value.lower() in ("false", "no"):
            value = False
        elif value.isdigit():
            value = int(value)
        data[key] = value
    if not isinstance(data, dict):
        return None, "frontmatter_not_mapping"
    return data, None


def _extract_family_from_path(rel_path: str, target: Path) -> str:
    """从相对路径和目标目录提取 family 名称。

    - 如果 SKILL.md 在子目录中（如 `family/SKILL.md`），family 是第一级目录
    - 如果 SKILL.md 在目标根目录（如 `SKILL.md`），family 是目标目录名
    - 宿主缓存、发布配置等隐藏目录不是技能族
    """
    parts = Path(rel_path).parts
    if len(parts) > 1:
        first = parts[0]
        if first.startswith(".") or first in {".codex", ".release-skill"}:
            return ""
        return first
    name = target.name
    if name.startswith("."):
        return ""
    return name


def _check(rule_id: str, scan: dict, target: Path) -> dict:
    """执行单条规则检查，返回 {status, evidence}。"""
    if rule_id == "structure:skills-exist":
        has_skills = len(scan["skill_files"]) > 0
        return {"status": "PASS" if has_skills else "FAIL",
                "evidence": {"skill_files": scan["skill_files"], "count": len(scan["skill_files"])}}

    if rule_id == "structure:skill-frontmatter-exists":
        evidence = []
        all_have = True
        for rel in scan["skill_files"]:
            content = (target / rel).read_text(encoding="utf-8")
            has_fm = bool(re.search(r"^---\s*$", content, re.MULTILINE) and
                         content.index("---") == 0 and
                         content.count("---") >= 2)
            evidence.append({"file": rel, "has_frontmatter": has_fm})
            if not has_fm:
                all_have = False
        return {"status": "PASS" if all_have else "FAIL", "evidence": {"files": evidence}}

    if rule_id == "structure:skill-frontmatter-valid":
        evidence = []
        all_valid = True
        for rel in scan["skill_files"]:
            content = (target / rel).read_text(encoding="utf-8")
            data, error = _parse_frontmatter(content)
            valid = error is None and isinstance(data, dict)
            evidence.append({"file": rel, "valid": valid, "error": error})
            if not valid:
                all_valid = False
        return {"status": "PASS" if all_valid else "FAIL", "evidence": {"files": evidence}}

    if rule_id == "structure:skill-name-present":
        evidence = []
        all_present = True
        for rel in scan["skill_files"]:
            content = (target / rel).read_text(encoding="utf-8")
            data, error = _parse_frontmatter(content)
            has_name = error is None and isinstance(data, dict) and "name" in data and data["name"]
            evidence.append({"file": rel, "has_name": has_name, "error": error})
            if not has_name:
                all_present = False
        return {"status": "PASS" if all_present else "FAIL", "evidence": {"files": evidence}}

    if rule_id == "structure:skill-description-present":
        evidence = []
        all_present = True
        for rel in scan["skill_files"]:
            content = (target / rel).read_text(encoding="utf-8")
            data, error = _parse_frontmatter(content)
            has_desc = error is None and isinstance(data, dict) and "description" in data and data["description"]
            evidence.append({"file": rel, "has_description": has_desc, "error": error})
            if not has_desc:
                all_present = False
        return {"status": "PASS" if all_present else "FAIL", "evidence": {"files": evidence}}

    if rule_id == "structure:entry-count":
        # 入口技能：frontmatter 有非空 name、不是内部技能且没有显式禁止用户调用。
        entry_count = 0
        evidence = []
        for rel in scan["skill_files"]:
            content = (target / rel).read_text(encoding="utf-8")
            data, error = _parse_frontmatter(content)
            name = data.get("name") if isinstance(data, dict) else None
            is_internal = isinstance(data, dict) and data.get("internal") is True
            user_invocable = data.get("user-invocable") if isinstance(data, dict) else None
            is_entry = bool(
                error is None
                and isinstance(name, str)
                and name.strip()
                and not is_internal
                and user_invocable is not False
            )
            if is_entry:
                entry_count += 1
            evidence.append({
                "file": rel,
                "is_entry": is_entry,
                "is_internal": is_internal,
                "user_invocable": user_invocable,
                "error": error,
            })
        return {"status": "PASS" if entry_count > 0 else "FAIL",
                "evidence": {"entry_count": entry_count, "files": evidence}}

    if rule_id == "naming:family-name-format":
        families = set()
        evidence = []
        all_valid = True
        for rel in scan["skill_files"]:
            family = _extract_family_from_path(rel, target)
            if family and family not in families:
                families.add(family)
                valid = bool(FAMILY_NAME_RE.match(family))
                evidence.append({"family": family, "valid": valid})
                if not valid:
                    all_valid = False
        if not families:
            return {"status": "FAIL", "evidence": {"reason": "no_families_found"}}
        return {"status": "PASS" if all_valid else "FAIL", "evidence": {"families": evidence}}

    if rule_id == "visibility:internal-not-user-invocable":
        # 检查是否有内部技能同时标记为 user-invocable: true
        violations = []
        evidence = []
        parse_errors = []
        for rel in scan["skill_files"]:
            content = (target / rel).read_text(encoding="utf-8")
            data, error = _parse_frontmatter(content)
            if error or not isinstance(data, dict):
                evidence.append({"file": rel, "parsed": False, "error": error})
                parse_errors.append({"file": rel, "error": error})
                continue
            # 检查是否为内部技能
            is_internal = data.get("internal") is True or data.get("internal") == "true"
            user_invocable = data.get("user-invocable") is True or data.get("user-invocable") == "true"
            has_violation = is_internal and user_invocable
            evidence.append({"file": rel, "is_internal": is_internal, "user_invocable": user_invocable,
                           "violation": has_violation})
            if has_violation:
                violations.append(rel)
        if parse_errors:
            return {
                "status": "NOT_RUN",
                "evidence": {"reason": "frontmatter_unavailable", "parse_errors": parse_errors, "files": evidence},
            }
        return {"status": "FAIL" if violations else "PASS",
                "evidence": {"violations": violations, "files": evidence}}

    # --- 四条 scope 规则（FM-03 残留标注）---
    # 下列四条分支对 conformance_check.py 兼容入口是死代码，刻意保留不删除：
    # 1. 四条 scope 规则的 applicability 分别为 single_skill / family_source /
    #    release_artifact / project_adoption（见 0.1.27-candidate
    #    refs/applicable-rules.json），本入口的 run_conformance_check 只处理
    #    applicability ∈ {"all", "skill"} 的规则，四类目标由
    #    conformance_workflow.py 按显式 target_type 专属分支承担
    #    （scope:*-complete 的按 target 类型语义在 conformance_workflow.py
    #    L2021-2046 附近，含 project_adoption 的 Foundation 采用完整性校验）。
    # 2. 保留分支以防规则投影回归到本入口时 fail-closed（返回 FAIL 而非误放行）。
    # 3. 本入口只审计 skill 目标，此处出现的目标类型规则不得在此混入错误分母。
    # --- 四条 scope 规则：fail-closed，通过正常 ruleCategories 执行 ---
    if rule_id == "scope:single-skill-complete":
        has_skills = len(scan.get("skill_files", [])) > 0
        return {"status": "PASS" if has_skills else "FAIL",
                "evidence": {"skill_files": scan.get("skill_files", []), "count": len(scan.get("skill_files", []))}}

    if rule_id == "scope:family-source-complete":
        family_files = (
            [f for f in scan.get("script_files", []) if "plugin-src" in f or "spec" in f]
            + scan.get("manifest_files", [])
            + scan.get("skill_files", [])
        )
        return {"status": "PASS" if family_files else "FAIL",
                "evidence": {"family_files": family_files, "count": len(family_files)}}

    if rule_id == "scope:release-artifact-complete":
        artifact_files = scan.get("manifest_files", [])
        return {"status": "PASS" if artifact_files else "FAIL",
                "evidence": {"artifact_files": artifact_files, "count": len(artifact_files)}}

    if rule_id == "scope:project-adoption-present":
        adoption_files = scan.get("skill_files", []) + scan.get("manifest_files", [])
        return {"status": "PASS" if adoption_files else "FAIL",
                "evidence": {"adoption_files": adoption_files, "count": len(adoption_files)}}

    return {"status": "EVIDENCE_MISSING", "evidence": {"reason": "unknown_checker", "rule_id": rule_id}}


def run_conformance_check(target_path: str, project_root: str, spec_version_ref: str | None = None,
                          spec_package: str | None = None, test_fixture: bool = False,
                          output_path: str | None = None) -> dict:
    target, root = Path(target_path).resolve(), Path(project_root).resolve()
    if not target.exists(): return _blocked("TARGET_NOT_FOUND", target=target_path)
    if output_path:
        resolved = Path(output_path).resolve()
        try: resolved.relative_to(root)
        except ValueError: return _blocked("OUTPUT_OUTSIDE_AUTHORIZED_ROOT", target=target_path)
        output = resolved
    else: output = None
    active_release: dict | None = None
    if spec_package:
        index, manifest, error, active_release = _validate_package(Path(spec_package).resolve(), test_fixture, target)
        if error: return _blocked(error, index, target_path)
        self_audit = index.get("selfAudit") is True
    else:
        if test_fixture:
            return _blocked("SPEC_PACKAGE_NOT_TEST_FIXTURE", target=target_path)
        try:
            index, manifest, _ = _load_bundled_rules()
        except ValueError as exc:
            return _blocked(str(exc), target=target_path)
        self_audit = False
    if manifest.get("checkerMethodId") != CHECKER_METHOD_ID:
        return _blocked("UNKNOWN_CHECKER", index, target_path)
    scan, results = _scan(
        target,
        excluded_paths={output} if output is not None else None,
    ), []
    for category in manifest.get("ruleCategories", []):
        for rule in category.get("rules", []):
            # 该兼容入口只审计 skill；四类目标由 conformance_workflow.py
            # 按显式 target_type 过滤和执行，不能在这里混入错误分母。
            if rule.get("applicability") not in {"all", "skill"}:
                continue
            rule_id = rule.get("ruleId", "unknown")
            expected = rule.get("revisionDigest")
            actual = _digest({k: v for k, v in rule.items() if k != "revisionDigest"})
            if set(rule) != RULE_FIELDS or not HEX64.fullmatch(str(expected)):
                outcome = {"status": "NOT_RUN", "evidence": {"reason": "invalid_rule_definition"}}
            elif expected != actual:
                outcome = {"status": "BLOCKED", "evidence": {"reason": "rule_revision_digest_mismatch"}}
            else:
                try:
                    outcome = _check(rule_id, scan, target)
                except Exception as exc:
                    outcome = {"status": "NOT_RUN", "evidence": {"reason": "checker_exception", "exception_type": type(exc).__name__}}
            results.append({"rule_id": rule_id, "rule_revision_digest": expected or "", **outcome})
    counts = {key: sum(r["status"] == label for r in results) for key, label in
              {"pass":"PASS", "fail":"FAIL", "not_run":"NOT_RUN", "blocked":"BLOCKED", "evidence_missing":"EVIDENCE_MISSING"}.items()}
    counts["total"] = len(results)
    material_security = scan.get("material_security", {})
    material_status = material_security.get("status")
    material_capability_gap = material_security.get("redaction_capability_gap")
    # 只有真正的材料证据缺失才劫持运行结论；已退出编号的能力缺口不改写结论
    # （不向目标索要已退出规则的材料），但必须在 warnings 里显式披露。
    if material_status == "EVIDENCE_MISSING":
        status, error_code = "FAILED", "MATERIAL_SCAN_EVIDENCE_MISSING"
    elif counts["blocked"]:
        status, error_code = "BLOCKED", "RULE_BLOCKED"
    elif not counts["total"]:
        status, error_code = "FAILED", "RULE_MANIFEST_EMPTY"
    elif counts["evidence_missing"]:
        status, error_code = "FAILED", "RULE_EVIDENCE_MISSING"
    elif counts["not_run"]:
        status, error_code = "FAILED", "RULE_NOT_RUN"
    elif counts["fail"]:
        status, error_code = "FAILED", "RULE_FAILED"
    else:
        status, error_code = "SUCCEEDED", ""
    warnings = (
        [{"code": "MATERIAL_REDACTION_CAPABILITY_GAP", **material_capability_gap}]
        if isinstance(material_capability_gap, dict)
        else []
    )
    result = {"status": status, "summary": "规范检查通过" if status == "SUCCEEDED" else "规范检查失败",
              "error_code": error_code, "counts": counts,
              "rule_results": results,
              "scan_summary": scan, "input_summary": {"target": target.name, "target_is_relative": True},
              "rule_release_summary": {
                  "release_id": (active_release or {}).get("release_id", ""),
                  "release_digest": (active_release or {}).get("release_digest", ""),
                  "rule_manifest_digest": "",
              },
              "checker_summary": _checker_summary(), "warnings": warnings, "blocked_reason": "",
              "test_fixture": index.get("test_fixture") is True,
              "self_audit": self_audit,
              # 只表示正式 active 批准链已建立；不是业务 PASS，也不是发布授权。
              "publication_eligible": active_release is not None}
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result



def publication_consumption_error(result: dict) -> str | None:
    """发布门禁消费前的固定拒绝规则；测试夹具结果永不具备发布资格。"""
    if result.get("test_fixture") is True or result.get("publication_eligible") is False:
        return "TEST_FIXTURE_RESULT_NOT_PUBLISHABLE"
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("target_path"); parser.add_argument("--project-root", default="."); parser.add_argument("--spec-version")
    parser.add_argument("--spec-package"); parser.add_argument("--test-fixture", action="store_true"); parser.add_argument("--output")
    args = parser.parse_args()
    result = run_conformance_check(args.target_path, args.project_root, args.spec_version, args.spec_package, args.test_fixture, args.output)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["status"] == "SUCCEEDED" else 2 if result["status"] == "BLOCKED" else 1)


if __name__ == "__main__": main()
