# Skill Family Audit

技能族静态规范符合性审阅、发布治理材料静态审查与四平台静态投影的唯一公开发布源。

当前版本 `1.1.70` 是尚未批准的本地修订候选，不声明为稳定发布。候选批准不等于 Release Skill 计划批准、生产发布确认或任何远端写入授权。候选标记只说明品质与批准状态，不影响可用的只读检查；若存在真实依赖缺失、输入不合法或适用结论缺失，系统仍会如实报告相关问题。

## 当前能力与运行时基线

本插件提供 `help`、`setup` 与 `quickstart` 三个公开人类入口，并包含 `skill-family-audit:conformance-audit`（规范符合性审计）与 `skill-family-audit:release-audit`（发布治理静态审计）两个公开业务方法：

- **调用方式与分诊边界**：两个业务方法均可按方法 ID 直接调用，无需强制经过 `quickstart`；`quickstart` 仅负责请求分诊、证据集合派生绑定与完整档（`full`）多阶段审阅衔接。对已指明路径的目标项目执行普通规范检查时，默认采用零语义模型调用的经济档（`economy`），无需用户手工准备证据集合 JSON 或临时目录。
- **通用多技能族目标适配**：一致性审计与发布审计原生支持含 `1..N` 个逻辑技能的任意插件或技能族目标，市场名称、插件选择器与入口路径均从受检目标实测观察中读取，不硬编码 Audit 自身身份。
- **自包含离线运行时**：两个方法通过随包受管的 `Foundation 0.39.2` Quickstart Profile v2 闭包创建 `Task`、封装 `Result` 并校验消费者 Schema（公开 Contracts 契约版本为 `1.23.0`）。专业提供方基准描述以当前平台清单或 `plugin-src/manifest.json` 的 `professionalProviders` 为唯一来源（Foundation 工程检查基准 `0.23.0`、发布治理 `0.9.23`、制品关系 `0.14.0`、方法注册 `0.3.0`、公开知识站 `0.5.0`），使用随包内置的 `semver@7.8.5` 对比证明版本与清单基准，全程离线运行，不访问外部工作区、包管理缓存或网络。
- **四平台静态投影支持**：Claude Code、Codex、Kimi Code 与 WorkBuddy 各自拥有自包含静态平台投影，支持状态以 `spec/platforms/support-matrix.json` 为唯一真源（其中 Claude Code 与 Codex 为 `host_smoke_verified`，Kimi Code 与 WorkBuddy 为 `manual_unverified`，`stableClaimAllowed` 为 `false`）。

## 阶段演进与已知契约边界归档

### 历史阶段记录（`1.1.10` 与 `1.1.5`）

- **`1.1.10` 专业证明接线记录**：确立专业检查基准与工程自身采用版本（`candidate-only` 合同线）分开管理的原则；完成 `SFA-WIRING-001` 静态专业结论消费与 `SFA-NETSEC-001` 静态引用核读源码接线（适用性取决于受检目标是否含外部网络行为、Foundation 公共能力采用或编排器接线，未激活时保持 `NOT_APPLICABLE`），`SFA-WIRING-002` 保持待实现。
- **`1.1.5` 派生同步与审阅纪律记录**：固化 `plugin-src/manifest.json` 单一版本真源与 `--sync-version-derivatives` 机械派生机制，补齐跨提供方差异分诊、个案事实边界与缺证入口指引，并将规则库存确立为规则唯一真源。

### 上游待确认契约与义务登记说明（非受检目标违规）

以下条目属于跨仓库待确认的专业方接口契约或规则治理留存项，不计为受检技能族违规：

- **依赖上游提供方契约的 `NOT_PROVEN` 义务**：
  - `SFA-ARTIFACT-002`（对象清单、关系与调用方式承接契约，承接方 `artifact-graph` / `artifact-chain-assistant`）：维持既有 `static_scan` 与 `schema_validation` 机械检查，对应义务记为 `NOT_PROVEN`；
  - `SFA-ARTIFACT-005`（方法正式契约与注册描述同步核查，承接方 Foundation / Registry）：维持既有 `static_scan` 与 `digest_verification` 机械检查，对应义务记为 `NOT_PROVEN`；
  - `SFA-ARTIFACT-024`（未公开内部节点关系覆盖，承接方 `artifact-graph` / Registry）：维持既有 `schema_validation` 与 `digest_verification` 机械检查，对应义务记为 `NOT_PROVEN`。
  - 口径说明：`NOT_PROVEN` 仅登记审计方法自身的覆盖状态，不代表受检目标违规或能力缺失。`SFA-MIGRATE-017` 已随治理裁决确认为纯静态扫描与语义审阅，不列为缺口；`SFA-ARTIFACT-006`、`SFA-ARTIFACT-026`、`SFA-ARTIFACT-033` 与 `SFA-BRIDGE-001` 已由四平台投影契约与能力档案完整覆盖。
- **待裁定与分阶段落账编号**：`SFA-INTERNAL-003`、`SFA-WORKER-003`、`SFA-PROGRAM-003`、`SFA-PROGRAM-004`、`SFA-CONTEXT-030`、`SFA-ARTIFACT-011` 处于退出当前执行集待落账状态，不运行旧检查、不计入符合率；`SFA-DATASEC-001/002`、`SFA-SECRET-001/002` 与 `SFA-NETSEC-001` 按既有存在性核验管理，不构成候选发布阻断。

## 安装

<!-- release-skill:capability:safe-first-command -->

本项目是多宿主插件技能族而非 npm 库，不支持通过 `npm install` 安装。当公开仓库已生成对应版本的 Git 标签与 GitHub Release、且 `skill-family-hub` 已收录该版本后，Codex 用户可通过以下只读市场注册与插件安装命令接入：

```sh
codex plugin marketplace add ifoohoo/skill-family-hub --json
codex plugin add skill-family-audit@skill-family-hub --json
# 安装后可在 Codex 会话中先调用 skill-family-audit:help 查看入口与能力目录。
```

源工作区内已构建的四平台静态投影路径如下（仅供本地核验载荷，未批准发布前不代表公开可安装版本）：

```text
dist/candidate/1.1.70/platforms/<platform>
```

四个平台目录均为静态自包含投影。Kimi Code 仅支持人工安装或会话级 `--skills-dir` 加载；可选会话探针未执行或失败时记为 `manual_unverified`，不阻断候选发布。

### WorkBuddy 候选离线打包与本地安装

如需在本地验证冻结候选的 WorkBuddy 投影，可在私有工作区调用构建器导出离线市场容器与 ZIP 包（`--offline-output` 须指向仓库外尚不存在的目录）：

```sh
python3 packages/skill-family-audit/scripts/build/build_platform_packages.py \
  --package-workbuddy-offline \
  --frozen-candidate "<已冻结候选根>" \
  --offline-output "<尚不存在的仓外目录>"
```

命令会在输出目录生成 `workbuddy-marketplace/` 与对应版本 ZIP 包。解压后可通过 macOS WorkBuddy 官方 CLI 注册本地市场并安装插件（请将占位路径替换为实际解压目录）：

```sh
CODEBUDDY_CONFIG_DIR="$HOME/.workbuddy" CODEBUDDY_FORCE_LITE_WB_BUNDLE=1 \
  "/Applications/WorkBuddy.app/Contents/Resources/app.asar.unpacked/cli/bin/codebuddy" \
  plugin marketplace add "<实际解压目录>/workbuddy-marketplace"
CODEBUDDY_CONFIG_DIR="$HOME/.workbuddy" CODEBUDDY_FORCE_LITE_WB_BUNDLE=1 \
  "/Applications/WorkBuddy.app/Contents/Resources/app.asar.unpacked/cli/bin/codebuddy" \
  plugin install skill-family-audit@skill-family-audit-workbuddy-local --scope user
```

离线容器仅服务本地安装验证，不会进入正式 GitHub 发布载荷，也不改变插件在 `skill-family-hub` 的收录状态。若 CLI 返回 `MANUAL_REQUIRED`，请按宿主原生界面流程完成安装并在新会话中实测调用。

## 发布边界

<!-- release-skill:capability:external-write-boundary -->

`skill-family-audit` 运行时对受检仓库严格只读，不修改目标项目文件，也不发起外部网络写入。公开发布文件清单由源工作区根目录 `.release-skill/project.yaml` 精确限定；私有制品、治理账本、批准记录与运行证据均排除在公开载荷之外。任何候选批准、远端推送、打标签与 GitHub Release 发布均须通过经批准的 `release-skill` 计划执行。

候选发布门禁验证公开字节白名单、四平台静态闭包、Foundation 来源收据与审计方法回归套件；门禁通过不代表四个宿主均已完成真机安装验收。

## 失败诊断

- **公开标签不存在或市场安装失败**：确认公开仓库 `ifoohoo/skill-family-audit` 对应版本标签与 GitHub Release 已正式发布且已被 `ifoohoo/skill-family-hub` 收录，切勿用未冻结分支或本地未发布候选替代公开版本。
- **`release-skill` 返回 `GATE_FAILED`**：表示工作区门禁（`scripts/verify-project.mjs`）、公开表面契约（`sync-audit-public-contract.py --check`）或测试核收未通过；须先在源工作区修复阻断项并重新执行 `prepare` 生成新计划，不得复用旧计划或跳过门禁。
