# 依赖安全观察清单（L-2 / L-3）

> 两个「不立即更换、但必须盯住」的依赖，把监控动作与触发条件白纸黑字留下，
> 避免「中期评估」变成无人认领的口头承诺。

## svg-captcha（L-2）

- **现状**：停留在 `1.4.0`，上游长期无新发布（维护停滞）。
- **为什么不换**：验证码是登录/注册反自动化的关键一环，替换库意味着图形、
  难度参数、识别率全部重来，临近上线窗口收益低于风险；且当前无已知高危
  advisory 指向该版本。
- **监控动作**：
  - `npm audit`（CI `security-audit` job 每次合并跑，阈值 **moderate** —— 2026-09-16 起由 `high` 收紧，见文末「通用约定」）；
  - 每月人工查看一次 GitHub Security Advisories / OSV：`svg-captcha`。
- **更换触发条件**（满足其一即启动评估）：
  1. 出现 medium 及以上 advisory 且无补丁；
  2. 出现针对 svg-captcha 的公开识别/绕过工具并被实际利用；
  3. 下一个大版本迭代周期（有测试余量时）主动评估替代（如自建画布验证码
     或行为验证）。

## Express（L-3）

- **现状**：已升级并固定在 `^5.3.0`；迁移决策与行为差异记录见
  `docs/adr/ADR-007-express5迁移评估与决策.md`。
- **监控动作**：
  - 跟随 5.x 安全补丁：有新补丁发布时更新到最新补丁版本，并跑全量测试；
  - `npm audit` 常态门禁同前。
- **升级触发条件**（满足其一即排期评估大版本）：
  1. Express 5.x 停止接收安全补丁（EOL 公告）；
  2. 出现仅更高主版本修复的高危问题；
  3. 新框架能力能显著降低安全或维护成本，且有完整回归窗口。

## morgan（M-02，已修复 + 门禁已收紧）

- **问题**：`morgan < 1.12.0` 存在日志伪造（CWE-117 / GHSA-jxfw-x594-9x9m，
  CVSS 5.3）。不转义 `U+2028`/`U+2029`，攻击者可在 User-Agent / Referer / URL
  中嵌入这些字符，使单条访问日志在采集端被解析为**多行**，从而伪造看似合法的
  日志条目 → SIEM 解析规则错乱、告警被淹没或伪造、事后取证可信度下降。
- **为什么长期未被发现**：CI 原用 `npm audit --omit=dev --audit-level=high`，
  **moderate 不会导致构建失败**；同时本清单只登记了 svg-captcha 与 Express，
  **未包含 morgan** —— 既不会失败 CI，也不在任何人的监控清单上。
- **已采取的动作（2026-09-16）**：
  1. 升级 `morgan` → `^1.12.1`；
  2. **CI audit 阈值由 `high` 收紧至 `moderate`**（`.github/workflows/ci.yml`
     的 backend 与 web-admin 两处）——这才是根治：同类中危不会再静默通过；
  3. 顺带修复 devDependencies 中的 `js-yaml`（GHSA-2883-xcg3-v3hh，high）：
     eslint 链 4.3.1 → 4.3.2、jest 链 3.15.1 → 3.15.2，均在原 semver 范围内，
     无破坏性升级。
- **当前状态（2026-09-16 时点）**：`npm audit`（含 dev）与 `npm audit --omit=dev` 均为 **0 漏洞**。
  ⚠️ **该结论已于 2026-10-09 失效**，见下方「含 dev 依赖树的两条无补丁公告」。失效**不是本批引入**，
  而是上游在 09-16 之后批量发布公告（braces 09-18、sprintf-js 09-24）造成的**时间性回归**；
  当时的「0 漏洞」是真实测量结果，原文保留以记录口径漂移的时点与方向。

## 含 dev 依赖树的两条无补丁公告（2026-10-09 登记）

### 缺口：dev 树 advisory 对 CI 完全不可见

CI 的 `security-audit` 作业在 2026-10-09 登记时两处审计都只有 `npm audit --omit=dev`
（后端与 web-admin 各一处），因此 **devDependencies 里的 advisory 永远不会让构建失败**。
该缺口已在同日按下节「已采取的动作」处置；当前口径是 **prod 硬门禁 + dev 允许清单**：

- prod 树：后端与 web-admin 各跑 `npm audit --omit=dev --audit-level=moderate`，有漏洞即失败；
- 完整树（含 dev）：后端与 web-admin **各**跑 `npm audit --json`，交
  `scripts/check-audit-allowlist.js` 对照 `deployment/audit-allowlist.json`——
  未登记、登记已过期、或登记项已无对应公告，均失败。
  （2026-10-24 审计补齐 web-admin：此前只有后端走允许清单，前端 dev 树的
  vitest 链 advisory 可以长期存在而 CI 全绿。）

下列 35 条为登记时的实测值，保留以说明允许清单的覆盖范围：

| 范围                   | 结果                              |
| ---------------------- | --------------------------------- |
| 后端 含 dev            | 35 条（**30 high** / 5 moderate） |
| 后端 `--omit=dev`      | 0                                 |
| web-admin 含 dev       | 0                                 |
| web-admin `--omit=dev` | 0                                 |

与 morgan 中危当年长期静默通过（上文 M-02）是同一类失效：**门禁只覆盖了一半的树**。

### 两条根因（35 条包维度告警全部由它们传染而来）

| GHSA                | 包         | 严重度                         | 受影响区间 | 修复版本                                                             |
| ------------------- | ---------- | ------------------------------ | ---------- | -------------------------------------------------------------------- |
| GHSA-vfj7-8cjw-p6xm | braces     | high（CVSS 7.5，CWE-674）      | `<=3.0.3`  | **无**（`first_patched_version: null`，registry 的 latest 即 3.0.3） |
| GHSA-hp3w-g68c-fv3c | sprintf-js | moderate（CVSS 5.3，CWE-1284） | `<=1.1.3`  | **无**                                                               |

传染链：`jest@29 → @jest/core → micromatch → braces`、`nodemon → chokidar → braces`、
`jest → @jest/transform → babel-plugin-istanbul → @istanbuljs/load-nyc-config → js-yaml@3 → argparse@1 → sprintf-js`。

### 为什么不能用 overrides 修（与 uuid override 的关键差异）

`overrides` 的前提是**存在已修复版本可指向**。uuid 有（11.1.1），braces 与 sprintf-js **都没有**——
受影响区间的上界就是 registry 上的 latest，加 `overrides` 只会解析回同一个版本。
`micromatch`（latest 4.0.8 仍 `braces: ^3.0.2`）与 `chokidar` 3.x（3.6.0 仍 `braces: ^3.0.2`）同样无解。
把 chokidar 强指到 4.x 也不可行——v4 已**移除 glob 支持**，而 nodemon 传的是 `**/node_modules/**`
这类 glob（`nodemon/lib/config/defaults.js:15`），在 v4 下会被当成字面路径，等于不再忽略 node_modules。

### 可达性：静态可见、实际不可达

- braces 的 DoS 需要**攻击者可控的 glob 模式**；本仓里其输入只有 jest 的 CLI/config 模式与
  nodemon 的 ignore 配置，均非远程可控。
- sprintf-js 只在 argparse 的 CLI 路径上。实测 `@istanbuljs/load-nyc-config/index.js:80` 走
  `require('js-yaml').load()`，加载的是 `lib/js-yaml.js`，而包内**唯一** `require('argparse')`
  在 `bin/js-yaml.js`（CLI）⇒ 该链在 jest 运行时根本不被加载。npm audit 是静态分析，不做可达性判断。

结论：这 35 条是**供应链卫生问题，不是可利用漏洞**。定性不因此降级门禁，只影响排期优先级。

### 已采取的动作（2026-10-09）

1. 依赖树**不动**——无补丁可升，强行改树只会引入未经验证的行为变化；
2. CI 新增含 dev 的审计**硬门禁 + 显式允许清单**：`scripts/check-audit-allowlist.js` +
   `deployment/audit-allowlist.json`，两条公告逐条登记（理由 / 可达性 / 复核期限 `2027-01-31`）；
3. 三条 fail-closed 判据：**未登记** ⇒ 红；`reviewBy` **已过期** ⇒ 红；清单项在本次报告里
   **已无对应公告**（上游修好或被降级）⇒ 红，必须删行——否则清单只增不减。

### 复核触发条件

- 上游发布 `braces >= 3.0.4` 或 `sprintf-js >= 1.1.4`（或 `@istanbuljs/load-nyc-config` 迁到 js-yaml 4）；
- 到达 `2027-01-31` 复核期限；
- 任一满足即启动出口方案（详见 `deployment/audit-allowlist.json` 的 `exitPlan`）：
  jest 29→30（实测可消除 micromatch 侧，30 high → 3 high）+ 删除 nodemon
  （改用 `node --watch`；`dev-backend.cmd` 已有自建指数退避重启，真实开发流程本就不走 nodemon），
  二者齐做实测得 **0 high**。
  ⚠️ 升 jest 30 不是免费午餐：实测 moderate 由 5 条升到 19 条（jest 自身的包被上表第二条链传染），
  且 `jest 30` 的 `@jest/transform` 仍依赖 `babel-plugin-istanbul@^8`，**清不掉** js-yaml@3 那条链。

### CI 开发机隔离（S-9，2026-10-20）

35 条全部位于 **devDependencies**，可达性只存在于开发/CI 工具链；生产运行时树
（Dockerfile 的 `npm ci --omit=dev --ignore-scripts`）不含它们。为了让「不可达」
不只是一句口头保证，执行面再钉两条：

- CI 作业跑在 GitHub 托管的一次性 Ubuntu runner（`ci.yml` 各 job 的 `runs-on`：默认
  `ubuntu-latest`，仅需真实 mongod 的 `test`/`e2e`/`e2e-browser` 钉 `ubuntu-22.04`，
  原因见 ci.yml 内 2026-10-28 的内核误报说明），**不在生产机或部署 runner 上执行含
  dev 的 `npm ci`**。被污染的 dev 树最多影响一次一次性 runner 的生命周期，随 job 结束销毁。
- 若将来把测试迁到自托管 runner：必须与 `deploy` 标签的部署 runner **分开注册**，
  且测试 runner 每轮从干净快照启动；否则 braces 这类 DoS 一旦被利用，受影响的
  是持有生产凭据的宿主。

复核节奏不变：`reviewBy 2027-01-31` 到期即红；上游发布补丁版本即删行/升级，
由 `check-audit-allowlist.js` 的「登记项已无对应公告」判据强制。

## 供应链完整性锚（lockfile semantic 哈希）

### 补的是什么缺口

上面的 `npm audit` \ Dependabot \ gitleaks \ install-script 门禁，**全部只回答
一个问题**：「这个包有没有已知 CVE」（CodeQL 不在这个清单里——它是代码语义分析器，
不查包 CVE；分工见下文「现状：仓库已公开，分析器分工」）。于是下面三类**全部漏检**：

- 包被投毒但未上 CVE（audit 查的是 advisory 库）；
- 发布者账号被盗、推恶意版本（版本号合法、无 CVE）；
- **lockfile 被静默篡改**——PR 里夹带改一个 `integrity` 字段、本地误跑一次
  `npm install` 改了分辨率后顺手提交、CI 缓存污染。此前**只有 code review 的人眼**
  （`dependency-review.yml` 只比对「新引入的依赖有无漏洞」，**不校验锁文件与上次是否一致**）。

本锚把「上次人工拍板时锁文件长什么样」固化为 `deployment/lockfile-anchor.json` 里的
semantic 哈希，CI 的 `dependency-policy` 作业在**任何 `npm ci` 之前**每次比对。

### 口径：semantic 哈希，不是原始字节哈希

哈希 = `SHA-256(UTF-8(JSON 递归排序 + 紧凑序列化))`，即
`json-sort-keys-compact-utf8`。

**为什么不能用原始字节哈希**：开发机是 Windows/CRLF 工作区，CI 是 ubuntu-latest/LF
checkout，而 `.gitattributes` 对 `package-lock.json` 无规则。实测
`raw` 口径在 CRLF↔LF 之间**漂移** ⇒ 门禁会在 CI 上**恒假红** ⇒ 而假红第一次出现就会被
`continue-on-error` 或「先注释掉」消化掉，等于没有门禁。semantic 口径对该差异免疫
（已固化为 `src/tests/deploy/lockfileAnchor.test.js` 的回归断言）。

### 覆盖面与用法

- 覆盖 **2 份**：`package-lock.json`（后端）、`web-admin/package-lock.json`（前端）。
  **不纳入 `zznpmtest/package-lock.json`**——它是会话期脚手架，未入库
  （`.gitignore:106-110` 登记，`git ls-files` 为 0），锚无从比对。
- `npm run check:lockfile`（= `--verify`，CI 用）；变更依赖后由人工复核 diff 再跑
  `node scripts/check-lockfile-integrity.js --update` 重写锚，**必须显式指定**。
- **fail-closed**：锁文件缺失 / 解析失败 / 锚缺失或条目缺失 ⇒ 一律判红。

### 能力边界（如实声明，勿夸大）

- ✓ **能挡**：PR 夹带改 lockfile、本地误 `npm install` 改分辨率、CI 缓存污染、
  锚被静默改（锚文件本身在 git 里，任何改动必留 diff 并受评审）。
- ✗ **挡不了**：**上游包本身被投毒**而 lockfile/`integrity` 均未变的场景。
  这一类只有「SBOM + 来源证明 + CVE 面」能挡，本锚不声称覆盖。
- ✗ **它不是 SBOM。** 本锚是**篡改检测**（「依赖树自上次拍板以来有没有被改动」）；
  SBOM 是**合规与追溯**（「我声明用了哪些组件、什么版本、什么许可证」）。
  二者互补、不互相替代。**本锚本身不是 SBOM**——组件清单/许可证/来源证明都不在
  它的输出里；合规意义上的 CycloneDX SBOM 由构建 job 单独产出并上传
  （`.github/workflows/ci.yml` 的 `Generate SBOM` + `Upload SBOM artifact`），
  请勿把「有了完整性锚」误当成「有了 SBOM」。

## 静态分析与修复时限（SLA）

### 缺口登记与收口（2026-10-31，历史记录）

收口当时的仓库形态是**私有仓**：`.github/workflows/codeql.yml` 的第一层判据是
`github.event.repository.private == false`，私有仓上不成立 ⇒ CodeQL **从未运行过**——上面
"供应链完整性锚"那段里点名的"CodeQL"这一环，在当时的私有仓上其实是空的，人工评审是
当时唯一的发现路径。

补法是一个不依赖 GHAS 的作业：`.github/workflows/sast.yml`（Semgrep OSS + 仓库自持规则包
`.github/semgrep/rules.yml`）。

- **当时不需要 GHAS / code scanning**：私有仓的 SARIF 交 `upload-sarif` 会被拒，故结果落成制品
  `semgrep-sarif`，复核时下载，不进 Security 面板；
- **规则与遥测卫生**：规则取自仓库内的规则包（不用 `--config auto`、不向 registry 拉规则），
  并带 `--metrics=off`。收口当时的说法是「私有源码不出 runner」——仓库转公开后源码保密性
  的理由不再成立，但「规则随仓库版本化、扫描行为可复现」的理由仍然成立：容器镜像按 digest
  钉死，同时登记在本仓的镜像面账（`scripts/verify-image-digests.js` 的期望表）里逐字节对账；
- **命中即阻断**：扫描步骤带 `--error`，任一条 ERROR 级 finding 让作业非零退出；规则包先过
  `--validate`——规则写坏时的"扫 0 条规则后报绿"是这类门禁最坏的绿；
- **规则本身也是被管对象**：规则条数 / 必备字段 / 排除面 / **当前树零命中**由
  `src/tests/ci/sastWorkflowInvariants.test.js` 逐条钉住。零命中是入场券：第一次跑就红的规则会被
  `continue-on-error` 或注释消化掉；每条规则还必须在自己的违反样例上命中，防止它退化成空转。
- **能力边界（如实声明）**：这是规则级静态分析，不是数据流污点跟踪；它挡的是"这类写法再次出现"，
  不替代人工评审，也不声称等价于 GHAS 的查询集。

### 现状：仓库已公开，分析器分工（2026-11-14 复核）

仓库已转公开（`github.com/qmzzzzz/fsms`），上面的失效前提如实纠正；历史决策记录保留在
上一小节，这里只登记「现在谁在跑、各管什么」：

- **CodeQL（实际在跑）**：`codeql.yml` 的 `private == false` 判据在公开仓上成立——push
  （main/develop）、PR 与每周一 03:00 UTC 定时三路触发，`javascript` 单语言矩阵；结果上传进
  GitHub 的 Code Scanning（Security 面板）。它做的是**语义/数据流分析**，查询集由 GitHub
  维护——这一环在私有仓时代是空的，现在补上了。
- **Scorecard（实际在跑）**：`scorecard.yml` 评的是**仓库安全实践**（分支保护、依赖钉版与更新、
  CI 测试、代码审查等十余项），不是代码逻辑；push main / 每周一 01:30 UTC 定时 /
  branch_protection_rule 事件三路触发，`publish_results: true` 同步 OpenSSF 公共数据集，
  SARIF 同时进 Code Scanning 与制品。私有仓时代它同样被 GHAS 前提挡住，现在在跑。
- **Semgrep（sast.yml 本节作业）**：push main / PR / 每周一 04:00 UTC 定时 / 手动四路触发；
  仓库自持的 7 条 ERROR 规则做**规则级不变量**扫描，`--error` 命中即阻断合并；结果落制品
  `semgrep-sarif`（是否改走 code scanning 上传是一次行为变更，未随本批文档修正拍板）。
- **分工边界**：三者互不替代——CodeQL 管「代码语义面」（上游查询集、宽覆盖、进面板）；
  Scorecard 管「仓库 practices」（不打分单条代码）；Semgrep 管「本仓自定义的不变量」
  （规则随仓库演进、命中即阻断）。依赖与秘钥面（`npm audit` / gitleaks /
  `dependency-review.yml`）与这三者正交。

### 修复时限表（SLA）

数字的数据源是 `deployment/dependency-sla.json`，与本表由 `src/tests/deploy/dependencyFixSla.test.js`
逐格对账；同一份用例里写着硬上限 ⇒ **数字只许收紧**（放宽要改用例，等于一次显式评审）。

| 严重度   | 修复/缓解时限 | 口径                                                                   |
| -------- | ------------- | ---------------------------------------------------------------------- |
| critical | 7 天          | 可利用且影响面大（认证 / 权限 / 审计链）：立刻评估，7 天内修复或降级。 |
| high     | 30 天         | 30 天内出修复版本；确实无补丁时走允许清单登记（见下）。                |
| moderate | 90 天         | 90 天；随依赖升级批次一起处理。                                        |
| low      | 180 天        | 180 天；不单独排期。                                                   |
| info     | 365 天        | 不阻断，随下一次依赖梳理处理。                                         |

### 这些时限靠什么执行

1. **未登记 = 立刻红**：`scripts/check-audit-allowlist.js` + `deployment/audit-allowlist.json` 对含 dev 的
   完整树判定，未登记的 advisory 立刻阻断合并——比本表任何一档都严；
2. **已登记 = 有期限**：无补丁项逐条登记理由 / 可达性 / `reviewBy`，到期即红（登记不是永久豁免）；
   上游出补丁后该项在报告里消失即判"陈旧"，必须删行；
3. **SAST findings = 阻断**：`.github/workflows/sast.yml` 的 `--error`；
4. **逾期升级**：第 2 条时间到了仍无补丁时，按 `deployment/audit-allowlist.json` 的 `exitPlan` 换依赖或
   换工具链，并在 PR 描述里同步例外摘要（`deliverables/` 不进版本库，见下"通用约定"）。

SLA 的意义是把"要不要现在修"从口头讨论变成一条写下来、且与门禁同源的期限；它不改变
"未登记一律阻断"这条更严的规则。

## exceljs 退出生产依赖树（2026-11-02）

### 为什么

`exceljs@4.4.0` 是**唯一**把 glob/minimatch 带进运行时的路径：

```
exceljs → archiver@5.3.2 → archiver-utils@2.1.0 → glob@7.2.3 → minimatch@3.1.5
        → readdir-glob@1.1.3 → minimatch@5.1.9
        → unzipper@0.10.14 → fstream@1.0.12 → rimraf@2.7.1 → glob@7.2.3
```

根因公告 `GHSA-g3hv-75wg-m249`（minimatch `<11.0.1`，moderate）**无解**：升 archiver 也没用
——`archiver@8` 用的 `readdir-glob@3` 仍依赖 `minimatch@^10.2.2`。于是 `--omit=dev` 长期
8 条 moderate、RC=1。结论不是"等上游修"，而是把这一格能力收回自研。

### 改了什么

- 新增 `src/utils/zipContainer.js`（ZIP 容器：deflate/store + 中央目录 + EOCD，只用内置 `zlib`）
  与 `src/utils/xlsxWriter.js`（OOXML：9 个部件，含 `docProps/core.xml` 的工作簿属性）；
- `reportWorkbookService` / `honeypotDecoyFiles` 改用该写入器，表头样式由列定义驱动；
- `exceljs` 由 `dependencies` 移入 `devDependencies`——**仅供测试读回**，当独立校验器用
  （写端与读端不共享实现，否则"自己写的自己读得懂"不构成证据）；
- `deployment/lockfile-anchor.json` 按流程重拍。

### 实测对比

| 范围              | 变更前                            | 变更后                                         |
| ----------------- | --------------------------------- | ---------------------------------------------- |
| 后端 `--omit=dev` | 8 条 moderate（RC=1）             | **0 条（RC=0）**                               |
| 后端含 dev        | 与 `--omit=dev` 同源 + dev 工具链 | 28 moderate + 1 low，根因 2 条（见下），全 dev |

### 边界（如实声明，勿夸大）

- 自研写入器只覆盖本仓用到的 OOXML 面：单工作表、字符串单元格、表头样式、列宽、
  水印行、工作簿属性。**不写** ZIP64（>4 GiB 会截断 u32）、多表、合并、公式、图片、
  数字格式；**不读**归档，故不存在"畸形归档"类缺陷（对照 fflate@0.8.2 的
  `GHSA-px8p-9vwx-vf98` 就在 `unzipSync` 里）；
- 当时含 dev 的完整树仍有 `GHSA-3g3m-2fjr-6pw4`（glob）与 `GHSA-g3hv-75wg-m249`（minimatch）两条
  moderate，全部 `dev=true`、生产树 0 条。来源是
  `eslint@10.14.0` / `jest@30.5.2` / `nodemon@3.1.14`——三者 latest 全部把 minimatch 钉在 `<11`，
  **升级无法消除**；npm 的 fixAvailable 只会给「exceljs 降到 4.1.1 / eslint 降到 4.0.0」这类
  破坏工具链的假选项。两条已按 moderate=90 天的 SLA 登记进 `deployment/audit-allowlist.json`；
- 2026-12-03 复核：根与 web-admin 生产树均为 0 条；`engine.io@6.6.13`、`ws@8.23.1`、
  `cross-spawn@7.1.2`、`terser@5.51.4` 已消除原高危/严重公告。开发树现存
  `GHSA-c859-jr93-m5j4`（minimatch.escape）与后端独有的 `GHSA-qxr8-q827-836c`（glob ignore）
  也按同一 SLA 登记，`reviewBy=2027-02-01`。共享清单通过 `--scope backend|web-admin`
  区分树范围：未授权树出现该公告仍判未登记，授权树公告消失仍判陈旧，不以作用域豁免门禁。
- follow-redirects（`GHSA-mrwp-f3q8-3g9p`，high）已于 2026-11-03 以 `npm update follow-redirects`
  升到 `1.16.2` 消除（落在 `mongodb-memory-server-core` 的 `^1.16.0` 范围内），含 dev 全树
  30 → 29 条，生产树保持 0 条；
- 回退防线：`src/tests/deploy/xlsxWriterDependencyClosure.test.js` 钉住四件事——
  exceljs 不得回到 `dependencies`、生产依赖不得出现任何 xlsx/zip 写库、锁文件 `dev` 标记、
  以及写入器内部只许 `require` 内置 `zlib` 或同目录相对路径（防止绕过 package.json 加包）。

## 通用约定

- 任何依赖更换必须附：变更前后 `npm audit` 对比、全量测试结果、
  （涉及运行时行为的）冒烟走查记录。
- 例外登记：确需带洞上线的，在内部留档目录 `deliverables/` 下的
  `security-scan-record-*.md` 登记例外（编号、理由、关闭期限），不允许静默放行。
  该目录**不进版本库**（见 `CONTRIBUTING.md` §9）⇒ 例外必须在 PR 描述里同步摘要。
- **CI 阈值**：`security-audit` job 使用 `--audit-level=moderate`（2026-09-16 起）。
  即 moderate 及以上 advisory 一律阻断合并，不再区分「高危才拦」。
  当前共四处：后端与 web-admin 各自的 `--omit=dev` 生产树硬门禁，以及同样两处
  **完整树**（含 dev）经「含 dev 依赖审计门禁」（`scripts/check-audit-allowlist.js` +
  `deployment/audit-allowlist.json`）判定。完整树阈值同为 moderate，但无补丁项走
  **显式登记**而非直接阻断；未登记 / 过期 / 已陈旧一律失败。
