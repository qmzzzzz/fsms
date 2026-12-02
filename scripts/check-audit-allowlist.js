/**
 * 依赖审计硬门禁（**含 devDependencies**）：未登记的 advisory 一律阻断；
 * 已登记项必须按期复核，且在上游修好后**自动失效**。
 *
 * ## 补的是什么缺口
 * CI 的 security-audit 作业原本两处都是 `npm audit --omit=dev` —— dev 树里的
 * advisory 对门禁**完全不可见**。2026-10-09 实测：含 dev 35 条（30 high / 5 moderate），
 * 而 `--omit=dev` 为 0、web-admin 两侧均为 0。即「devDependencies 带 30 条高危」
 * 可以长期全绿合并。本步把 dev 树纳入判定。
 *
 * ## 为什么不是「把阈值一收紧就完事」
 * 实测两个根因公告**根本没有修复版本**：
 *   - GHSA-vfj7-8cjw-p6xm（braces，high，CVSS 7.5）：`vulnerable: <=3.0.3`，
 *     registry 上 braces 的 latest 就是 3.0.3 ⇒ `overrides` **无版本可指向**
 *     （与 uuid override 不同：那个有已修复版本 11.1.1）；
 *   - GHSA-hp3w-g68c-fv3c（sprintf-js，moderate，CVSS 5.3）：`vulnerable: <=1.1.3`，同样无补丁。
 * 因此直接收紧阈值会让 CI **永久红**，而永久红第一次出现就会被 `continue-on-error`
 * 或注释消化掉——本仓 docs/security-dependency-watch.md 自己记录过这条失败模式
 * （morgan 中危长期静默通过）。故采用**硬门禁 + 显式允许清单**：无补丁项逐条登记
 * 理由与复核期限，其余任何新 advisory 立刻阻断。
 *
 * ## fail-closed 的三条判据（缺一不可）
 *  1. **未登记**：≥ threshold 的根因公告不在清单里 ⇒ 红；
 *  2. **已过期**：清单项 `reviewBy` 早于今天 ⇒ 红（登记不是永久豁免）；
 *  3. **已陈旧**：清单项在本次报告里已无 ≥ threshold 的对应公告（上游修好了，
 *     或被降级到阈值以下）⇒ 红，必须删掉该行。否则清单只增不减，
 *     半年后没人知道哪几条还成立——「零引用登记项」正是这样长出来的。
 *
 * ## 判据来源是「根因公告」而不是「受影响包」
 * npm audit 的 `vulnerabilities` 是**包**维度的，一个 advisory 会沿依赖链传染出
 * 几十个包（实测 35 条 = 2 条根因）。按包登记必然得到一份腐烂清单，故只取 `via` 里
 * **带 `source` 的对象**（即 advisory 本身），按 GHSA id 去重。
 * 注意 `via.source` 是 registry 的**数字** advisory id，GHSA 字符串只在 `url` 里，
 * 故 id 从 url 末段取、数字 id 仅作展示与交叉核对。
 *
 * ## 用法
 *   npm audit --audit-level=moderate --json > .audit-all.json || true
 *   node scripts/check-audit-allowlist.js --report .audit-all.json
 * `--report -` 从 stdin 读；`--today YYYY-MM-DD` 固定时钟（测试用）。
 * 本脚本**不自己 spawn npm**（不起子进程）⇒ 判定确定、可离线测试、可在沙箱内跑。
 *
 * 本文件刻意保持精短：本仓有 max-lines 棘轮。
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const DEFAULT_ALLOWLIST = path.resolve(ROOT, 'deployment', 'audit-allowlist.json');

const SEVERITY_RANK = { info: 0, low: 1, moderate: 2, high: 3, critical: 4 };
/** metadata.vulnerabilities 里参与计数的五档（total 是它们的和，见 reconcileReportCounts） */
const SEVERITY_COUNTS = ['info', 'low', 'moderate', 'high', 'critical'];

/** `https://github.com/advisories/GHSA-xxxx-...` → `GHSA-xxxx-...`（取不到则回退数字 id） */
function advisoryId(via) {
  const tail = String(via.url || '')
    .split('/')
    .filter(Boolean)
    .pop();
  return /^GHSA-/i.test(tail || '') ? tail : String(via.source);
}

/**
 * 把一条 `via` 项并入聚合表。非根因（字符串项 = 传递依赖、无 source 的畸形项）直接跳过；
 * 同一 advisory 命中多包时保留**最高**严重度那一条，并把包名收进 `packages`。
 */
function mergeAdvisory(found, pkg, via) {
  if (typeof via !== 'object' || via === null || !via.source) return;
  const id = advisoryId(via);
  const rank = SEVERITY_RANK[via.severity] ?? -1;
  const prev = found.get(id);
  if (!prev || rank > prev.rank) {
    found.set(id, {
      id,
      source: via.source,
      rank,
      severity: via.severity,
      title: via.title,
      url: via.url,
      range: via.range,
      pkg: via.name || via.dependency || pkg,
      packages: [],
    });
  }
  const entry = found.get(id);
  if (!entry.packages.includes(pkg)) entry.packages.push(pkg);
}

/**
 * 从 audit 报告聚合「根因公告」，按 GHSA id 去重。
 * @returns {{id:string, source:number, rank:number, severity:string, title:string,
 *            url:string, range:string, pkg:string, packages:string[]}[]}
 */
function collectRootAdvisories(report) {
  const found = new Map();
  for (const [pkg, v] of Object.entries((report && report.vulnerabilities) || {})) {
    for (const via of (v && v.via) || []) {
      mergeAdvisory(found, pkg, via);
    }
  }
  return [...found.values()].sort((a, b) => b.rank - a.rank || a.id.localeCompare(b.id));
}

/**
 * 判定核心（纯函数：不读 argv、不调 process.exit、不打印）。
 *
 * 抽出来的理由是可证伪性：判据若与 CLI 混写，测试只能**复刻**一份逻辑，
 * 而「复刻版全绿、真门禁已写坏」本仓实测发生过（见 installScriptGate 的文件头）。
 *
 * @param {object} p
 * @param {object} p.report    npm audit --json 的解析结果
 * @param {object} p.allowlist 允许清单（threshold + entries）
 * @param {string} p.today     YYYY-MM-DD，用于判定 reviewBy 是否过期
 */
function evaluate({ report, allowlist, today, scope = 'backend' }) {
  const advisories = collectRootAdvisories(report);
  const thresholdRank = SEVERITY_RANK[allowlist.threshold];
  const gate = advisories.filter((a) => a.rank >= thresholdRank);
  const gateIds = new Set(gate.map((a) => a.id));
  const entries = allowlist.entries.filter((e) => !e.scope || e.scope === scope);
  const registered = new Set(entries.map((e) => e.id));
  return {
    threshold: allowlist.threshold,
    advisories,
    gate,
    entryCount: entries.length,
    offenders: gate.filter((a) => !registered.has(a.id)),
    expired: entries.filter((e) => e.reviewBy < today),
    stale: entries.filter((e) => !gateIds.has(e.id)),
  };
}

/** 读清单并校验形状（fail-closed：字段缺失/日期格式错一律抛错，不静默放行） */
function loadAllowlist(file) {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!SEVERITY_RANK[raw.threshold]) throw new Error(`threshold 非法：${raw.threshold}`);
  if (!Array.isArray(raw.entries)) throw new Error('entries 必须是数组');
  for (const e of raw.entries) {
    if (!e.id || !e.reason) throw new Error(`清单项缺 id/reason：${JSON.stringify(e)}`);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(String(e.reviewBy)))
      throw new Error(`清单项 ${e.id} 的 reviewBy 必须是 YYYY-MM-DD`);
    if (e.scope && !['backend', 'web-admin'].includes(e.scope))
      throw new Error(`清单项 ${e.id} 的 scope 必须是 backend 或 web-admin`);
  }
  return raw;
}

/**
 * 「汇总计数」与「明细」的自洽判据（纯函数）。
 *
 * 为什么必须有这一条：`metadata.vulnerabilities` 是 npm 自己写的**汇总**，而门禁真正
 * 读的是 `vulnerabilities` 里的 `via` 明细。两者可以互相矛盾——报告自称 `high: 3`，
 * 明细却整个缺席（或被裁剪成空对象）。此时 `collectRootAdvisories` 得到 0 条根因，
 * 三条判据（未登记/已过期/已陈旧）全部无从触发 ⇒ 打印「根因公告 0 条」后**判绿**。
 * 这就是 2026-10-31 实测的假绿：报告明明说 3 条 high，门禁却说"通过"。
 *
 * 判据取 npm v7+ 的恒等式：`vulnerabilities` 一个键 = 一个受影响**包**，
 * 而 `metadata.vulnerabilities` 按严重度统计的正是这些包 ⇒ 各档之和必须等于键数。
 * 恒等式在真实报告上成立（本轮实测：total 5/details 5、total 4/details 4、total 0/details 0），
 * 故不匹配即"报告本身不自洽"，而不是"环境差异"。
 *
 * @param {object} report npm audit --json 的解析结果
 * @returns {{totalCount:number, severitySum:number, detailCount:number,
 *            consistent:boolean, detail:string}}
 */
function reconcileReportCounts(report) {
  const meta = (report && report.metadata && report.metadata.vulnerabilities) || {};
  const counted = SEVERITY_COUNTS.reduce((n, k) => n + Number(meta[k] || 0), 0);
  const totalCount = Number(meta.total || 0);
  const detailCount = Object.keys((report && report.vulnerabilities) || {}).length;
  const consistent = totalCount === counted && detailCount === counted;
  const detail =
    `汇总 total=${totalCount} / 各档之和=${counted} / 明细条目=${detailCount}` +
    `（不一致时说明报告被裁剪或来自不认识的 audit 版本）`;
  return { totalCount, severitySum: counted, detailCount, consistent, detail };
}

/** 读 audit 报告（`-` 表示 stdin）。端点报错/树陈旧/自相矛盾的报告都判为 infra 错误 */
function readReport(file, { allowMissingDetails = false } = {}) {
  const text = file === '-' ? fs.readFileSync(0, 'utf8') : fs.readFileSync(file, 'utf8');
  const report = JSON.parse(text);
  if (!report || !report.metadata || !report.metadata.vulnerabilities) {
    throw new Error(
      'audit 报告缺少 metadata.vulnerabilities —— 可能是 registry 端点报错，' +
        '或 node_modules 陈旧（npm 的 "Invalid package tree, run npm install"），' +
        '属基础设施问题而非策略违规'
    );
  }
  const r = reconcileReportCounts(report);
  if (!r.consistent) {
    const msg =
      `audit 报告的汇总计数与明细对不上（${r.detail}）：计数说存在漏洞，明细却拿不到` +
      '可判定的根因公告。放绿等于门禁替报告编一个"零公告"的结论。';
    if (!allowMissingDetails) {
      throw new Error(msg + '（如确认只需汇总、明细确不可得，显式加 --allow-missing-details）');
    }
    // 降级：不改写报告内容，只打标记，让 run() 打印 WARN 并把退出码钉在非 0。
    report.detailsAcknowledgedMissing = r;
  }
  return report;
}

function describe(a) {
  return `${a.severity.padEnd(8)} ${a.id} ${a.pkg}（影响 ${a.packages.length} 个包，区间 ${a.range}）`;
}

/**
 * 打印「清单自身需要维护」的两类问题。抽出来的理由：run() 已顶着 complexity 棘轮
 * （本仓 eslint.ratchet.json 对该文件的基线是 0，多一个分支就红），而这段纯打印
 * 不含判定，放回 run() 只会让判据更难读。
 */
function reportMaintenance(r) {
  if (r.expired.length) {
    console.error('\n允许清单自身需要维护（fail-closed）：');
    for (const e of r.expired)
      console.error(`  已过期 reviewBy=${e.reviewBy}：${e.id}（${e.package}）—— 重新评估或删除`);
  }
  if (r.stale.length) {
    for (const e of r.stale)
      console.error(`  已陈旧（本次报告里已无对应公告）：${e.id}（${e.package}）—— 必须删掉该行`);
  }
}

/** 打印未登记公告与处置指引（同上：纯打印，不含判定） */
function reportOffenders(r) {
  if (!r.offenders.length) return;
  console.error('\n未登记的依赖 advisory（fail-closed，阻断合并）：');
  for (const a of r.offenders) console.error(`  ${describe(a)}`);
  console.error('\n若确认可带洞上线：把 GHSA id 加入 deployment/audit-allowlist.json 的 entries，');
  console.error('写明理由、可达性判断与复核期限，随提交评审。');
}

/** @returns {number} 退出码（0=通过 / 1=策略违规 / 2=用法或 IO 错误） */
function run({ reportFile, allowlistFile, today, scope = 'backend', allowMissingDetails = false }) {
  let allowlist;
  let report;
  try {
    allowlist = loadAllowlist(allowlistFile);
  } catch (e) {
    console.error(
      `Error: 无法读取/校验允许清单 ${allowlistFile}：${String(e.message).slice(0, 300)}`
    );
    return 2;
  }
  try {
    report = readReport(reportFile, { allowMissingDetails });
  } catch (e) {
    console.error(
      `Error: 无法读取/解析 audit 报告 ${reportFile}：${String(e.message).slice(0, 300)}`
    );
    return 2;
  }

  const r = evaluate({ report, allowlist, today, scope });
  const counts = reconcileReportCounts(report);

  console.log(`[含 dev 依赖审计] 包维度：${JSON.stringify(report.metadata.vulnerabilities)}`);
  console.log(`[含 dev 依赖审计] 计数自洽：${counts.consistent ? '是' : '否'} —— ${counts.detail}`);
  console.log(
    `阈值 ${r.threshold}；根因公告 ${r.advisories.length} 条，其中达阈值 ${r.gate.length} 条：`
  );
  for (const a of r.gate)
    console.log(`  ${registered(r, a) ? '✅ 已登记' : '❌ 未登记'} ${describe(a)}`);
  for (const a of r.advisories.filter((x) => x.rank < SEVERITY_RANK[r.threshold]))
    console.log(`  ➖ 低于阈值 ${describe(a)}`);

  reportMaintenance(r);
  reportOffenders(r);
  if (r.offenders.length || r.expired.length || r.stale.length) return 1;

  if (report.detailsAcknowledgedMissing) {
    console.error(
      '\nWARN: --allow-missing-details 已降级，但报告汇总计数与明细仍对不上' +
        `（${report.detailsAcknowledgedMissing.detail}）。`
    );
    console.error('      降级不等于通过：本条步骤仍以非 0 退出，须人工核对后再放行。');
    return 1;
  }

  console.log(
    `\n✅ 含 dev 依赖审计通过（scope=${scope}，未登记 0，清单 ${r.entryCount} 条全部有效）`
  );
  return 0;
}

const registered = (r, a) => !r.offenders.includes(a);

/** 值旗标缺值一律报用法错误（退出码 2），绝不静默按 undefined 判定：
 * --today 缺值时 `reviewBy < undefined` 恒为 false，过期豁免整体 fail-open
 * （2026-11-17 审计实证：过期项被放行、退出 0）。三种缺值形态都要拦：
 * 旗标在末尾（value===undefined）、下一个 token 是另一面旗标（value 以 -- 开头）、
 * `--flag=` 空内联值（value===''）。返回 null 表示不缺值。 */
const missingValueError = (flag, value, inline) => {
  if (flag !== '--report' && flag !== '--allowlist' && flag !== '--today' && flag !== '--scope')
    return null;
  if (value === undefined || value === '' || (inline === undefined && value.startsWith('--')))
    return `参数 ${flag} 缺少值：请写成 ${flag} <值>（如 --today 2026-11-18、--report .audit-all.json）。缺值会静默改变判定方向，拒绝执行`;
  return null;
};

function parseArgs(argv) {
  const opts = {
    reportFile: '.audit-all.json',
    allowlistFile: DEFAULT_ALLOWLIST,
    today: new Date().toISOString().slice(0, 10),
    scope: 'backend',
  };
  for (let i = 0; i < argv.length; i += 1) {
    // 只在**第一个** `=` 处切开：split('=') 会把值里后续的 `=` 也当分隔符，
    // `--report=/tmp/a=b.json` 会被截成 `/tmp/a`（查不到文件 ⇒ 门禁以"基础设施错误"
    // 名义退出 2，或者更糟：--today=2026-01-01=x 之类被静默截断）。取首段为开关名、
    // 其余整段为值。
    const eq = argv[i].indexOf('=');
    const flag = eq === -1 ? argv[i] : argv[i].slice(0, eq);
    const inline = eq === -1 ? undefined : argv[i].slice(eq + 1);
    const value = inline !== undefined ? inline : argv[++i];
    const missing = missingValueError(flag, value, inline);
    if (missing) return { error: missing };
    // 报错时要点名**用户写的那个开关**：`++i` 之后 argv[i] 已是下一个参数（或 undefined），
    // 用它拼消息会打出「未知参数：undefined」——一条读了也不知道该改哪里的错误。
    const written = inline !== undefined ? flag : argv[i - 1];
    if (flag === '--report') opts.reportFile = value;
    else if (flag === '--allowlist') opts.allowlistFile = value;
    else if (flag === '--today') opts.today = value;
    else if (flag === '--scope') {
      if (!['backend', 'web-admin'].includes(value))
        return { error: `参数 --scope 只支持 backend / web-admin，收到：${value}` };
      opts.scope = value;
    } else if (flag === '--allow-missing-details') {
      // 布尔开关：不带值，故把多读的那一位还回去
      if (inline === undefined) i -= 1;
      opts.allowMissingDetails = true;
    } else
      return {
        error: `未知参数：${written}（支持 --report / --allowlist / --today / --scope / --allow-missing-details）`,
      };
  }
  return opts;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.error) {
    console.error(opts.error);
    process.exit(2);
  }
  process.exit(run(opts));
}

// 作为脚本执行时才跑 CLI；被 require 时只暴露判据（测试真调 evaluate，不复刻逻辑）
if (require.main === module) main();

module.exports = {
  SEVERITY_RANK,
  SEVERITY_COUNTS,
  reconcileReportCounts,
  advisoryId,
  collectRootAdvisories,
  evaluate,
  loadAllowlist,
  readReport,
};
