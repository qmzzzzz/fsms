/**
 * 报表与导出覆盖（冲 95% 批次 D1）
 *
 * 此前缺口：reportController 语句 50.8%（四张报表 94-417 与导出 700-800 未执行）。
 * 造最小业务数据后驱动 dashboard（含缓存命中）/devices/alarms/inspections
 * 四张报表与四类 Excel 导出。
 */

const request = require('supertest');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');
const { randomPassword } = require('../helpers/buildLoginEnvelope');
const { reauthHeaders } = require('../helpers/reauthTicket');

describe('报表与导出（批次 D1）', () => {
  let app;
  let FireDevice;
  let FireAlarm;
  let Inspection;
  let adminToken;
  const stamp = `rp${Date.now()}`.replace(/\d/g, (d) => 'abcdefghij'[Number(d)]);

  beforeAll(async () => {
    if (mongoose.connection.readyState === 0) {
      await mongoose.connect(process.env.MONGODB_URI);
    }
    const User = require('../../models/User');
    const Role = require('../../models/Role');
    const Permission = require('../../models/Permission');
    FireDevice = require('../../models/FireDevice');
    FireAlarm = require('../../models/FireAlarm');
    Inspection = require('../../models/Inspection');
    require('../../models/TokenBlacklist');
    require('../../models/AuditLog');

    const wildcardPerm = await Permission.findOneAndUpdate(
      { code: '*:*' },
      { $setOnInsert: { name: '全部权限', code: '*:*', type: 'api', module: 'system' } },
      { upsert: true, new: true }
    );
    const superRole = await Role.create({
      name: '超管_报表',
      code: `SUPER_ADMIN_RP_${stamp}`,
      level: 10,
      isBuiltIn: false,
      permissions: [wildcardPerm._id],
    });
    const admin = await User.create({
      username: `rpadmin${stamp}`,
      email: `rpadmin${stamp}@example.com`,
      password: randomPassword(),
      roles: [superRole._id],
    });
    adminToken = jwt.sign(
      { userId: String(admin._id), username: admin.username, tokenVersion: 0 },
      process.env.JWT_SECRET,
      { expiresIn: '24h' }
    );

    // 最小业务数据：设备/报警/巡检各一
    const now = new Date();
    await FireDevice.create({
      deviceCode: `RP-${stamp}-001`,
      deviceName: '报表设备',
      deviceType: 'hydrant',
      status: 'normal',
      installDate: now,
      expiryDate: new Date(now.getTime() + 90 * 86400000),
      location: { building: 'R栋' },
    });
    await FireAlarm.create({
      alarmType: 'other',
      level: 'warning',
      description: `报表报警_${stamp}`,
      status: 'resolved',
      location: { building: 'R栋' },
      receivedAt: now,
      dispatchedAt: now,
      resolvedAt: now,
      reporter: { name: 'rp' },
      processLog: [{ time: now, action: 'alarm_received', remark: 'x' }],
    });
    await Inspection.create({
      inspectionType: 'daily',
      title: `报表巡检_${stamp}`,
      planStartTime: new Date(now.getTime() - 3600000),
      planEndTime: new Date(now.getTime() + 3600000),
      status: 'completed',
      checkItems: [{ name: '消火栓' }],
      executionLog: [{ userId: admin._id, action: 'completed', timestamp: now }],
    });

    const { createApp } = require('../../app');
    app = createApp();
  });

  afterAll(async () => {
    if (mongoose.connection.readyState !== 0) {
      await FireDevice.deleteMany({ deviceCode: `RP-${stamp}-001` }).catch(() => {});
      await FireAlarm.deleteMany({ description: new RegExp(stamp) }).catch(() => {});
      await Inspection.deleteMany({ title: new RegExp(stamp) }).catch(() => {});
      const User = require('../../models/User');
      const Role = require('../../models/Role');
      await User.deleteOne({ username: `rpadmin${stamp}` }).catch(() => {});
      await Role.deleteOne({ code: `SUPER_ADMIN_RP_${stamp}` }).catch(() => {});
      await mongoose.connection.close();
    }
  });

  const get = (path) => {
    const req = request(app).get(path).set('Authorization', `Bearer ${adminToken}`);
    if (path.includes('type=audit')) req.set(reauthHeaders(adminToken));
    return req;
  };

  test('dashboard：首次计算 + 二次确实命中缓存', async () => {
    const first = await get('/api/reports/dashboard');
    expect(first.status).toBe(200);
    expect(first.body.data.devices).toBeTruthy();
    // 首算路径的消息不带「缓存命中」——给第二次的比较留出可证伪的基线
    expect(first.body.message).toBe('获取仪表盘统计成功');

    // P2-15：仅断言两次结果一致无法证伪缓存回归（删掉缓存读写该用例照样绿）。
    // 这里直接接线 reportDashboardService.__test.dashboardCache（控制器经
    // dashboardService.getDashboardData 读写的同一张 Map），断言第二次请求
    // 真实走了缓存读取，且响应消息带「缓存命中」标记。
    const dashboardService = require('../../services/reportDashboardService');
    const cache = dashboardService.__test.dashboardCache;
    const getSpy = jest.spyOn(cache, 'get');
    try {
      const second = await get('/api/reports/dashboard');
      expect(second.status).toBe(200);
      expect(getSpy).toHaveBeenCalled();
      expect(second.body.message).toBe('获取仪表盘统计成功（缓存命中）');
      expect(second.body.data).toEqual(first.body.data);
    } finally {
      getSpy.mockRestore();
    }
  });

  test('devices 报表：汇总 + 趋势 + 即将过期', async () => {
    const res = await get('/api/reports/devices?days=30');
    expect(res.status).toBe(200);
    expect(res.body.data).toBeTruthy();
  });

  test('alarms 报表：筛选参数与统计', async () => {
    const res = await get('/api/reports/alarms?level=warning&days=30');
    expect(res.status).toBe(200);
    expect(res.body.data).toBeTruthy();
  });

  test('inspections 报表：完成率与明细', async () => {
    const res = await get('/api/reports/inspections?days=30');
    expect(res.status).toBe(200);
    expect(res.body.data).toBeTruthy();
  });

  test('Excel 导出：四类全部 200 + 非法类型 400', async () => {
    for (const type of ['devices', 'alarms', 'inspections', 'audit']) {
      const res = await get(`/api/reports/export?type=${type}&format=xlsx`);
      expect(res.status).toBe(200);
      // 「导出成功」的判据是响应确实是 xlsx 附件（200 也可能是空响应/JSON 错误）
      expect(res.headers['content-type']).toContain('spreadsheetml');
      expect(res.headers['content-disposition']).toContain('attachment');
    }
    const bad = await get('/api/reports/export?type=bogus&format=xlsx');
    expect(bad.status).toBe(400);
    // 非法 type 点名 REPORT_TYPE_UNSUPPORTED，与参数格式错误（VALIDATION_FAILED）区分
    expect(bad.body.errors.errorCode).toBe('REPORT_TYPE_UNSUPPORTED');
  });

  /**
   * P-2：导出并发闸（2026-10-26）
   *
   * 上限压到 1、队列压到 0，先手动占住唯一槽位，再发一次真实导出请求：
   * 必须 **429 + Retry-After + EXPORT_BUSY**，而不是排队或 500。
   *
   * 反向对照不可省：释放槽位后同一个请求必须 200 且真是 xlsx 附件。
   * 只断言"429"的话，接口整体坏掉（例如路由 404、守卫 403）也能被读成
   * "闸生效了"——这是本仓反复强调的"判据必须能被反证"。
   */
  test('P-2：并发已满且队列为 0 ⇒ 429（EXPORT_BUSY + Retry-After），释放后恢复 200', async () => {
    const gate = require('../../services/exportConcurrency');
    const KEYS = ['EXPORT_MAX_CONCURRENCY', 'EXPORT_MAX_QUEUE', 'EXPORT_QUEUE_TIMEOUT_MS'];
    const saved = Object.fromEntries(KEYS.map((k) => [k, process.env[k]]));
    process.env.EXPORT_MAX_CONCURRENCY = '1';
    process.env.EXPORT_MAX_QUEUE = '0';
    process.env.EXPORT_QUEUE_TIMEOUT_MS = '1000';
    gate.__resetForTest();
    const release = await gate.acquireExportSlot();
    try {
      const busy = await get('/api/reports/export?type=devices&format=xlsx');
      expect(busy.status).toBe(429);
      expect(busy.body.errors.errorCode).toBe('EXPORT_BUSY');
      expect(busy.headers['retry-after']).toBe('1');

      release();
      const ok = await get('/api/reports/export?type=devices&format=xlsx');
      expect(ok.status).toBe(200);
      expect(ok.headers['content-type']).toContain('spreadsheetml');
    } finally {
      gate.__resetForTest();
      for (const key of KEYS) {
        if (saved[key] === undefined) delete process.env[key];
        else process.env[key] = saved[key];
      }
    }
  });
});
