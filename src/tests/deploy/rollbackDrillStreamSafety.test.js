'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const mongoose = require('mongoose');
const {
  backupCollection,
  restoreCollection,
  verifySnapshot,
  fingerprintCollection,
  stageRollbackCollection,
  replaceWithStagedCollection,
} = require('../../../scripts/run-rollback-drill');

const ROOT = path.join(__dirname, '..', '..', '..');
const SCRIPT = path.join(ROOT, 'scripts', 'run-rollback-drill.js');

describe('回滚快照流安全与内容级校验', () => {
  let dir;
  let source;
  let target;
  let fileSeq = 0;

  const nextFile = () => path.join(dir, `snapshot-${process.pid}-${fileSeq++}.enc`);
  const seed = async (docs) => {
    await source.insertMany(docs);
    const file = nextFile();
    const snapshot = await backupCollection(source, file);
    return { file, snapshot };
  };

  beforeAll(async () => {
    if (mongoose.connection.readyState === 0) await mongoose.connect(process.env.MONGODB_URI);
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rollback-stream-'));
    source = mongoose.connection.db.collection(`rollback_stream_source_${process.pid}`);
    target = mongoose.connection.db.collection(`rollback_stream_target_${process.pid}`);
  });

  beforeEach(async () => {
    await source.deleteMany({});
    await target.deleteMany({});
  });

  afterAll(async () => {
    await source.drop().catch(() => {});
    await target.drop().catch(() => {});
    await mongoose.connection.db
      .collection(`__rollback_staging_${process.pid}_${source.collectionName}`)
      .drop()
      .catch(() => {});
    fs.rmSync(dir, { recursive: true, force: true });
    if (mongoose.connection.readyState !== 0) await mongoose.connection.close();
  });

  test('完整落盘的加密快照可恢复，恢复库的内容摘要与快照一致', async () => {
    const docs = [
      { _id: new mongoose.Types.ObjectId(), marker: 'a', at: new Date('2026-01-01T00:00:00Z') },
      { _id: new mongoose.Types.ObjectId(), marker: 'b', nested: { z: 1, a: 2 } },
      { _id: new mongoose.Types.ObjectId(), marker: 'c', list: [1, 2, 3] },
    ];
    const { file, snapshot } = await seed(docs);

    expect(snapshot.count).toBe(3);
    await restoreCollection(target, file);

    const restored = await fingerprintCollection(target);
    expect(restored.count).toBe(snapshot.count);
    expect(restored.sha256).toBe(snapshot.sha256);
  });

  test('条数不变但字段值改变时内容摘要必须改变', async () => {
    await source.insertMany([{ marker: 'before' }, { marker: 'stable' }]);
    const before = await fingerprintCollection(source);
    await source.updateOne({ marker: 'before' }, { $set: { marker: 'after' } });
    const after = await fingerprintCollection(source);

    expect(after.count).toBe(before.count);
    expect(after.sha256).not.toBe(before.sha256);
  });

  test('密文认证失败：预检拒绝，restoreCollection 也不会写入任何文档', async () => {
    const { file } = await seed([{ marker: 'authentic' }]);
    const encrypted = fs.readFileSync(file);
    encrypted[encrypted.length - 1] ^= 1;
    fs.writeFileSync(file, encrypted);

    await expect(verifySnapshot(file)).rejects.toThrow();
    await expect(restoreCollection(target, file)).rejects.toThrow();
    expect(await target.countDocuments({})).toBe(0);
  });

  test('bulkWrite 拒绝必须经 cb(error) 回到 pipeline，不得悬挂或静默成功', async () => {
    const docs = Array.from({ length: 1000 }, (_, index) => ({ marker: index }));
    const { file } = await seed(docs);
    const brokenTarget = {
      bulkWrite: jest.fn().mockRejectedValue(new Error('injected bulkWrite failure')),
    };

    await expect(restoreCollection(brokenTarget, file)).rejects.toThrow(
      'injected bulkWrite failure'
    );
    expect(brokenTarget.bulkWrite).toHaveBeenCalledTimes(1);
  });

  test('临时回灌验证失败不动源集合；原子替换后内容与原索引都保留', async () => {
    await source.createIndex({ marker: 1 }, { unique: true, name: 'marker_unique' });
    const { file, snapshot } = await seed([{ marker: 'a' }, { marker: 'b' }]);
    const before = await fingerprintCollection(source);

    await expect(
      stageRollbackCollection(mongoose.connection.db, source.collectionName, file, {
        documents: snapshot.count,
        sha256: '0'.repeat(64),
      })
    ).rejects.toThrow('拒绝替换源集合');
    expect(await fingerprintCollection(source)).toEqual(before);

    await stageRollbackCollection(mongoose.connection.db, source.collectionName, file, {
      documents: snapshot.count,
      sha256: snapshot.sha256,
    });
    await replaceWithStagedCollection(mongoose.connection.db, source.collectionName);
    expect(await fingerprintCollection(source)).toEqual(snapshot);
    const indexNames = (await source.listIndexes().toArray()).map((index) => index.name);
    expect(indexNames).toContain('marker_unique');
  });

  test('主流程先预检全部快照，且不存在直接清生源集合的 deleteMany', () => {
    const text = fs.readFileSync(SCRIPT, 'utf8');
    const precheck = text.indexOf('await verifySnapshot(path.join(backupDir');
    const staging = text.indexOf('await stageRollbackCollection(');
    const replacement = text.indexOf('await replaceWithStagedCollection(database, name)');
    expect(precheck).toBeGreaterThan(-1);
    expect(staging).toBeGreaterThan(precheck);
    expect(replacement).toBeGreaterThan(staging);
    expect(text).not.toContain('database.collection(name).deleteMany({})');
  });
});
