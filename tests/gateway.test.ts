import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import express from 'express';
import { randomUUID } from 'node:crypto';
import { openStore, issueCredential } from '../gateway/store.js';
import { createApp } from '../gateway/app.js';
import { loadConfig, validateConfig, type Config } from '../gateway/config.js';
import { Engine } from '../gateway/engine.js';
import { guardTool, WorkerZeroBlockedError } from '../sdk/js/workerzero.js';

async function fixture(options: { rate?: number; quota?: number; notify?: (notice: { id: string; tool: string; agent: string }) => Promise<void> } = {}) {
  let hits = 0; const bodies: any[] = [];
  const up = express(); up.use(express.json());
  up.post('/tool', (req, res) => { hits++; bodies.push(req.body); res.json({ accepted: true, secret: 'UPSTREAM_PRIVATE' }); });
  up.post('/redirect', (_req, res) => { res.redirect(307, '/tool'); });
  up.post('/large', (_req, res) => { hits++; res.json({ data: 'x'.repeat(300000) }); });
  up.post('/error', (_req, res) => { hits++; res.status(500).json({ secret: 'PRIVATE_ERROR' }); });
  const us = up.listen(0, '127.0.0.1'); await new Promise<void>(r => us.once('listening', r));
  const url = 'http://127.0.0.1:' + (us.address() as any).port;
  const tool = { name: 'read', url: url + '/tool', method: 'POST' as const, agents: ['a'], fields: { email: { type: 'string' as const }, query: { type: 'string' as const } }, redact: ['email'], resultFields: ['accepted'], callsPerMinute: options.rate ?? 20, quota: options.quota ?? 100 };
  const config: Config = validateConfig({ version: 1, retentionDays: 30, tools: [tool, { ...tool, name: 'send', approval: true }, { ...tool, name: 'export', denied: true }, { ...tool, name: 'drop_table' }, { ...tool, name: 'redirect', url: url + '/redirect' }, { ...tool, name: 'large', url: url + '/large' }, { ...tool, name: 'error', url: url + '/error' }] });
  const dir = mkdtempSync(path.join(tmpdir(), 'wz-test-')); const file = path.join(dir, 'db.sqlite');
  const db = openStore(file);
  const admin = issueCredential(db, 'admin', 'admin'); const agent = issueCredential(db, 'a', 'agent'); const other = issueCredential(db, 'b', 'agent');
  let clock = Date.now();
  const { app, engine } = createApp(db, config, 'test-hmac-key', () => clock, options.notify);
  const server = app.listen(0, '127.0.0.1'); await new Promise<void>(r => server.once('listening', r));
  const base = 'http://127.0.0.1:' + (server.address() as any).port;
  const call = async (route: string, body?: unknown, token = agent, key = randomUUID()) => {
    const r = await fetch(base + route, { method: body === undefined ? 'GET' : 'POST', headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', 'Idempotency-Key': key }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
    return { status: r.status, data: await r.json() };
  };
  const submit = (tool = 'read', args: any = {}, key = randomUUID()) => call('/v1/executions', { tool, arguments: args }, agent, key);
  return { db, file, engine, config, admin, agent, other, base, call, submit, bodies, hits: () => hits, advance: (ms: number) => { clock += ms; }, cleanup: async () => { await Promise.all([new Promise<void>(r => server.close(() => r())), new Promise<void>(r => us.close(() => r()))]); db.close(); rmSync(dir, { recursive: true }); } };
}
test('gateway executes allowed tools, blocks restricted/unknown/invalid calls, sanitizes arguments and results', async () => {
  const f = await fixture();
  try {
    const allowed = await f.submit('read', { email: 'PRIVATE_EMAIL', query: 'hello' });
    assert.equal(allowed.data.state, 'succeeded'); assert.deepEqual(f.bodies[0], { email: '[REDACTED]', query: 'hello' });
    assert.deepEqual(allowed.data.result, { upstreamStatus: 200, accepted: true });
    for (const [name, args] of [['export', {}], ['missing', {}], ['read', { unexpected: true }], ['read', { query: 7 }]] as any[]) assert.equal((await f.submit(name, args)).data.state, 'blocked');
    assert.equal(f.hits(), 1);
    assert(!JSON.stringify(f.db.prepare('SELECT * FROM executions').all()).includes('PRIVATE_EMAIL'));
    assert(!JSON.stringify(f.db.prepare('SELECT * FROM executions').all()).includes('UPSTREAM_PRIVATE'));
    assert.equal((await f.call('/v1/admin/audit', undefined, f.admin)).status, 200);
  } finally { await f.cleanup(); }
});
test('authentication and ownership protect admin and execution APIs', async () => {
  const f = await fixture();
  try {
    for (const route of ['/v1/admin/agents', '/v1/admin/audit', '/v1/admin/policies']) {
      assert.equal((await f.call(route, undefined, '')).status, 401);
      assert.equal((await f.call(route)).status, 403);
    }
    const e = await f.submit();
    assert.equal((await f.call('/v1/executions/' + e.data.id, undefined, f.other)).status, 404);
    assert.equal((await f.call('/v1/admin/agents/a/unlock', {})).status, 403);
    assert.equal((await f.call('/v1/executions', { tool: 'read', arguments: {}, agentId: 'admin' })).status, 400);
    assert.equal((await f.call('/v1/executions', { tool: 'read', arguments: {} }, f.admin)).status, 403);
  } finally { await f.cleanup(); }
});
test('flight recorder replay is non-dispatching and emergency pause is admin-only', async () => {
  const f = await fixture();
  try {
    const { data } = await f.submit('read', { email: 'PRIVATE_EMAIL' });
    const base = '/v1/admin/executions/' + data.id;
    assert.equal((await f.call(base + '/events')).status, 403);
    const events = await f.call(base + '/events', undefined, f.admin);
    assert.deepEqual(events.data.map((e: any) => e.kind), ['running:POLICY_PASS', 'succeeded:EXECUTED']);
    const simulated = await f.call(base + '/replay', {}, f.admin);
    assert.equal(simulated.data.simulation, true);
    assert.equal(simulated.data.mockDispatch, true);
    assert(!JSON.stringify(simulated).includes('PRIVATE_EMAIL'));
    assert.equal(f.hits(), 1);
    assert.equal((await f.call('/v1/admin/agents/pause-all', {})).status, 403);
    assert.equal((await f.call('/v1/admin/agents/pause-all', {}, f.admin)).data.count, 2);
    assert.equal((await f.submit()).data.reason, 'AGENT_LOCKED');
  } finally { await f.cleanup(); }
});
test('SDK budget, dangerous tool and rate rules agree in dry runs, replay and live submissions', async () => {
  const f = await fixture({ rate: 100 });
  try {
    const sample = { agent: 'a', mode: 'guard', tool: 'read', arguments: { query: 'secret@example.com' }, usage: { tokens: 5001 } };
    const predict = (body: unknown) => f.call('/v1/admin/policies/test', body, f.admin);
    assert.equal((await predict(sample)).data.reason, 'BUDGET_EXCEEDED');
    assert.equal((await predict({ ...sample, usage: { costUsd: 5.01 } })).data.reason, 'BUDGET_EXCEEDED');
    assert.equal((await predict({ ...sample, usage: { tokens: -1 } })).status, 400);
    assert.equal((await predict({ ...sample, tool: 'drop_table' })).data.reason, 'TOOL_DENIED');
    const blocked = await f.engine.submit('a', {tool:'read',arguments:sample.arguments}, randomUUID(), {tokens:5001,micros:0});
    assert.equal(blocked.reason, 'BUDGET_EXCEEDED');
    await f.call('/v1/admin/agents/a/unlock', {}, f.admin);
    const replay = () => f.call('/v1/admin/executions/' + blocked.id + '/replay', {}, f.admin);
    const result = (await replay()).data;
    assert.equal(result.original.reason, blocked.reason);
    assert.equal(result.evaluation.reason, blocked.reason);
    assert.equal(result.live.reason, blocked.reason);
    assert(!JSON.stringify(f.db.prepare('SELECT * FROM decision_context').all()).includes('secret@example.com'));
    assert.equal(f.db.prepare('SELECT * FROM usage').get(), undefined);
    f.db.prepare('DELETE FROM decision_context').run();
    assert.equal((await replay()).data.evaluation.decision, 'UNAVAILABLE');
    for (let i = 0; i < 20; i++) await f.engine.submit('a', {tool:'read',arguments:{}},randomUUID(),{tokens:1,micros:0});
    assert.equal((await predict({ ...sample, usage: {} })).data.reason, 'RATE_LIMIT_EXCEEDED');
    assert.equal(f.hits(), 0);
  } finally { await f.cleanup(); }
});
test('permission diff estimates each historical call without modifying the active registry or dispatching', async () => {
  const f = await fixture();
  try {
    await f.submit(); await f.submit();
    const draft = structuredClone(f.config);
    draft.tools[0].quota = 1;
    draft.tools[1].agents = ['b'];
    const route = '/v1/admin/policies/diff';
    assert.equal((await f.call(route, draft)).status, 403);
    const diff = (await f.call(route, draft, f.admin)).data;
    assert.equal(diff.examined, 2);
    assert.equal(diff.newlyBlocked, 1);
    assert.equal(diff.changed[0].evaluation.reason, 'QUOTA_EXCEEDED');
    assert(diff.changes.some((c: any) => c.field === 'agents'));
    assert.equal(f.hits(), 2);
    assert.equal((await f.call('/v1/admin/executions?state=succeeded&agent=a&tool=read&search=EXEC', undefined, f.admin)).data.total, 2);
    assert.equal((await f.call('/v1/admin/executions?search=missing', undefined, f.admin)).data.total, 0);
    f.advance(86_400_001);
    assert.equal((await f.call(route, draft, f.admin)).data.examined, 0);
  } finally { await f.cleanup(); }
});
test('community templates validate and draft validation never activates policies', async () => {
  for (const name of readdirSync('config/templates').filter(name => name.endsWith('.json'))) {
    assert(loadConfig('config/templates/' + name).tools.length > 0);
  }
  const f = await fixture();
  try {
    const draft = structuredClone(f.config);
    draft.tools[0].denied = true;
    assert.equal((await f.call('/v1/admin/policies/validate', draft)).status, 403);
    assert.equal((await f.call('/v1/admin/policies/validate', draft, f.admin)).status, 200);
    assert.equal((await f.submit()).data.state, 'succeeded');
    draft.tools[0].callsPerMinute = 0;
    assert.equal((await f.call('/v1/admin/policies/validate', draft, f.admin)).status, 400);
  } finally { await f.cleanup(); }
});
test('a new pending execution emits a single minimal notification across duplicates', async () => {
  const notices: unknown[] = [];
  const f = await fixture({ notify: async notice => { notices.push(notice); } });
  try {
    const key = randomUUID();
    const first = await f.submit('send', { email: 'private@example.test' }, key);
    await f.submit('send', { email: 'private@example.test' }, key);
    assert.equal(first.data.state, 'pending');
    assert.deepEqual(notices, [{ id: first.data.id, tool: 'send', agent: 'a' }]);
    assert.equal(f.hits(), 0);
  } finally { await f.cleanup(); }
});
test('concurrent duplicates execute once and changed payload conflicts', async () => {
  const f = await fixture();
  try {
    const key = randomUUID();
    const responses = await Promise.all(Array.from({ length: 10 }, () => f.submit('read', {}, key)));
    assert.equal(new Set(responses.map(r => r.data.id)).size, 1); assert.equal(f.hits(), 1);
    assert.equal((await f.submit('read', { query: 'different' }, key)).status, 409);
  } finally { await f.cleanup(); }
});
test('concurrent redacted requests cannot exceed quota; lock survives database reopen', async () => {
  const f = await fixture({ quota: 2 });
  try {
    const results = await Promise.all(Array.from({ length: 8 }, () => f.submit('read', { email: 'SECRET_VALUE' })));
    assert.equal(results.filter(r => r.data.state === 'succeeded').length, 2); assert.equal(f.hits(), 2);
    const reopened = openStore(f.file);
    assert.equal((reopened.prepare("SELECT locked FROM credentials WHERE id='a'").get() as any).locked, 1);
    assert.equal((reopened.prepare("SELECT total FROM usage WHERE agent='a'").get() as any).total, 2);
    reopened.close();
  } finally { await f.cleanup(); }
});
test('rate limits cover redacted requests and do not automatically unlock agents', async () => {
  const f = await fixture({ rate: 1 });
  try {
    await f.submit('read', { email: 'private' });
    assert.equal((await f.submit('read', { email: 'private' })).data.reason, 'RATE_LIMIT_EXCEEDED');
    f.advance(61000);
    assert.equal((await f.submit()).data.reason, 'AGENT_LOCKED');
    await f.call('/v1/admin/agents/a/unlock', {}, f.admin);
    assert.equal((await f.submit()).data.state, 'succeeded');
  } finally { await f.cleanup(); }
});
test('pending actions are bound, sanitized, approved once, denied and expired without upstream calls', async () => {
  const f = await fixture();
  try {
    const e = await f.submit('send', { email: 'SECRET_VALUE' });
    assert.equal(e.data.state, 'pending'); assert.equal(f.hits(), 0);
    assert.equal((await f.call('/v1/admin/approvals/' + e.data.id + '/approve', {})).status, 403);
    const approve = '/v1/admin/approvals/' + e.data.id + '/approve';
    const results = await Promise.all([f.call(approve, {}, f.admin), f.call(approve, {}, f.admin)]);
    assert(results.some(r => r.status === 409)); assert.equal(f.hits(), 1);
    const denied = await f.submit('send');
    assert.equal((await f.call('/v1/admin/approvals/' + denied.data.id + '/deny', {}, f.admin)).data.state, 'denied');
    const expired = await f.submit('send'); f.advance(1800001);
    assert.equal((await f.call('/v1/admin/approvals/' + expired.data.id + '/approve', {}, f.admin)).data.state, 'expired');
    assert.equal(f.hits(), 1);
  } finally { await f.cleanup(); }
});
test('approvals recheck agent locks and policy versions; interrupted dispatch becomes unknown', async () => {
  const f = await fixture();
  try {
    const pending = await f.submit('send');
    await f.call('/v1/admin/agents/a/lock', {}, f.admin);
    assert.equal((await f.call('/v1/admin/approvals/' + pending.data.id + '/approve', {}, f.admin)).data.reason, 'AGENT_LOCKED');
    await f.call('/v1/admin/agents/a/unlock', {}, f.admin);
    const changed = await f.submit('send');
    const config = structuredClone(f.config); config.tools[0].quota++;
    const restarted = new Engine(f.db, config, 'test-hmac-key');
    assert.equal((await restarted.resolve(changed.data.id, true)).reason, 'POLICY_CHANGED');
    const e = await f.submit(); f.db.prepare("UPDATE executions SET state='running' WHERE id=?").run(e.data.id);
    const recovered = new Engine(f.db, config, 'test-hmac-key');
    assert.equal(recovered.get(e.data.id).state, 'unknown');
    assert.equal(f.hits(), 1);
  } finally { await f.cleanup(); }
});
test('redirects, oversized responses and upstream errors never retry or leak response bodies', async () => {
  const f = await fixture();
  try {
    assert.equal((await f.submit('redirect')).data.reason, 'UPSTREAM_REDIRECT_REJECTED');
    assert.equal(f.hits(), 0);
    assert.equal((await f.submit('large')).data.state, 'unknown');
    const e = await f.submit('error');
    assert.equal(e.data.state, 'unknown'); assert(!JSON.stringify(e).includes('PRIVATE_ERROR'));
    assert.equal(f.hits(), 2);
  } finally { await f.cleanup(); }
});
test('policy validation rejects unsafe destinations and malformed rule configuration', () => {
  assert.throws(() => validateConfig({ version: 1, retentionDays: 30, tools: [{ name: 'x', method: 'POST', url: 'file:///secret' }] }));
});
test('restart preserves pending approvals and idempotency; approval uses its original sanitized payload', async () => {
  const f = await fixture();
  try {
    const key = randomUUID();
    const e = await f.submit('send', { email: 'ORIGINAL_PRIVATE', query: 'original' }, key);
    const restarted = new Engine(f.db, f.config, 'test-hmac-key');
    assert.equal(restarted.get(e.data.id).state, 'pending');
    const duplicate = await restarted.submit('a', { tool: 'send', arguments: { email: 'ORIGINAL_PRIVATE', query: 'original' } }, key);
    assert.equal(duplicate.id, e.data.id);
    await f.call('/v1/admin/approvals/' + e.data.id + '/approve', { arguments: { query: 'changed' } }, f.admin);
    assert.deepEqual(f.bodies[0], { email: '[REDACTED]', query: 'original' });
    const again = await restarted.submit('a', { tool: 'send', arguments: { email: 'ORIGINAL_PRIVATE', query: 'original' } }, key);
    assert.equal(again.state, 'succeeded'); assert.equal(f.hits(), 1);
  } finally { await f.cleanup(); }
});
test('delayed approval obeys current rate window even when lifetime quota is exactly reserved', async () => {
  const f = await fixture({ rate: 1, quota: 2 });
  try {
    const old = await f.submit('send'); f.advance(61000);
    const current = await f.submit('send');
    assert.equal(current.data.state, 'pending');
    const r = await f.call('/v1/admin/approvals/' + old.data.id + '/approve', {}, f.admin);
    assert.equal(r.data.reason, 'RATE_LIMIT_EXCEEDED'); assert.equal(f.hits(), 0);
    assert.equal((await f.call('/v1/admin/approvals/' + current.data.id + '/approve', {}, f.admin)).data.state, 'succeeded');
  } finally { await f.cleanup(); }
});
test('advisory policy testing never executes or consumes quota; credential rotation revokes old token', async () => {
  const f = await fixture();
  try {
    assert.equal((await f.call('/intercept', { toolName: 'read', toolArgs: {} })).data.advisoryOnly, true);
    assert.equal((await f.call('/v1/admin/policies/test', { agent: 'a', tool: 'read', arguments: {} }, f.admin)).data.decision, 'ALLOW');
    assert.equal(f.hits(), 0); assert.equal((f.db.prepare('SELECT COUNT(*) AS n FROM usage').get() as any).n, 0);
    const rotation = await f.call('/v1/admin/agents/a/rotate', {}, f.admin);
    assert.equal((await f.submit()).status, 401);
    assert.equal((await f.call('/v1/executions', { tool: 'read', arguments: {} }, rotation.data.token)).data.state, 'succeeded');
  } finally { await f.cleanup(); }
});

test('local SDK passes through clean arguments and redacts email, phone, SSN and key in place', async () => {
  const f = await fixture();
  try {
    const protect = guardTool('read', (args: { query: string }) => args.query, { token: f.agent, baseUrl: f.base });
    assert.equal(await protect({ query: 'ticket 25' }), 'ticket 25');
    const sensitive = 'dev@example.test, (202) 555-0191, 000-12-3456, sk-demo0123456789';
    assert.equal(await protect({ query: sensitive }), '[REDACTED_EMAIL], [REDACTED_PHONE], [REDACTED_SSN], [REDACTED_KEY]');
    assert.equal(f.hits(), 0);
    for (const text of sensitive.split(', ')) assert(!JSON.stringify(f.db.prepare('SELECT args FROM executions').all()).includes(text));
    const blocked = guardTool('drop_table', () => assert.fail('Blocked local function ran'), { token: f.agent, baseUrl: f.base });
    await assert.rejects(blocked({}), { name: 'WorkerZeroBlockedError', reason: 'TOOL_DENIED' });
  } finally { await f.cleanup(); }
});

test('local guard masks supported sensitive formats without changing ticket references or calling upstream', async () => {
  const f = await fixture();
  try {
    const protect = guardTool('read', (args: { query: string }) => args.query, { token: f.agent, baseUrl: f.base });
    const cases = [
      ['email in angle brackets', 'Contact <dev.team+alerts@example.co.uk>.', 'Contact <[REDACTED_EMAIL]>.'],
      ['parenthesized phone', 'Call (202) 555-0191.', 'Call [REDACTED_PHONE].'],
      ['country-code phone', 'Call +1 202.555.0191;', 'Call [REDACTED_PHONE];'],
      ['SSN after a label', 'SSN: 123-45-6789.', 'SSN: [REDACTED_SSN].'],
      ['OpenAI-style key', 'key=(sk-demo0123456789)', 'key=([REDACTED_KEY])'],
      ['GitHub-style key', 'token: ghp_123456789012345!', 'token: [REDACTED_KEY]!'],
      ['Google-style key', 'token=AIza123456789012345678901234567890,', 'token=[REDACTED_KEY],'],
      ['AWS-style key', 'token=AKIA1234567890ABCDEF.', 'token=[REDACTED_KEY].'],
      ['ordinary ticket references', 'tickets INC-2026-0019 and PROJ-1234', 'tickets INC-2026-0019 and PROJ-1234'],
    ] as const;

    for (const [, input, expected] of cases) assert.equal(await protect({ query: input }), expected);
    assert.equal(f.hits(), 0);
  } finally { await f.cleanup(); }
});

test('guard locks the agent on its 21st same-tool call and retains that lock', async () => {
  const f = await fixture({ rate: 50 });
  try {
    const submit = () => f.call('/intercept', { mode: 'guard', toolName: 'read', toolArgs: {} });
    for (let i = 0; i < 20; i++) assert.equal((await submit()).data.decision, 'ALLOW');
    assert.deepEqual((await submit()).data, { decision: 'BLOCK', reason: 'RATE_LIMIT_EXCEEDED' });
    f.advance(61_000);
    assert.equal((await submit()).data.reason, 'AGENT_LOCKED');
  } finally { await f.cleanup(); }
});

for (const [limit, over] of [
  [{ tokens: 5000 }, { tokens: 1 }],
  [{ costUsd: 5 }, { costUsd: 0.01 }]
]) test('guard locks over ' + Object.keys(limit)[0] + ' budget across tools', async () => {
  const f = await fixture();
  try {
    const submit = (toolName: string, usage: { tokens?: number; costUsd?: number }) => f.call('/intercept', { mode: 'guard', toolName, toolArgs: {}, usage });
    assert.equal((await submit('read', limit)).data.decision, 'ALLOW');
    assert.equal((await submit('send', over)).data.reason, 'BUDGET_EXCEEDED');
    assert.equal((await submit('read', {})).data.reason, 'AGENT_LOCKED');
    assert.equal(f.hits(), 0);
  } finally { await f.cleanup(); }
});

test('guard approval is private, releases sanitized arguments and never dispatches HTTP', async () => {
  const f = await fixture();
  try {
    const e = await f.call('/intercept', { mode: 'guard', toolName: 'send', toolArgs: { query: 'dev@example.test' } });
    assert.equal(e.data.decision, 'PENDING');
    const approval = '/approvals/' + e.data.approvalId;
    assert.equal((await f.call(approval + '/status', undefined, f.other)).status, 404);
    assert.equal((await f.call(approval + '/approve', {})).status, 403);
    assert.equal((await f.call(approval + '/status')).data.status, 'pending');
    assert.equal((await f.call(approval + '/approve', {}, f.admin)).data.state, 'authorized');
    assert.deepEqual((await f.call(approval + '/status')).data, { status: 'approved', sanitizedArgs: { query: '[REDACTED_EMAIL]' } });
    assert.equal(f.hits(), 0);
    const timed = guardTool('send', () => assert.fail('Pending action ran locally'), { token: f.agent, baseUrl: f.base, timeoutMs: 500, pollIntervalMs: 20 });
    await assert.rejects(timed({}), WorkerZeroBlockedError);
  } finally { await f.cleanup(); }
});
