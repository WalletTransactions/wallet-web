'use strict';
// Переводы и «Всегда пропускать» на экране проверки выписки (change
// statement-transfers-screen). wallet-ai подменён: подмена повторяет правила
// групп wallet-ai 0.4.0 ровно настолько, сколько нужно экрану.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const lib = require('../lib');

const IMPORT = '99999999-9999-4999-8999-999999999999';
let browser;
let ctx;
let seed;
let second; // ещё один кошелёк той же валюты
let skipReason = process.env.E2E_SITE === 'deployed' ? 'подмена wallet-ai — только с локальным сервером' : '';
let rows;
let rules;
let patches;
let deleted;
let rulesFail;

const id = (n) => '88888888-8888-4888-8888-88888888888' + n;
function row(n, dir, description, amount, extra) {
  return Object.assign({
    row_id: id(n), lines: [{ n, text: description + ' ' + amount }], date: '2026-12-0' + n, amount, dir, description,
    pattern: description.toUpperCase(), comment: null, category_uuid: null, source: null, suggestion: null, check: null,
    match: null, match_candidates: null, decision: null, committed: false, edited: false, flow: null,
    counter_wallet_uuid: null, counter_source: null, transfer_reason: null,
  }, extra);
}
function groupOf(r) {
  if (r.decision === 'ignore') return 'ignored';
  if (r.dir === 'income') return 'income';
  if (r.dir === 'transfer') {
    r.transfer_reason = !r.counter_wallet_uuid ? 'no_wallet' : !r.flow ? 'no_flow' : null;
    return r.transfer_reason ? 'transfer' : 'ready';
  }
  return r.category_uuid ? 'ready' : 'needs_category';
}
function view() {
  const groups = {};
  rows.forEach((r) => { r.group = groupOf(r); groups[r.group] = (groups[r.group] || 0) + 1; });
  return {
    import_id: IMPORT, status: 'ready', wallet_uuid: seed.wallet.uuid, source_name: 'выписка.pdf', reconciled: true,
    created_at: '2026-12-24T10:00:00Z', expires_at: '2027-03-24T10:00:00Z', groups, unparsed: [], rows,
    operations: rows.filter((r) => r.group === 'ready' && r.decision !== 'skip')
      .map((r) => ({ uuid: r.row_id, row_id: r.row_id, amount: r.amount, date: r.date + ' 12:00:00', comment: '' })),
  };
}
function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body === undefined ? '' : JSON.stringify(body));
}

before(async () => {
  if (skipReason) return;
  await lib.start();
  browser = await lib.launch();
  try {
    ctx = await lib.newUserContext(browser);
    seed = await lib.seedLedger(ctx.context);
    second = { uuid: crypto.randomUUID(), name: 'E2E Карта' };
    const r = await lib.push(ctx.context, {
      account: [lib.accountRow(second.uuid, second.name, 1, 2, seed.currency.icon_uuid)],
      account_operating: [{ uuid: second.uuid, currency_uuid: seed.currency.uuid }],
    });
    assert.equal(r.status, 200);
  } catch (e) {
    if (e instanceof lib.RegistrationClosed) skipReason = e.message;
    else throw e;
  }
});
after(async () => {
  lib.setStub(null);
  if (ctx) await ctx.context.close();
  if (browser) await browser.close();
  await lib.stop();
});
beforeEach(() => {
  if (skipReason) return;
  rows = [
    row(1, 'expense', 'Taxi', '100.00', { category_uuid: seed.expense.uuid, source: 'user' }),
    row(2, 'transfer', 'На договор', '755.00', { flow: 'out' }),
    row(3, 'transfer', 'На договор', '20.00', { flow: 'out' }),
    row(4, 'transfer', 'Перевод себе', '30.00'),
    row(5, 'income', 'Проценты', '7.00'),
  ];
  rules = [
    { id: id(1), key_kind: 'ref', key: '3931', action: 'transfer', wallet_uuid: second.uuid },
    { id: id(2), key_kind: 'type', key: 'ATM', action: 'transfer', wallet_uuid: id(9) },
    { id: id(3), key_kind: 'pattern', key: 'ПРОЦЕНТЫ', action: 'ignore' },
    { id: id(4), key_kind: 'pattern', key: 'VOLI', action: 'category', category_uuid: seed.expense.uuid },
  ];
  patches = [];
  deleted = [];
  rulesFail = false;
  lib.setStub((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (!url.pathname.startsWith('/api/ai/')) return false;
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', () => {
      const p = url.pathname;
      if (p === '/api/ai/status') return send(res, 200, { enabled: true, features: ['statement_import'] });
      if (p === '/api/ai/statement-profiles') return send(res, 200, { profiles: [] });
      if (p === '/api/ai/imports') return send(res, 200, { imports: [] });
      if (p === '/api/ai/statement-rules') return rulesFail ? send(res, 503, { error: 'unavailable' }) : send(res, 200, { rules });
      if (p.startsWith('/api/ai/statement-rules/')) {
        deleted.push(p.split('/').pop());
        res.writeHead(204);
        return res.end();
      }
      if (p === '/api/ai/imports/' + IMPORT + '/rows') {
        const body = JSON.parse(text).rows;
        patches.push(body);
        body.forEach((e) => {
          const r = rows.find((x) => x.row_id === e.row_id);
          if (e.decision === 'include') e = { decision: null };
          Object.assign(r, e, e.counter_wallet_uuid ? { counter_source: 'manual' } : {});
          if (!e.counter_wallet_uuid) return;
          rows.filter((x) => x !== r && x.dir === 'transfer' && x.description === r.description).forEach((x) => {
            Object.assign(x, { counter_wallet_uuid: e.counter_wallet_uuid, counter_source: 'rule' });
          });
        });
        return send(res, 200, view());
      }
      if (p === '/api/ai/imports/' + IMPORT) return send(res, 200, view());
      return send(res, 404, { error: 'нет в подмене' });
    });
    return true;
  });
});

function t(name, fn) {
  test(name, async (tc) => {
    if (skipReason) return tc.skip(skipReason);
    try {
      return await fn(tc);
    } finally {
      await Promise.all(ctx.context.pages().map((p) => p.close()));
    }
  });
}
async function open(path, viewport) {
  const page = await ctx.context.newPage();
  page.setDefaultTimeout(8000); // wallet-ai подменён — долго ждать нечего
  if (viewport) await page.setViewportSize(viewport);
  await page.goto('/#/reports/ai' + path + '?from=2026-01-01&to=2026-01-31');
  return page;
}
async function openImport(viewport) {
  const page = await open('/import/' + IMPORT, viewport);
  await page.locator('#st-rows .st-row').first().waitFor();
  return page;
}
const at = (page, n) => page.locator('[data-row="' + id(n) + '"]');
const chip = (page, g) => page.locator('#st-chips [data-g="' + g + '"]');
async function pick(page, field, value) {
  await page.locator('#' + field + '-btn').scrollIntoViewIfNeeded();
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  await lib.pillSelect(page, field, value);
}
const counter = (n) => 'st-f-' + id(n) + '-counter';

t('чипы: «Переводы» включены сразу, доходы — нет', async () => {
  const page = await openImport();
  assert.equal(await chip(page, 'transfer').innerText(), 'Переводы 3');
  assert.equal(await chip(page, 'transfer').getAttribute('aria-pressed'), 'true');
  assert.equal(await chip(page, 'income').innerText(), 'Доходы 1');
  assert.equal(await chip(page, 'income').getAttribute('aria-pressed'), 'false');
  assert.equal(await page.locator('#st-rows .st-row').count(), 4);
});

t('перевод: один выбор кошелька — и вторая строка того же договора', async () => {
  const page = await openImport();
  const values = await page.locator('#' + counter(2) + '-picker .pill-picker-row').evaluateAll((els) => els.map((e) => e.textContent));
  assert.ok(!values.some((v) => v.includes(seed.wallet.name)), 'кошелёк импорта в списке не нужен');
  await pick(page, counter(2), second.uuid);
  await page.waitForFunction(() => document.querySelector('#st-chips [data-g="ready"] b').textContent === '3');
  assert.deepEqual(patches, [[{ row_id: id(2), counter_wallet_uuid: second.uuid }]]);
  assert.match(await at(page, 3).locator('.st-c-cat').innerText(), /E2E Карта[\s\S]*правило/);
});

t('перевод: направление неизвестно — подсказка и выбор', async () => {
  const page = await openImport();
  await pick(page, counter(4), second.uuid);
  await at(page, 4).getByText('укажите направление').waitFor();
  assert.equal(await at(page, 4).locator('[aria-pressed="true"]').count(), 0);
  await at(page, 4).getByRole('button', { name: 'Поступление' }).click();
  await page.waitForFunction((x) => document.querySelector('[data-row="' + x + '"]').classList.contains('st-g-ready'), id(4));
  assert.deepEqual(patches[1], [{ row_id: id(4), flow: 'in' }]);
  assert.equal(await at(page, 4).locator('[data-flow="in"]').getAttribute('aria-pressed'), 'true');
});

t('«Всегда пропускать» у дохода и «Вернуть»', async () => {
  const page = await openImport();
  await chip(page, 'income').click();
  await at(page, 5).getByRole('button', { name: 'Всегда пропускать' }).click();
  await page.waitForFunction(() => document.querySelector('#st-chips [data-g="ignored"] b').textContent === '1');
  assert.equal(await at(page, 5).count(), 0);
  await chip(page, 'ignored').click();
  assert.deepEqual(await at(page, 5).locator('.st-c-act button').allInnerTexts(), ['Вернуть']);
  await at(page, 5).getByRole('button', { name: 'Вернуть' }).click();
  await page.waitForFunction(() => document.querySelector('#st-chips [data-g="income"] b').textContent === '1');
  assert.deepEqual(patches.map((p) => p[0].decision), ['ignore', 'include']);
});

t('массовая категория — только расходам', async () => {
  const page = await openImport();
  await at(page, 2).locator('[data-sel]').check();
  assert.equal(await page.locator('#st-bulk-category').count(), 0);
  await at(page, 1).locator('[data-sel]').check();
  await pick(page, 'st-bulk-category', seed.income.uuid);
  await page.waitForFunction(() => !document.querySelector('.st-saving'));
  assert.deepEqual(patches, [[{ row_id: id(1), category_uuid: seed.income.uuid }]]);
});

t('подтверждение: расходы и переводы отдельно, предупреждение', async () => {
  const page = await openImport();
  await pick(page, counter(2), second.uuid);
  await page.locator('[data-write]', { hasText: 'Записать 3' }).click();
  const text = (await page.locator('.st-confirm').innerText()).replace(/\s/g, ' ');
  assert.match(text, /расходы [^,]*100/);
  assert.match(text, /переводы [^?]*775/);
  assert.match(text, /Ещё 1 перевод без кошелька или направления — не запишется/);
});

t('правила переводов: подписи, удаление, ошибка', async () => {
  rulesFail = true;
  const page = await open('');
  await page.locator('#st-flow-title').click();
  await page.getByText('Сервис правил недоступен').waitFor();
  rulesFail = false;
  await page.locator('[data-flow-retry]').click();
  await page.locator('[data-flow-rule]').first().waitFor();
  const texts = (await page.locator('[data-flow-rule]').allInnerTexts()).map((x) => x.replace(/\s+/g, ' '));
  assert.equal(texts.length, 3);
  assert.match(texts[0], /^номер …3931 перевод ↔ E2E Карта/);
  assert.match(texts[1], /^тип «ATM» перевод ↔ кошелька больше нет/);
  assert.match(texts[2], /^ПРОЦЕНТЫ всегда пропускать/);
  const first = page.locator('[data-flow-rule="' + id(1) + '"]');
  await first.getByRole('button', { name: 'Удалить' }).click();
  assert.equal(deleted.length, 0);
  await first.getByRole('button', { name: 'Да, удалить' }).click();
  await page.waitForFunction(() => document.querySelectorAll('[data-flow-rule]').length === 2);
  assert.deepEqual(deleted, [id(1)]);
  assert.equal(await page.locator('#st-flow-title').innerText(), 'Правила переводов и пропуска · 2');
});

t('телефон: строка перевода не шире экрана', async () => {
  const page = await openImport({ width: 360, height: 740 });
  if (process.env.SHOT) await page.screenshot({ path: process.env.SHOT + '-phone.png', fullPage: true });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  const box = await at(page, 2).boundingBox();
  assert.ok(box.x >= 0 && box.x + box.width <= 360);
  if (process.env.SHOT) {
    await page.setViewportSize({ width: 1280, height: 900 });
    await page.screenshot({ path: process.env.SHOT + '-desk.png', fullPage: true });
  }
});
