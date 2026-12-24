'use strict';
// «Правила продавцов» в разделе выписок (change merchant-rules-screen).
// wallet-ai подменён целиком: правила живут в памяти теста.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const lib = require('../lib');

const API = '/api/ai/merchant-rules';
const IMPORT = '99999999-9999-4999-8999-999999999999';
let browser;
let ctx;
let seed;
let skipReason = process.env.E2E_SITE === 'deployed' ? 'подмена wallet-ai — только с локальным сервером' : '';
let rules;
let calls; // «МЕТОД путь?запрос» и тело
let fail; // (method) → [status, body] вместо обычного ответа
let page_size;

function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(body === undefined ? '' : JSON.stringify(body));
}
function rule(id, pattern, category) {
  return { id: id.repeat(8) + '-0000-4000-8000-000000000000', pattern, category_uuid: category, updated_at: '2026-12-24T10:00:00Z' };
}

function rulesApi(req, res, url, body) {
  calls.push({ method: req.method, url: req.url, body });
  const bad = fail && fail(req.method);
  if (bad) return send(res, bad[0], bad[1]);
  const id = url.pathname.slice(API.length + 1);
  if (req.method === 'GET') {
    const q = (url.searchParams.get('q') || '').toUpperCase();
    const from = Number(url.searchParams.get('cursor') || 0);
    const found = rules.filter((r) => r.pattern.includes(q));
    const next = from + page_size < found.length ? String(from + page_size) : null;
    return send(res, 200, { rules: found.slice(from, from + page_size), next_cursor: next });
  }
  if (req.method === 'POST') {
    const pattern = body.pattern.toUpperCase().replace(/\d+$/, '');
    const old = rules.find((r) => r.pattern === pattern);
    if (old) old.category_uuid = body.category_uuid;
    else rules.unshift(rule('c', pattern, body.category_uuid));
    return send(res, old ? 200 : 201, old || rules[0]);
  }
  const r = rules.find((x) => x.id === id);
  if (!r) return send(res, 404, { error: 'правила нет' });
  if (req.method === 'DELETE') {
    rules = rules.filter((x) => x !== r);
    res.writeHead(204);
    return res.end();
  }
  r.category_uuid = body.category_uuid;
  return send(res, 200, r);
}

function importView() {
  return {
    import_id: IMPORT, status: 'ready', wallet_uuid: seed.wallet.uuid, source_name: 'выписка.csv',
    created_at: '2026-12-24T10:00:00Z', expires_at: '2027-03-24T10:00:00Z', progress: { done: 1, total: 1 },
    counts: { rows: 1, committed: 0 }, groups: { ready: 1 }, unparsed: [], operations: [],
    rows: [{
      row_id: '88888888-8888-4888-8888-888888888888', lines: [{ n: 1, text: 'VOLI41 -10,00' }], date: '2026-12-01', amount: '10.00',
      dir: 'expense', description: 'VOLI41', pattern: 'VOLI', comment: null, category_uuid: seed.expense.uuid, source: 'rule',
      suggestion: null, check: null, match: null, decision: null, committed: false, group: 'ready',
    }],
  };
}

before(async () => {
  if (skipReason) return;
  await lib.start();
  browser = await lib.launch();
  try {
    ctx = await lib.newUserContext(browser);
    seed = await lib.seedLedger(ctx.context);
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
  rules = [rule('a', 'VOLI', seed.expense.uuid), rule('b', 'TEAMEDICA', seed.income.uuid)];
  calls = [];
  fail = null;
  page_size = 100;
  lib.setStub((req, res) => {
    const url = new URL(req.url, 'http://x');
    if (!url.pathname.startsWith('/api/ai/')) return false;
    let text = '';
    req.on('data', (c) => { text += c; });
    req.on('end', () => {
      if (url.pathname === '/api/ai/status') return send(res, 200, { enabled: true, features: ['statement_import'] });
      if (url.pathname === '/api/ai/statement-profiles') return send(res, 200, { profiles: [] });
      if (url.pathname === '/api/ai/imports') return send(res, 200, { imports: [importView()] });
      if (url.pathname === '/api/ai/imports/' + IMPORT) return send(res, 200, importView());
      if (url.pathname.startsWith(API)) return rulesApi(req, res, url, text ? JSON.parse(text) : null);
      return send(res, 404, { error: 'нет в подмене' });
    });
    return true;
  });
});

async function openAi(viewport) {
  const page = await ctx.context.newPage();
  page.setDefaultTimeout(8000); // wallet-ai подменён — долго ждать нечего
  if (viewport) await page.setViewportSize(viewport);
  await page.goto('/#/reports/ai?from=2026-01-01&to=2026-01-31');
  await page.locator('#st-rules-title').waitFor();
  return page;
}
async function openRules(viewport) {
  const page = await openAi(viewport);
  await page.locator('#st-rules-title').click();
  return page;
}
const names = (page) => page.locator('.st-rule-row .st-own-name').allInnerTexts();
const title = (page) => page.locator('#st-rules-title').innerText();
const row = (page, pattern) => page.locator('.st-rule-row', { hasText: pattern });
// Список пилюли закрывается от прокрутки. Playwright прокручивает и кликает в
// одном кадре, поэтому сначала прокрутка, потом выбор.
async function pick(page, id, value) {
  await page.locator('#' + id + '-btn').scrollIntoViewIfNeeded();
  await page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))));
  await lib.pillSelect(page, id, value);
}
const last = () => calls[calls.length - 1];
const waitCount = (page, n) => page.waitForFunction((k) => document.querySelectorAll('.st-rule-row').length === k, n);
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

t('список: запрос только при раскрытии, продавец и категория с иконкой', async () => {
  const page = await openAi();
  await page.waitForTimeout(300);
  assert.strictEqual(calls.length, 0);
  await page.locator('#st-rules-title').click();
  await waitCount(page, 2);
  assert.deepStrictEqual(await names(page), ['VOLI', 'TEAMEDICA']);
  assert.strictEqual(await title(page), 'Правила продавцов · 2');
  assert.strictEqual(await row(page, 'VOLI').locator('.pill-picker-display').innerText(), seed.expense.name);
  assert.strictEqual(await row(page, 'VOLI').locator('.pill-picker-display .pill-picker-icon').count(), 1);
  assert.strictEqual(calls.length, 1);
});

t('правил нет — подсказка, откуда они берутся', async () => {
  rules = [];
  const page = await openRules();
  await page.getByText('Правил пока нет — они появятся, когда вы выберете категорию в разборе выписки').waitFor();
  assert.strictEqual(await title(page), 'Правила продавцов · 0');
});

t('страницы: «Показать ещё» догружает, счётчик с плюсом', async () => {
  page_size = 1;
  const page = await openRules();
  await waitCount(page, 1);
  assert.strictEqual(await title(page), 'Правила продавцов · 1+');
  await page.locator('[data-rules-more]').click();
  await waitCount(page, 2);
  assert.strictEqual(await title(page), 'Правила продавцов · 2');
  assert.strictEqual(await page.locator('[data-rules-more]').count(), 0);
});

t('поиск: один запрос с q, фокус остаётся, сброс возвращает список', async () => {
  const page = await openRules();
  await waitCount(page, 2);
  await page.locator('#st-rules-q').pressSequentially('voli', { delay: 30 });
  await waitCount(page, 1);
  assert.deepStrictEqual(await names(page), ['VOLI']);
  assert.strictEqual(calls.length, 2);
  assert.match(last().url, /\?q=voli$/);
  assert.strictEqual(await page.evaluate(() => document.activeElement.id), 'st-rules-q');
  assert.strictEqual(await title(page), 'Правила продавцов · 2');
  await page.locator('#st-rules-q').fill('нет такого');
  await page.getByText('Ничего не найдено', { exact: true }).locator('visible=true').waitFor();
  await page.locator('#st-rules-q').fill('');
  await waitCount(page, 2);
});

t('смена категории: PATCH; ошибка возвращает прежнюю и называет причину', async () => {
  const page = await openRules();
  await waitCount(page, 2);
  const id = rules[0].id;
  await pick(page, 'st-rule-' + id, seed.income.uuid);
  await page.waitForFunction(([i, v]) => {
    const btn = document.getElementById('st-rule-' + i + '-btn');
    return btn && !btn.disabled && document.getElementById('st-rule-' + i).value === v;
  }, [id, seed.income.uuid]);
  assert.strictEqual(last().method, 'PATCH');
  assert.deepStrictEqual(last().body, { category_uuid: seed.income.uuid });

  fail = (m) => (m === 'PATCH' ? [400, { error: 'unknown_category' }] : null);
  await pick(page, 'st-rule-' + id, seed.expense.uuid);
  await row(page, 'VOLI').locator('.st-row-error').waitFor();
  assert.strictEqual(await row(page, 'VOLI').locator('.st-row-error').innerText(), 'Такой категории больше нет — обновите страницу');
  assert.strictEqual(await page.locator('#st-rule-' + id).inputValue(), seed.income.uuid);
});

t('удаление: «Нет» оставляет, «Да» убирает и уменьшает счётчик', async () => {
  const page = await openRules();
  await waitCount(page, 2);
  await row(page, 'VOLI').getByRole('button', { name: 'Удалить правило VOLI' }).click();
  await page.getByText('Удалить правило? Новые выписки с этим продавцом снова пойдут через ИИ').waitFor();
  await page.locator('[data-rule-del-no]').click();
  assert.strictEqual(await page.locator('.st-rule-row').count(), 2);
  assert.ok(calls.every((c) => c.method === 'GET'));
  await row(page, 'VOLI').getByRole('button', { name: 'Удалить правило VOLI' }).click();
  await page.locator('[data-rule-del-yes]').click();
  await waitCount(page, 1);
  assert.deepStrictEqual(await names(page), ['TEAMEDICA']);
  assert.strictEqual(await title(page), 'Правила продавцов · 1');
});

t('новое правило: кнопка ждёт обоих полей, «Добавлено» и «Обновлено»', async () => {
  const page = await openRules();
  await waitCount(page, 2);
  const add = page.locator('#st-rule-add');
  assert.ok(await add.isDisabled());
  await page.locator('#st-rule-pattern').fill('Aroma7');
  assert.ok(await add.isDisabled());
  await pick(page, 'st-rule-category', seed.expense.uuid);
  await add.click();
  await waitCount(page, 3);
  assert.strictEqual(await page.locator('#st-rule-note').innerText(), 'Добавлено: AROMA');
  assert.deepStrictEqual(await names(page), ['AROMA', 'VOLI', 'TEAMEDICA']);
  assert.strictEqual(await title(page), 'Правила продавцов · 3');
  assert.strictEqual(await page.locator('#st-rule-pattern').inputValue(), '');
  assert.ok(await add.isDisabled());

  await page.locator('#st-rule-pattern').fill('VOLI10');
  await pick(page, 'st-rule-category', seed.income.uuid);
  await page.locator('#st-rule-pattern').press('Enter');
  await page.getByText('Обновлено: VOLI').waitFor();
  assert.strictEqual(await page.locator('.st-rule-row').count(), 3);
  assert.strictEqual(await title(page), 'Правила продавцов · 3');
  assert.strictEqual(await row(page, 'VOLI').locator('.pill-picker-display').innerText(), seed.income.name);

  fail = (m) => (m === 'POST' ? [400, { error: 'bad_pattern' }] : null);
  await page.locator('#st-rule-pattern').fill('4021');
  await pick(page, 'st-rule-category', seed.income.uuid);
  await add.click();
  await page.locator('#st-rule-note.err').waitFor();
  assert.strictEqual(await page.locator('#st-rule-pattern').inputValue(), '4021');
});

t('категорию удалили: подпись и пустая пилюля', async () => {
  rules[1].category_uuid = lib.uuid();
  const page = await openRules();
  await waitCount(page, 2);
  assert.match(await row(page, 'TEAMEDICA').innerText(), /категория удалена/);
  assert.strictEqual(await row(page, 'TEAMEDICA').locator('.pill-picker-display').innerText(), 'Выберите категорию');
  assert.doesNotMatch(await row(page, 'VOLI').innerText(), /категория удалена/);
});

t('название продавца не исполняется как разметка', async () => {
  rules[0].pattern = '<IMG SRC=X ONERROR=ALERT(1)>';
  const page = await openRules();
  await waitCount(page, 2);
  assert.strictEqual((await names(page))[0], '<IMG SRC=X ONERROR=ALERT(1)>');
  assert.strictEqual(await page.locator('#st-rules-list img').count(), 0);
});

t('старый wallet-ai: блок сообщает, раздел работает, «Повторить» загружает', async () => {
  fail = () => [404, { error: 'not found' }];
  const page = await openRules();
  await page.getByText('Сервис правил недоступен').waitFor();
  assert.strictEqual(await page.locator('.st-import').count(), 1);
  assert.ok(await page.locator('#st-text').isEnabled());
  fail = null;
  await page.locator('[data-rules-retry]').click();
  await waitCount(page, 2);
});

t('«правило» в строке проверки открывает блок с этим продавцом', async () => {
  const page = await openAi();
  await page.locator('[data-st-open]').click();
  await page.locator('[data-open-rule]').click();
  await waitCount(page, 1);
  assert.strictEqual(await page.locator('#st-rules-q').inputValue(), 'VOLI');
  assert.deepStrictEqual(await names(page), ['VOLI']);
  assert.ok(await page.locator('.st-rules').evaluate((d) => d.open));
  assert.strictEqual(await page.locator('#st-detail').count(), 0);
  assert.ok(await page.locator('#st-rules-title').evaluate((e) => { const y = e.getBoundingClientRect().top; return y >= 0 && y < innerHeight; }), 'блок на экране');
});

t('390px: без горизонтальной прокрутки, кнопки на экране', async () => {
  rules[0].pattern = 'ОЧЕНЬДЛИННОЕНАЗВАНИЕПРОДАВЦАБЕЗПРОБЕЛОВВВЫПИСКЕБАНКА';
  const page = await openRules({ width: 390, height: 844 });
  await waitCount(page, 2);
  await page.locator('[data-rule-del]').first().click();
  const over = await page.evaluate(() => {
    const out = [...document.querySelectorAll('.st-rules *')].filter((e) => {
      const r = e.getBoundingClientRect();
      return r.width && r.right > innerWidth + 0.5;
    });
    return [document.documentElement.scrollWidth - innerWidth, out.length];
  });
  assert.deepStrictEqual(over, [0, 0]);
  if (process.env.E2E_SHOTS) await page.locator('.st-rules').screenshot({ path: process.env.E2E_SHOTS + '/rules-390.png' });
  await page.setViewportSize({ width: 1280, height: 900 });
  if (process.env.E2E_SHOTS) await page.locator('.st-rules').screenshot({ path: process.env.E2E_SHOTS + '/rules-1280.png' });
});
