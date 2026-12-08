'use strict';
// Новые отчёты, волна 2 (change reports-changes-and-heatmap): «Что изменилось»,
// «Средний чек и частота», «Категории по месяцам», «Ритм недели».
//
// Как и в первой волне: пользователь настоящий (регистрация по паролю), ответы
// /api/reports/* подменены, «сегодня» фиксируется page.clock.setFixedTime.
// Режим сравнения задаётся в адресе (&cmp=year → период сравнения — тот же
// период годом раньше, его запросы отличаются годом 2025 в from).

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const lib = require('../lib');

const TRANSFER = '00000000-0000-4000-8000-0000000000aa';
const EQ = 'eq-currency-uuid';

let browser;
let ctx;
let skipReason = '';

before(async () => {
  await lib.start();
  browser = await lib.launch();
  try {
    ctx = await lib.newUserContext(browser);
  } catch (e) {
    if (e instanceof lib.RegistrationClosed) skipReason = e.message;
    else throw e;
  }
});

after(async () => {
  if (ctx) await ctx.context.close();
  if (browser) await browser.close();
  await lib.stop();
});

function cat(n) {
  return '00000000-0000-4000-8000-' + String(n).padStart(12, '0');
}

function norm(s) {
  return String(s).replace(/[  ]/g, ' ');
}

function op(day, eq, category, name) {
  return {
    operation_uuid: lib.uuid(), date: day + 'T12:00:00', kind: 'expense',
    amount: String(eq), currency_uuid: 'c', symbol: '$', precision: 2, amount_eq: String(eq),
    comment: '', category_uuid: category, category_name: name, icon_sha256: '',
    wallet_uuid: 'w', wallet_name: 'W', from_uuid: 'w', from_name: 'W', to_uuid: category, to_name: name,
    counterparty_uuid: null,
  };
}

function expenseReport(total) {
  return { accounts: [], total_eq: String(total), incomplete: false, eq_currency_uuid: EQ };
}

function movesReport(rows) {
  return {
    rows: rows.map((r) => ({
      account_uuid: r.uuid, account_name: r.name, icon_sha256: '',
      amount_now_eq: String(r.now), amount_before_eq: String(r.before),
    })),
    incomplete: false, eq_currency_uuid: EQ,
  };
}

function structureRow(uuid, name, amount, n) {
  return { account_uuid: uuid, account_name: name, amount_eq: String(amount), icon_sha256: '', pct: '1', op_count: n };
}

function structureReport(rows) {
  let total = 0;
  rows.forEach((r) => { total += parseFloat(r.amount_eq); });
  return { categories: rows, total_eq: String(total), incomplete: false, compared: false, eq_currency_uuid: EQ };
}

// Открывает «Отчёты» на разделе view. opts: now, cmp ('none'|'year'|'prev'), ops, expenseNow, expenseBefore,
// moves, structure, structureBefore, heat, статусы *Status и viewport.
async function open(view, from, to, opts) {
  opts = opts || {};
  const page = await ctx.context.newPage();
  if (opts.viewport) await page.setViewportSize(opts.viewport);
  await page.addInitScript(() => localStorage.setItem('eqCurrencyPreference', 'USD'));
  await page.clock.setFixedTime(new Date(opts.now || '2026-10-15T12:00:00'));

  const log = [];
  const respond = (route, status, body) => (status
    ? route.fulfill({ status, json: { error: 'boom' } })
    : route.fulfill({ json: body }));

  await page.route(/\/api\/reports\/operations(\?|$)/, (route) => {
    const u = new URL(route.request().url());
    log.push({ path: 'operations', from: u.searchParams.get('from'), to: u.searchParams.get('to') });
    if (opts.opsStatus) return respond(route, opts.opsStatus);
    const f = u.searchParams.get('from').slice(0, 10);
    const t = u.searchParams.get('to').slice(0, 10);
    const rows = (opts.ops || []).filter((r) => r.date.slice(0, 10) >= f && r.date.slice(0, 10) <= t);
    return route.fulfill({ json: { operations: rows, has_more: false, incomplete: false, eq_currency_uuid: EQ } });
  });
  await page.route(/\/api\/reports\/accounts(\?|$)/, (route) => route.fulfill({ json: { accounts: [
    { uuid: TRANSFER, name: 'Transfer', kind: 'category', system_kind: 1, is_archived: false },
  ] } }));
  await page.route(/\/api\/reports\/income(\?|$)/, (route) => route.fulfill({
    json: { accounts: [], total_eq: '0', incomplete: false, eq_currency_uuid: EQ },
  }));
  await page.route(/\/api\/reports\/expense(\?|$)/, (route) => {
    const u = new URL(route.request().url());
    log.push({ path: 'expense', from: u.searchParams.get('from'), to: u.searchParams.get('to') });
    const isBefore = u.searchParams.get('from').startsWith('2025');
    return route.fulfill({ json: (isBefore ? opts.expenseBefore : opts.expenseNow) || expenseReport(0) });
  });
  await page.route(/\/api\/reports\/expense-biggest-moves(\?|$)/, (route) => {
    const u = new URL(route.request().url());
    log.push({ path: 'moves', limit: u.searchParams.get('limit') });
    if (opts.movesStatus) return respond(route, opts.movesStatus);
    return route.fulfill({ json: opts.moves || movesReport([]) });
  });
  await page.route(/\/api\/reports\/expense-structure(\?|$)/, (route) => {
    const u = new URL(route.request().url());
    log.push({ path: 'structure', from: u.searchParams.get('from'), cmp: u.searchParams.get('cmp_from') });
    if (opts.structureStatus) return respond(route, opts.structureStatus);
    const isBefore = u.searchParams.get('from').startsWith('2025');
    return route.fulfill({ json: (isBefore ? opts.structureBefore : opts.structure) || structureReport([]) });
  });
  await page.route(/\/api\/reports\/expense-by-category-by-month(\?|$)/, (route) => {
    log.push({ path: 'heat' });
    if (opts.heatStatus) return respond(route, opts.heatStatus);
    return route.fulfill({ json: opts.heat || { months: [], categories: [], total_eq: '0', incomplete: false, eq_currency_uuid: EQ } });
  });

  await page.goto('/#/reports/' + view + '?from=' + from + '&to=' + to + '&eq=USD&cmp=' + (opts.cmp || 'none'));
  await page.waitForSelector('#reports-title', { timeout: 15000 });
  return { page, log };
}

async function title(page) {
  return page.locator('#reports-title').innerText();
}

async function bodyText(page, id) {
  await page.waitForFunction((i) => {
    const el = document.getElementById(i);
    return el && el.textContent.indexOf('Загрузка…') < 0 && el.textContent.trim() !== '';
  }, id, { timeout: 15000 });
  return norm(await page.locator('#' + id).textContent());
}

// --- Навигация и оболочка ----------------------------------------------------

test('навигация: «Категории по месяцам» после «Категорий во времени», пометок «скоро» нет, F5 на «Ритм недели»', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('over', '2026-09-01', '2026-09-30');
  assert.strictEqual(await page.locator('.nav-item:disabled').count(), 0, 'заглушек «скоро» не осталось');
  const items = await page.locator('.nav-item[data-view]').evaluateAll((els) => els.map((e) => e.getAttribute('data-view')));
  assert.strictEqual(items[items.indexOf('cats') + 1], 'heat');
  for (const v of ['heat', 'rhythm', 'change', 'check']) {
    assert.strictEqual(await page.locator('#view-' + v).count(), 1, v + ' есть в DOM');
    assert.strictEqual(await page.locator('#view-' + v).isHidden(), true, v + ' скрыт');
  }
  await page.goto('/#/reports/rhythm?from=2026-09-01&to=2026-09-30&eq=USD&cmp=none');
  await page.reload();
  await page.waitForSelector('#reports-title', { timeout: 15000 });
  assert.strictEqual(await title(page), 'Ритм недели');
  await page.close();
});

test('переключение на новые разделы не шлёт повторных запросов', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page, log } = await open('over', '2026-09-01', '2026-09-30', { cmp: 'year' });
  await bodyText(page, 'check-body');
  await bodyText(page, 'heat-body');
  await page.waitForTimeout(500);
  const before = log.length;
  for (const v of ['heat', 'rhythm', 'change', 'check']) {
    await page.locator('.nav-item[data-view="' + v + '"]').click();
  }
  await page.waitForTimeout(300);
  assert.strictEqual(log.length, before);
  await page.close();
});

test('смена «Сравнить с» перезагружает «Что изменилось» и «Средний чек»', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page, log } = await open('over', '2026-09-01', '2026-09-30');
  await bodyText(page, 'change-body');
  assert.strictEqual(log.filter((r) => r.path === 'moves').length, 0);
  await page.locator('#structure-cmp-mode').selectOption('year');
  await page.waitForFunction(() => document.getElementById('change-body').textContent.indexOf('Не из чего сравнивать') >= 0);
  assert.ok(log.some((r) => r.path === 'moves' && r.limit === '20'), 'запрос biggest-moves с limit=20');
  assert.ok(log.some((r) => r.path === 'structure' && r.from.startsWith('2025')), 'второй expense-structure за период сравнения');
  await page.close();
});

// --- Что изменилось ----------------------------------------------------------

test('«Что изменилось» без сравнения: запросов нет, кнопка «К «Обзору»», «← Назад» возвращает', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page, log } = await open('change', '2026-09-01', '2026-09-30');
  const text = await bodyText(page, 'change-body');
  assert.match(text, /Выберите период сравнения, чтобы увидеть, что изменилось\./);
  assert.strictEqual(log.filter((r) => r.path === 'moves').length, 0);
  await page.locator('[data-w2-overview]').click();
  assert.strictEqual(await title(page), 'Обзор');
  await page.locator('#reports-back-btn').click();
  assert.strictEqual(await title(page), 'Что изменилось');
  await page.close();
});

const CHANGE_MOVES = [
  { uuid: cat(2), name: 'Продукты', now: 17000, before: 20000 },
  { uuid: cat(3), name: 'Кафе', now: 25000, before: 10000 },
  { uuid: cat(4), name: 'Такси', now: 8000, before: 0 },
  { uuid: cat(5), name: 'Мелочь', now: 1000, before: 0 }, // не входит в 8? входит: всего четыре строки
];

test('«Что изменилось»: каскад Было → Кафе, Такси, Мелочь, Продукты → Остальное → Стало; «Остальное» сходится', async (t) => {
  if (skipReason) return t.skip(skipReason);
  // 100 000 → 121 000: +15 000 +8 000 +1 000 −3 000 = +21 000, остаток 0 → строки «Остальное» нет.
  // Добавим расхождение: общий расход 122 000 → «Остальное» +1 000.
  const { page, log } = await open('change', '2026-09-01', '2026-09-30', {
    cmp: 'year',
    expenseNow: expenseReport(122000), expenseBefore: expenseReport(100000),
    moves: movesReport(CHANGE_MOVES),
  });
  await bodyText(page, 'change-body');
  const labels = (await page.locator('.wf-label').allInnerTexts()).map((s) => s.trim());
  assert.deepStrictEqual(labels, ['Было', 'Кафе', 'Такси', 'Мелочь', 'Продукты', 'Остальное', 'Стало']);
  const vals = (await page.locator('.wf-val').allInnerTexts()).map((s) => norm(s).trim());
  assert.match(vals[0], /^100 000/);
  assert.match(vals[1], /^\+15 000/);
  assert.match(vals[4], /^−3 000/);
  assert.match(vals[5], /^\+1 000/);
  assert.match(vals[6], /^122 000/);
  const dups = log.filter((r) => r.path === 'expense' && r.from.startsWith('2026-09-01'));
  assert.strictEqual(dups.length, 1, 'expense за период запрошен один раз (общий с «Обзором»)');
  await page.close();
});

test('«Что изменилось»: «новая»/«нет» в таблице, клик по «Кафе» открывает операции, «Назад» возвращает', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const moves = CHANGE_MOVES.concat([{ uuid: cat(6), name: 'Ушла', now: 0, before: 4000 }]);
  const { page } = await open('change', '2026-09-01', '2026-09-30', {
    cmp: 'year', expenseNow: expenseReport(120000), expenseBefore: expenseReport(100000), moves: movesReport(moves),
  });
  await bodyText(page, 'change-body');
  const rowOf = (name) => page.locator('.w2-change-row:not(.w2-head)', { hasText: name });
  assert.match(norm(await rowOf('Такси').innerText()), /новая/);
  assert.match(norm(await rowOf('Ушла').innerText()), /нет/);
  assert.match(norm(await rowOf('Кафе').innerText()), /\+150%/);
  await rowOf('Кафе').click();
  assert.strictEqual(await title(page), 'Список операций');
  await page.locator('#reports-back-btn').click();
  assert.strictEqual(await title(page), 'Что изменилось');
  await page.close();
});

test('«Что изменилось»: пусто и ошибка', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let r = await open('change', '2026-09-01', '2026-09-30', { cmp: 'year' });
  assert.match(await bodyText(r.page, 'change-body'), /Не из чего сравнивать — нет категорий с известной суммой в обоих периодах\./);
  await r.page.close();
  r = await open('change', '2026-09-01', '2026-09-30', { cmp: 'year', movesStatus: 500 });
  assert.match(await bodyText(r.page, 'change-body'), /Не удалось загрузить изменения:/);
  await r.page.close();
});

test('«Все изменения →» на «Обзоре»: есть при сравнении, нет без него, клик открывает раздел с «← Назад»', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let r = await open('over', '2026-09-01', '2026-09-30');
  await r.page.waitForSelector('#overview-all-changes', { state: 'attached' });
  assert.strictEqual(await r.page.locator('#overview-all-changes').isHidden(), true);
  await r.page.close();
  r = await open('over', '2026-09-01', '2026-09-30', { cmp: 'year' });
  const btn = r.page.locator('#overview-all-changes');
  await btn.waitFor({ state: 'visible' });
  await btn.click();
  assert.strictEqual(await title(r.page), 'Что изменилось');
  await r.page.locator('#reports-back-btn').click();
  assert.strictEqual(await title(r.page), 'Обзор');
  await r.page.close();
});

test('«Что изменилось» на телефоне: без горизонтальной прокрутки', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('change', '2026-09-01', '2026-09-30', {
    cmp: 'year', viewport: lib.VIEWPORTS.phone,
    expenseNow: expenseReport(122000), expenseBefore: expenseReport(100000), moves: movesReport(CHANGE_MOVES),
  });
  await bodyText(page, 'change-body');
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth) <= 1);
  await page.close();
});

// --- Средний чек и частота ---------------------------------------------------

test('«Средний чек»: итоговые плитки 60 000 / 120 / 500 и подсказка без сравнения, один вызов structure', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const structure = structureReport([structureRow(cat(1), 'Продукты', 40000, 80), structureRow(cat(2), 'Кафе', 20000, 40)]);
  const { page, log } = await open('check', '2026-09-01', '2026-09-30', { structure });
  const text = await bodyText(page, 'check-body');
  assert.match(text, /Расход\s*60 000/);
  assert.match(text, /Операций\s*120/);
  assert.match(text, /Средний чек\s*500/);
  assert.match(text, /Выберите период сравнения на «Обзоре», чтобы увидеть, что растёт — частота или чек\./);
  // Запросы при старте со стартовым периодом/режимом (до применения адреса) не в счёт —
  // важно, что «Структура» и «Средний чек» за выбранный период делят один вызов.
  const same = log.filter((r) => r.path === 'structure' && r.from.startsWith('2026-09-01') && !r.cmp);
  assert.strictEqual(same.length, 1, JSON.stringify(log.filter((r) => r.path === 'structure')));
  await page.close();
});

test('«Средний чек»: у «Alcohol» 35 и 3 операции средний чек 11.67', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('check', '2026-09-01', '2026-09-30', { structure: structureReport([structureRow(cat(1), 'Alcohol', 35, 3)]) });
  await bodyText(page, 'check-body');
  const row = norm(await page.locator('.w2-check-row:not(.w2-head)', { hasText: 'Alcohol' }).innerText());
  assert.match(row, /3/);
  assert.match(row, /11\.67/);
  await page.close();
});

test('«Средний чек»: вклады частоты и чека, главная причина, «мало данных», «новая», «не было операций»', async (t) => {
  if (skipReason) return t.skip(skipReason);
  // Кафе: было 10 по 100, стало 15 по 90 → частота +500, чек −150, причина «чаще».
  // Книги: было 2 по 100, стало 5 по 120 → частота +300, чек +100, но в сравнении < 3 операций → «мало данных».
  const structure = structureReport([
    structureRow(cat(1), 'Кафе', 1350, 15), structureRow(cat(2), 'Книги', 600, 5), structureRow(cat(3), 'Такси', 300, 3),
  ]);
  const structureBefore = structureReport([
    structureRow(cat(1), 'Кафе', 1000, 10), structureRow(cat(2), 'Книги', 200, 2), structureRow(cat(4), 'Старая', 400, 4),
  ]);
  const { page, log } = await open('check', '2026-09-01', '2026-09-30', { cmp: 'year', structure, structureBefore });
  const text = await bodyText(page, 'check-body');
  // Символ валюты зависит от того, успел ли подгрузиться справочник: «$» или «USD».
  assert.match(text, /Расход вырос на 750 (?:\$|USD): из-за частоты \+800 (?:\$|USD), из-за чека −50\.00 (?:\$|USD)/);
  const row = async (n) => norm(await page.locator('.w2-check-row:not(.w2-head)', { hasText: n }).innerText());
  assert.match(await row('Кафе'), /чаще/);
  assert.match(await row('Книги'), /мало данных/);
  assert.match(await row('Такси'), /новая/);
  assert.match(await row('Старая'), /не было операций/);
  const sCalls = log.filter((r) => r.path === 'structure');
  assert.ok(sCalls.some((r) => r.cmp), 'основной запрос с cmp_* — как у «Структуры»');
  assert.ok(sCalls.some((r) => r.from.startsWith('2025') && !r.cmp), 'период сравнения — вторым обычным запросом');
  await page.close();
});

test('«Средний чек»: клик по строке открывает операции категории; ошибка; на телефоне без прокрутки', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const structure = structureReport([structureRow(cat(1), 'Кафе', 1350, 15)]);
  let r = await open('check', '2026-09-01', '2026-09-30', { structure });
  await bodyText(r.page, 'check-body');
  await r.page.locator('.w2-check-row:not(.w2-head)', { hasText: 'Кафе' }).click();
  assert.strictEqual(await title(r.page), 'Список операций');
  await r.page.close();

  r = await open('check', '2026-09-01', '2026-09-30', { structureStatus: 500 });
  assert.match(await bodyText(r.page, 'check-body'), /Не удалось загрузить средний чек и частоту:/);
  await r.page.close();

  r = await open('check', '2026-09-01', '2026-09-30', {
    cmp: 'year', viewport: lib.VIEWPORTS.phone, structure,
    structureBefore: structureReport([structureRow(cat(1), 'Кафе', 1000, 10)]),
  });
  await bodyText(r.page, 'check-body');
  assert.ok(await r.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth) <= 1);
  await r.page.close();
});

// --- Категории по месяцам ----------------------------------------------------

function heatReport() {
  const cats = [];
  for (let i = 1; i <= 20; i++) {
    const june = i === 1 ? 12300 : (21 - i) * 500;
    const aug = i === 1 ? 7700 : (21 - i) * 500;
    cats.push({
      account_uuid: cat(100 + i), account_name: i === 1 ? 'Продукты' : 'Кат' + i, icon_sha256: '',
      amount_eq: String(june + aug), op_count: i === 1 ? 30 : 4,
      months: [
        { month_start: '2026-06-01', amount_eq: String(june), op_count: i === 1 ? 18 : 2, incomplete: false },
        { month_start: '2026-08-01', amount_eq: String(aug), op_count: i === 1 ? 12 : 2, incomplete: false },
      ],
    });
  }
  return { months: ['2026-06-01', '2026-07-01', '2026-08-01'], categories: cats, total_eq: '210000', incomplete: false, eq_currency_uuid: EQ };
}

test('карта: 20 категорий → 15 строк, «Остальные» и «Итого», пустой июль', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('heat', '2026-06-15', '2026-08-31', { heat: heatReport() });
  await bodyText(page, 'heat-body');
  assert.strictEqual(await page.locator('.heat-table tbody tr').count(), 17);
  const heads = (await page.locator('.heat-mh').allInnerTexts()).map((s) => s.trim());
  assert.deepStrictEqual(heads, ['июн 26', 'июл 26', 'авг 26', 'За период']);
  assert.strictEqual(await page.locator('.heat-table tbody tr:first-child .heat-empty').count(), 1, 'июль пуст');
  const rest = norm(await page.locator('.heat-rest').innerText());
  assert.match(rest, /Остальные/);
  assert.match(rest, /15к/); // 5 меньших категорий: 5+4+3+2+1 = 15 000
  assert.match(norm(await page.locator('.heat-total').innerText()), /Итого[\s\S]*210к/);
  await page.close();
});

test('карта: подсказка ячейки, режим «По строке», клик по ячейке усекает период, клик по названию — весь период', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('heat', '2026-06-15', '2026-08-31', { heat: heatReport() });
  await bodyText(page, 'heat-body');
  const first = page.locator('.heat-table tbody tr').first().locator('td[data-w2-heat$="|2026-06-01"]');
  assert.strictEqual(norm(await first.getAttribute('data-hint')).replace('USD', '$'), 'Продукты · июнь 2026: 12 300 $ · 18 опер.');

  const small = page.locator('.heat-table tbody tr', { hasText: 'Кат15' }).locator('td[data-w2-heat$="|2026-06-01"]');
  assert.doesNotMatch(await small.getAttribute('class'), /heat-l5/, 'в режиме «Общая» небольшая категория не максимальна');
  await page.locator('#heat-mode').selectOption('row');
  const small2 = page.locator('.heat-table tbody tr', { hasText: 'Кат15' }).locator('td[data-w2-heat$="|2026-06-01"]');
  assert.match(await small2.getAttribute('class'), /heat-l5/, 'в режиме «По строке» максимум строки — самый яркий');
  assert.strictEqual(await page.locator('#heat-mode').inputValue(), 'row');

  await page.locator('.heat-table tbody tr').first().locator('td[data-w2-heat$="|2026-06-01"]').click();
  assert.strictEqual(await title(page), 'Список операций');
  assert.strictEqual(await page.locator('#period-from').inputValue(), '2026-06-15');
  assert.strictEqual(await page.locator('#period-to').inputValue(), '2026-06-30');
  await page.locator('#reports-back-btn').click();
  await bodyText(page, 'heat-body');
  await page.locator('.heat-table tbody tr').first().locator('th.heat-name').click();
  assert.strictEqual(await page.locator('#period-from').inputValue(), '2026-06-15');
  assert.strictEqual(await page.locator('#period-to').inputValue(), '2026-08-31');
  await page.close();
});

test('карта: 36 месяцев прокручиваются внутри карточки и открыты на свежих; пусто и ошибка', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const months = [];
  for (let k = 0; k < 36; k++) {
    const y = 2023 + Math.floor((8 + k) / 12);
    const m = ((8 + k) % 12) + 1;
    months.push(y + '-' + String(m).padStart(2, '0') + '-01');
  }
  const heat = {
    months, total_eq: '3600', incomplete: false, eq_currency_uuid: EQ,
    categories: [{
      account_uuid: cat(1), account_name: 'Очень длинное название категории для проверки обрезки', icon_sha256: '',
      amount_eq: '3600', op_count: 36,
      months: months.map((m) => ({ month_start: m, amount_eq: '100', op_count: 1, incomplete: false })),
    }],
  };
  let r = await open('heat', '2023-09-01', '2026-08-31', { heat, viewport: lib.VIEWPORTS.phone });
  await bodyText(r.page, 'heat-body');
  const m = await r.page.evaluate(() => {
    const sc = document.getElementById('heat-scroll');
    return { page: document.documentElement.scrollWidth - window.innerWidth, inner: sc.scrollWidth - sc.clientWidth, left: sc.scrollLeft };
  });
  assert.ok(m.page <= 1, 'страница прокручивается: ' + m.page);
  assert.ok(m.inner > 0, 'карта шире карточки');
  assert.ok(Math.abs(m.inner - m.left) <= 2, 'открыта на последних месяцах: ' + JSON.stringify(m));
  await r.page.close();

  r = await open('heat', '2026-06-01', '2026-08-31');
  assert.match(await bodyText(r.page, 'heat-body'), /Нет расходов за этот период\./);
  await r.page.close();
  r = await open('heat', '2026-06-01', '2026-08-31', { heatStatus: 500 });
  assert.match(await bodyText(r.page, 'heat-body'), /Не удалось загрузить расход по месяцам:/);
  await r.page.close();
});

// --- Ритм недели -------------------------------------------------------------

// Период 01.08–29.08.2026: пять суббот (1, 8, 15, 22, 29) и четыре воскресенья (2, 9, 16, 23).
function rhythmOps() {
  const ops = [];
  for (let i = 0; i < 10; i++) ops.push(op(i < 5 ? '2026-08-01' : '2026-08-08', 800, cat(1), 'Кафе'));
  ops.push(op('2026-08-15', 1000, cat(1), 'Кафе'), op('2026-08-22', 1000, cat(1), 'Кафе')); // всего 12 операций, 10 000
  for (const d of ['02', '09', '16', '23']) ops.push(op('2026-08-' + d, 2500, cat(2), 'Книги')); // 10 000 в воскресенья
  ops.push(op('2026-08-29', 50000, TRANSFER, 'Transfer')); // нога перевода не входит
  return ops;
}

test('ритм: «Всего» одинаково, «В среднем за день» 2 000 и 2 500, подпись и подсказки', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('rhythm', '2026-08-01', '2026-08-29', { ops: rhythmOps() });
  const text = await bodyText(page, 'rhythm-body');
  assert.match(text, /Больше всего тратите по воскресеньям — 2 500 (?:\$|USD) в среднем/);
  const allRow = page.locator('.rh-all .rh-allcell');
  assert.match(norm(await allRow.nth(5).getAttribute('data-hint')), /Все категории, суббота: 2 000 (?:\$|USD) \(12 опер\.; таких дней в периоде: 5\)/);
  assert.match(norm(await allRow.nth(6).getAttribute('data-hint')), /воскресенье: 2 500 (?:\$|USD) \(4 опер\.; таких дней в периоде: 4\)/);
  assert.doesNotMatch(text, /Transfer/);

  await page.locator('#rhythm-mode').selectOption('total');
  const cafeSat = page.locator('.rh-row', { has: page.locator('.rh-name', { hasText: 'Кафе' }) }).locator('.rh-cell').nth(5);
  assert.strictEqual(norm(await cafeSat.getAttribute('data-hint')).replace('USD', '$'), 'Кафе, суббота: 10 000 $ (12 опер.; таких дней в периоде: 5)');
  assert.strictEqual(await page.locator('#rhythm-mode').inputValue(), 'total');
  await page.close();
});

test('ритм: период Пн–Ср — остальные дни «—»; 12 категорий → 8 и «Остальные»', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let r = await open('rhythm', '2026-08-03', '2026-08-05', { ops: [op('2026-08-03', 100, cat(1), 'Кафе')] });
  await bodyText(r.page, 'rhythm-body');
  assert.strictEqual(await r.page.locator('.rh-row:not(.rh-head):not(.rh-all) .rh-na').count(), 4);
  await r.page.close();

  const ops = [];
  for (let i = 1; i <= 12; i++) ops.push(op('2026-08-03', (13 - i) * 100, cat(10 + i), 'Кат' + i));
  r = await open('rhythm', '2026-08-01', '2026-08-29', { ops });
  await bodyText(r.page, 'rhythm-body');
  const names = (await r.page.locator('.rh-row:not(.rh-head):not(.rh-all) .rh-name').allInnerTexts()).map((s) => s.trim());
  assert.strictEqual(names.length, 9);
  assert.strictEqual(names[8], 'Остальные');
  await r.page.close();
});

test('ритм: клик по названию — операции категории; ошибка; на телефоне видны семь дней', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let r = await open('rhythm', '2026-08-01', '2026-08-29', { ops: rhythmOps() });
  await bodyText(r.page, 'rhythm-body');
  await r.page.locator('.rh-name', { hasText: 'Кафе' }).click();
  assert.strictEqual(await title(r.page), 'Список операций');
  await r.page.locator('#reports-back-btn').click();
  assert.strictEqual(await title(r.page), 'Ритм недели');
  await r.page.close();

  r = await open('rhythm', '2026-08-01', '2026-08-29', { opsStatus: 500 });
  assert.match(await bodyText(r.page, 'rhythm-body'), /Не удалось загрузить ритм недели:/);
  await r.page.close();

  r = await open('rhythm', '2026-08-01', '2026-08-29', { ops: rhythmOps(), viewport: lib.VIEWPORTS.phone });
  await bodyText(r.page, 'rhythm-body');
  assert.ok(await r.page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth) <= 1);
  const vis = await r.page.locator('.rh-head div').evaluateAll((els) => els.slice(1).every((e) => {
    const b = e.getBoundingClientRect();
    return b.right <= window.innerWidth && b.width > 0;
  }));
  assert.strictEqual(vis, true);
  await r.page.close();

  r = await open('rhythm', '2026-08-01', '2026-08-29');
  assert.match(await bodyText(r.page, 'rhythm-body'), /Нет расходов за этот период\./);
  await r.page.close();
});
