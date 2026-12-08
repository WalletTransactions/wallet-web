'use strict';
// Новые отчёты, волна 1 (change reports-flow-and-rhythm): «Поток денег»,
// «Крупнейшие траты», «Календарь трат», «Темп месяца» и их место в навигации.
//
// Пользователь настоящий (регистрация по паролю, как у остальных наборов), а
// ответы /api/reports/{operations,income,expense-structure,accounts} подменены:
// тест проверяет клиентскую логику на заданных цифрах, а не wallet-report.
// «Сегодня» фиксируется page.clock.setFixedTime — расчёт «Темпа месяца» и
// «Календаря» зависит от текущей даты.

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

// Строка /api/reports/operations. extra перекрывает поля.
function op(day, eq, category, name, extra) {
  return Object.assign({
    operation_uuid: lib.uuid(), date: day + 'T12:00:00', kind: 'expense',
    amount: String(eq), currency_uuid: 'c', symbol: '$', precision: 2, amount_eq: String(eq),
    comment: '', category_uuid: category, category_name: name, icon_sha256: '',
    wallet_uuid: 'w', wallet_name: 'W', from_uuid: 'w', from_name: 'W', to_uuid: category, to_name: name,
    counterparty_uuid: null,
  }, extra || {});
}

function incomeReport(rows) {
  let total = 0;
  rows.forEach((r) => { total += parseFloat(r.amount_eq); });
  return {
    accounts: rows.map((r) => Object.assign({ currency_uuid: 'c', amount: r.amount_eq }, r)),
    total_eq: String(total), incomplete: false, eq_currency_uuid: EQ,
  };
}

function structureReport(rows) {
  let total = 0;
  rows.forEach((r) => { total += parseFloat(r.amount_eq); });
  return {
    categories: rows.map((r) => Object.assign({ icon_sha256: '', pct: '0', op_count: 1 }, r)),
    total_eq: String(total), incomplete: false, compared: false, eq_currency_uuid: EQ,
  };
}

// Открывает «Отчёты» сразу на разделе view за период from..to. opts:
//   now — «сегодня» (по умолчанию 2026-10-15); ops — строки operations; income, structure — ответы;
//   opsStatus / structureStatus / accountsStatus — подмена ответа ошибкой; viewport.
async function open(view, from, to, opts) {
  opts = opts || {};
  const page = await ctx.context.newPage();
  if (opts.viewport) await page.setViewportSize(opts.viewport);
  await page.addInitScript(() => localStorage.setItem('eqCurrencyPreference', 'USD'));
  await page.clock.setFixedTime(new Date(opts.now || '2026-10-15T12:00:00'));

  const opsRequests = [];
  await page.route(/\/api\/reports\/operations(\?|$)/, (route) => {
    const u = new URL(route.request().url());
    opsRequests.push({ from: u.searchParams.get('from'), to: u.searchParams.get('to') });
    if (opts.opsStatus) return route.fulfill({ status: opts.opsStatus, json: { error: 'boom' } });
    const f = u.searchParams.get('from').slice(0, 10);
    const t = u.searchParams.get('to').slice(0, 10);
    const rows = (opts.ops || []).filter((r) => r.date.slice(0, 10) >= f && r.date.slice(0, 10) <= t);
    return route.fulfill({ json: { operations: rows, has_more: false, incomplete: false, eq_currency_uuid: EQ } });
  });
  await page.route(/\/api\/reports\/accounts(\?|$)/, (route) => {
    if (opts.accountsStatus) return route.fulfill({ status: opts.accountsStatus, json: { error: 'boom' } });
    return route.fulfill({ json: { accounts: [
      { uuid: TRANSFER, name: 'Transfer', kind: 'category', system_kind: 1, is_archived: false },
    ] } });
  });
  await page.route(/\/api\/reports\/income(\?|$)/, (route) =>
    route.fulfill({ json: opts.income || incomeReport([]) }));
  await page.route(/\/api\/reports\/expense-structure(\?|$)/, (route) => {
    if (opts.structureStatus) return route.fulfill({ status: opts.structureStatus, json: { error: 'boom' } });
    return route.fulfill({ json: opts.structure || structureReport([]) });
  });

  await page.goto('/#/reports/' + view + '?from=' + from + '&to=' + to + '&eq=USD&cmp=none');
  await page.waitForSelector('#reports-title', { timeout: 15000 });
  return { page, opsRequests };
}

async function title(page) {
  return page.locator('#reports-title').innerText();
}

async function bodyText(page, id) {
  await page.waitForFunction((i) => {
    const el = document.getElementById(i);
    return el && el.innerText.indexOf('Загрузка…') < 0 && el.innerText.trim() !== '';
  }, id, { timeout: 15000 });
  // textContent, не innerText: подписи плиток в CSS переведены в верхний регистр.
  return norm(await page.locator('#' + id).textContent());
}

// Разделитель тысяч в приложении — неразрывный пробел; в проверках — обычный.
function norm(s) {
  return String(s).replace(/[\u00a0\u202f]/g, ' ');
}

// --- Навигация ---------------------------------------------------------------

test('навигация: четыре рабочих пункта, «Места и подписки» нет, заглушек «скоро» нет', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('over', '2026-09-01', '2026-09-30');
  for (const v of ['flow', 'top', 'cal', 'pace']) {
    assert.strictEqual(await page.locator('.nav-item[data-view="' + v + '"]').count(), 1, v + ' есть в сайдбаре');
  }
  assert.strictEqual(await page.getByText('Места и подписки').count(), 0);
  // С волной 2 («Ритм недели», «Что изменилось», «Средний чек и частота») заглушек «скоро» не осталось.
  assert.strictEqual(await page.locator('.nav-item:disabled').count(), 0);
  // Все четыре корня построены и скрыты вместе с «Обзором» активным.
  for (const v of ['flow', 'top', 'cal', 'pace']) {
    assert.strictEqual(await page.locator('#view-' + v).count(), 1);
    assert.strictEqual(await page.locator('#view-' + v).isHidden(), true);
  }
  await page.close();
});

test('F5 на прямой ссылке открывает «Календарь трат»', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('cal', '2026-09-01', '2026-09-30');
  assert.strictEqual(await title(page), 'Календарь трат');
  await page.reload();
  await page.waitForSelector('#reports-title', { timeout: 15000 });
  assert.strictEqual(await title(page), 'Календарь трат');
  await page.close();
});

test('«Календарь» и «Категории» за один период шлют /operations один раз (окно с периодом сравнения)', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page, opsRequests } = await open('cal', '2026-09-01', '2026-09-30');
  await bodyText(page, 'cal-body');
  await page.waitForTimeout(500);
  const windowReqs = opsRequests.filter((r) => r.from.slice(0, 10) === '2026-08-02' && r.to.slice(0, 10) === '2026-09-30');
  assert.strictEqual(windowReqs.length, 1, JSON.stringify(opsRequests));
  await page.close();
});

// --- Поток денег -------------------------------------------------------------

test('поток: «Осталось» при доходе больше расхода', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('flow', '2026-09-01', '2026-09-30', {
    income: incomeReport([{ account_uuid: cat(1), account_name: 'Зарплата', amount_eq: '100000' }]),
    structure: structureReport([
      { account_uuid: cat(2), account_name: 'Продукты', amount_eq: '12000' },
      { account_uuid: cat(3), account_name: 'Кафе', amount_eq: '58000' },
    ]),
  });
  await bodyText(page, 'flow-body');
  const saved = norm(await page.locator('.flow-node[data-hint^="Осталось"]').getAttribute('data-hint'));
  assert.match(saved, /Осталось — 30 000/);
  assert.strictEqual(await page.locator('.flow-node[data-hint^="Из накоплений"]').count(), 0);
  assert.match(norm(await page.locator('.flow-node[data-hint^="Продукты"]').getAttribute('data-hint')), /Продукты — 12 000.*\(12%\)/);
  assert.match(norm(await page.locator('#flow-body').innerText()), /Ленты показывают объёмы, а не то, чем именно оплачена трата\./);
  await page.close();
});

test('поток: «Из накоплений» при расходе больше дохода', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('flow', '2026-09-01', '2026-09-30', {
    income: incomeReport([{ account_uuid: cat(1), account_name: 'Зарплата', amount_eq: '50000' }]),
    structure: structureReport([{ account_uuid: cat(2), account_name: 'Жильё', amount_eq: '80000' }]),
  });
  await bodyText(page, 'flow-body');
  assert.match(norm(await page.locator('.flow-node[data-hint^="Из накоплений"]').getAttribute('data-hint')), /Из накоплений — 30 000/);
  assert.strictEqual(await page.locator('.flow-node[data-hint^="Осталось"]').count(), 0);
  await page.close();
});

test('поток: 12 категорий расхода — 8 и «Остальные расходы»; одна категория дохода в двух валютах — один узел', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const rows = [];
  for (let i = 1; i <= 12; i++) rows.push({ account_uuid: cat(100 + i), account_name: 'Кат' + i, amount_eq: String((13 - i) * 1000) });
  const { page } = await open('flow', '2026-09-01', '2026-09-30', {
    income: incomeReport([
      { account_uuid: cat(1), account_name: 'Зарплата', amount_eq: '50000' },
      { account_uuid: cat(1), account_name: 'Зарплата', amount_eq: '28000' }, // 78 000 = расход
    ]),
    structure: structureReport(rows),
  });
  await bodyText(page, 'flow-body');
  // центр + 1 источник + 8 категорий + «Остальные расходы»
  assert.strictEqual(await page.locator('.flow-node').count(), 11);
  assert.match(norm(await page.locator('.flow-node[data-hint^="Остальные расходы"]').getAttribute('data-hint')), /Остальные расходы — 10 000/);
  assert.match(norm(await page.locator('.flow-node[data-hint^="Зарплата"]').getAttribute('data-hint')), /Зарплата — 78 000/);
  await page.close();
});

test('поток: клик по категории открывает операции, «Назад» возвращает', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('flow', '2026-09-01', '2026-09-30', {
    income: incomeReport([{ account_uuid: cat(1), account_name: 'Зарплата', amount_eq: '100000' }]),
    structure: structureReport([{ account_uuid: cat(2), account_name: 'Кафе', amount_eq: '58000' }]),
  });
  await bodyText(page, 'flow-body');
  await page.locator('.flow-node[data-hint^="Кафе"] rect').click();
  assert.strictEqual(await title(page), 'Список операций');
  await page.locator('#reports-back-btn').click();
  assert.strictEqual(await title(page), 'Поток денег');
  await page.close();
});

test('поток: пусто и ошибка', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let r = await open('flow', '2026-09-01', '2026-09-30');
  assert.match(await bodyText(r.page, 'flow-body'), /Нет данных за этот период\./);
  await r.page.close();
  r = await open('flow', '2026-09-01', '2026-09-30', { structureStatus: 500 });
  assert.match(await bodyText(r.page, 'flow-body'), /Не удалось загрузить поток денег:/);
  await r.page.close();
});

test('поток на телефоне: списки вместо диаграммы, без горизонтальной прокрутки', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('flow', '2026-09-01', '2026-09-30', {
    viewport: lib.VIEWPORTS.phone,
    income: incomeReport([{ account_uuid: cat(1), account_name: 'Зарплата', amount_eq: '100000' }]),
    structure: structureReport([{ account_uuid: cat(2), account_name: 'Кафе', amount_eq: '58000' }]),
  });
  await bodyText(page, 'flow-body');
  assert.strictEqual(await page.locator('.flow-wide').isHidden(), true);
  assert.strictEqual(await page.locator('.flow-narrow').isVisible(), true);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 1, 'горизонтальная прокрутка страницы: ' + overflow);
  await page.close();
});

// --- Крупнейшие траты --------------------------------------------------------

test('крупнейшие: порядок, доля, сводка, без ноги перевода; «Показать» без запросов; «Назад» помнит выбор', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page, opsRequests } = await open('top', '2026-09-01', '2026-09-30', {
    ops: [
      op('2026-09-03', 500, cat(1), 'Такси'),
      op('2026-09-04', 12000, cat(2), 'Электроника', { comment: 'наушники' }),
      op('2026-09-05', 3000, cat(3), 'Одежда'),
      op('2026-09-06', 40000, TRANSFER, 'Transfer'), // нога перевода — не трата
    ],
  });
  await bodyText(page, 'top-body');
  const sums = (await page.locator('.top-row:not(.top-row-head) .top-sum').allInnerTexts()).map(norm);
  assert.deepStrictEqual(sums.map((s) => s.replace(/\s+/g, ' ')).map((s) => s.match(/[\d ]+/)[0].trim()), ['12 000', '3 000', '500']);
  assert.strictEqual((await page.locator('.top-row:not(.top-row-head) .top-share').first().innerText()), '77.4%');
  assert.match(norm(await page.locator('.top-summary').innerText()), /Топ-3 — 100% расхода периода/);
  assert.match(await page.locator('.top-comment').nth(0).innerText(), /наушники/);

  const before = opsRequests.length;
  await page.locator('#top-limit').selectOption('50');
  assert.strictEqual(opsRequests.length, before, 'смена «Показать» не шлёт запросов');

  await page.locator('.top-row:not(.top-row-head)').first().click();
  assert.strictEqual(await title(page), 'Список операций');
  await page.locator('#reports-back-btn').click();
  await bodyText(page, 'top-body');
  assert.strictEqual(await page.locator('#top-limit').inputValue(), '50');
  await page.close();
});

test('крупнейшие: чип «разовая» только у выброса в категории с ≥ 5 операций', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const ops = [];
  for (let i = 1; i <= 5; i++) ops.push(op('2026-09-0' + i, 2000, cat(1), 'Одежда'));
  ops.push(op('2026-09-10', 25000, cat(1), 'Одежда'));
  ops.push(op('2026-09-11', 60000, cat(2), 'Жильё')); // одна операция — не «разовая»
  const { page } = await open('top', '2026-09-01', '2026-09-30', { ops });
  await bodyText(page, 'top-body');
  assert.strictEqual(await page.locator('.top-chip').count(), 1);
  assert.match(norm(await page.locator('.top-row:has(.top-chip)').innerText()), /25 000/);
  assert.match(norm(await page.locator('.top-oneoff').innerText()), /Разовые: 1 на сумму 25 000/);
  await page.close();
});

test('крупнейшие: пусто, строка без курса, ошибка операций и ошибка /accounts', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let r = await open('top', '2026-09-01', '2026-09-30');
  assert.match(await bodyText(r.page, 'top-body'), /Нет расходов за этот период\./);
  await r.page.close();

  r = await open('top', '2026-09-01', '2026-09-30', { ops: [op('2026-09-03', 100, cat(1), 'Такси'), op('2026-09-04', 0, cat(1), 'Такси', { amount_eq: '' })] });
  assert.match(await bodyText(r.page, 'top-body'), /~ у части операций не нашёлся курс — они не попали в список/);
  await r.page.close();

  r = await open('top', '2026-09-01', '2026-09-30', { opsStatus: 500 });
  assert.match(await bodyText(r.page, 'top-body'), /Не удалось загрузить крупнейшие траты:/);
  await r.page.close();

  r = await open('top', '2026-09-01', '2026-09-30', { accountsStatus: 500, ops: [op('2026-09-03', 100, cat(1), 'Такси')] });
  assert.match(await bodyText(r.page, 'top-body'), /Не удалось загрузить крупнейшие траты:/);
  await r.page.close();
});

// --- Календарь трат ----------------------------------------------------------

function septemberOps(sumFor) {
  const ops = [];
  for (let d = 1; d <= 30; d++) {
    const v = sumFor(d);
    if (v > 0) ops.push(op('2026-09-' + String(d).padStart(2, '0'), v, cat(1), 'Продукты'));
  }
  return ops;
}

test('календарь: сентябрь — пять недель, подпись месяца, плитки «6 из 30» и среднее', async (t) => {
  if (skipReason) return t.skip(skipReason);
  // 24 дня с тратами: 23 по 1000 и 7-е на 7000 (всего 30 000); 5,10,15,20,25,30 — без трат.
  const ops = septemberOps((d) => (d % 5 === 0 ? 0 : d === 7 ? 7000 : 1000));
  ops.push(op('2026-09-12', 50000, TRANSFER, 'Transfer')); // нога перевода не входит
  const { page } = await open('cal', '2026-09-01', '2026-09-30', { ops });
  const text = await bodyText(page, 'cal-body');
  assert.strictEqual(await page.locator('.cal-week').count(), 5);
  assert.match(await page.locator('.cal-month').allInnerTexts().then((a) => a.join('|')), /сентябрь/);
  assert.match(text, /6 из 30/);
  assert.match(text, /В среднем в день[\s\S]*1 000/);
  assert.match(text, /Самый дорогой день[\s\S]*7 000[\s\S]*7 сентября 2026/);
  await page.close();
});

test('календарь: квартильные уровни — выброс не стирает различия остальных дней', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const ops = septemberOps((d) => (d === 7 ? 90000 : 200 + ((d * 37) % 600)));
  const { page } = await open('cal', '2026-09-01', '2026-09-30', { ops });
  await bodyText(page, 'cal-body');
  assert.match(await page.locator('[data-w1-day="2026-09-07"]').getAttribute('class'), /cal-l4/);
  const levels = new Set();
  for (const el of await page.locator('.cal-week .cal-cell[data-w1-day]').all()) {
    const cls = await el.getAttribute('class');
    const m = cls.match(/cal-l(\d)/);
    if (m) levels.add(m[1]);
  }
  assert.ok(levels.size >= 3, 'уровни ячеек: ' + Array.from(levels));
  const hint = norm(await page.locator('[data-w1-day="2026-09-07"]').getAttribute('data-hint'));
  assert.match(hint, /7 сентября 2026 — 90 000.*· 1 опер\./);
  assert.match(hint, /Больше всего: Продукты — 90 000/);
  await page.close();
});

test('календарь: дни позже «сегодня» не закрашены и не входят в среднее; клик по дню открывает день, «Назад» возвращает период', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const ops = septemberOps((d) => (d <= 10 ? 1000 : 0));
  const { page } = await open('cal', '2026-09-01', '2026-09-30', { ops, now: '2026-09-10T12:00:00' });
  const text = await bodyText(page, 'cal-body');
  assert.match(text, /0 из 10/);
  assert.strictEqual(await page.locator('.cal-cell.cal-future').count(), 20);
  await page.locator('[data-w1-day="2026-09-05"]').click();
  assert.strictEqual(await title(page), 'Список операций');
  assert.strictEqual(await page.locator('#period-from').inputValue(), '2026-09-05');
  assert.strictEqual(await page.locator('#period-to').inputValue(), '2026-09-05');
  await page.locator('#reports-back-btn').click();
  assert.strictEqual(await title(page), 'Календарь трат');
  assert.strictEqual(await page.locator('#period-from').inputValue(), '2026-09-01');
  await page.close();
});

test('календарь: пусто и ошибка', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let r = await open('cal', '2026-09-01', '2026-09-30');
  assert.match(await bodyText(r.page, 'cal-body'), /Нет расходов за этот период\./);
  await r.page.close();
  r = await open('cal', '2026-09-01', '2026-09-30', { opsStatus: 500 });
  assert.match(await bodyText(r.page, 'cal-body'), /Не удалось загрузить календарь трат:/);
  await r.page.close();
});

test('календарь на телефоне, период в два года: прокрутка внутри карточки, открыта на свежих неделях', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const ops = [op('2025-03-10', 500, cat(1), 'Такси'), op('2026-09-20', 700, cat(1), 'Такси')];
  const { page } = await open('cal', '2024-10-01', '2026-09-30', { ops, viewport: lib.VIEWPORTS.phone });
  await bodyText(page, 'cal-body');
  const m = await page.evaluate(() => {
    const sc = document.getElementById('cal-scroll');
    return {
      page: document.documentElement.scrollWidth - window.innerWidth,
      inner: sc.scrollWidth - sc.clientWidth, left: sc.scrollLeft,
    };
  });
  assert.ok(m.page <= 1, 'страница прокручивается по горизонтали: ' + m.page);
  assert.ok(m.inner > 0, 'карта шире карточки');
  assert.ok(Math.abs(m.inner - m.left) <= 2, 'карта прокручена к последним неделям: ' + JSON.stringify(m));
  await page.close();
});

// --- Темп месяца -------------------------------------------------------------

// История: по месяцу из списка months ('2026-06'…) — расход в 5-е и 25-е числа.
function monthOps(month, d5, d25) {
  return [op(month + '-05', d5, cat(1), 'Продукты'), op(month + '-25', d25, cat(1), 'Продукты')];
}

test('темп: текущий месяц — плитки, «+25%» и прогноз 65 000', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const ops = [].concat(monthOps('2026-06', 20000, 40000), monthOps('2026-07', 20000, 40000), monthOps('2026-08', 20000, 40000),
    [op('2026-09-03', 25000, cat(1), 'Продукты')]);
  const { page } = await open('pace', '2026-09-01', '2026-09-30', { ops, now: '2026-09-10T12:00:00' });
  const text = await bodyText(page, 'pace-body');
  assert.match(text, /Месяц: сентябрь 2026/);
  assert.match(text, /Потрачено[\s\S]*25 000/);
  assert.match(text, /Обычно к этому дню[\s\S]*20 000/);
  assert.match(text, /\+25%/);
  assert.match(text, /К концу месяца[\s\S]*65 000[\s\S]*прогноз/);
  assert.strictEqual(await page.locator('.pace-hist').count(), 3);
  assert.strictEqual(await page.locator('.pace-usual').count(), 1);
  await page.close();
});

test('темп: «обычный темп» — медиана (чётное число месяцев = среднее двух), прогноз от неё', async (t) => {
  if (skipReason) return t.skip(skipReason);
  // К 10-му: 10 000 и 30 000 → 20 000. К концу месяца: 30 000 и 120 000 → 75 000.
  const ops = [].concat(monthOps('2026-07', 10000, 20000), monthOps('2026-08', 30000, 90000), [op('2026-09-03', 25000, cat(1), 'Продукты')]);
  const { page } = await open('pace', '2026-09-01', '2026-09-30', { ops, now: '2026-09-10T12:00:00' });
  const text = await bodyText(page, 'pace-body');
  assert.match(text, /Обычно к этому дню[\s\S]*20 000/);
  assert.match(text, /К концу месяца[\s\S]*80 000/); // 25 000 + (75 000 − 20 000)
  await page.close();
});

test('темп: закрытый месяц — «Итого за месяц» и «Обычно за месяц»', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const ops = [].concat(monthOps('2026-05', 20000, 40000), monthOps('2026-06', 20000, 40000), monthOps('2026-07', 20000, 40000),
    [op('2026-08-20', 58000, cat(1), 'Продукты')]);
  const { page } = await open('pace', '2026-08-01', '2026-08-31', { ops, now: '2026-09-10T12:00:00' });
  const text = await bodyText(page, 'pace-body');
  assert.match(text, /Месяц: август 2026/);
  assert.match(text, /Итого за месяц[\s\S]*58 000/);
  assert.match(text, /Обычно за месяц[\s\S]*60 000/);
  assert.doesNotMatch(text, /К концу месяца/);
  await page.close();
});

test('темп: мало истории, будущий месяц, пустой месяц и ошибка', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const now = '2026-09-10T12:00:00';
  let r = await open('pace', '2026-09-01', '2026-09-30', { now, ops: [].concat(monthOps('2026-08', 20000, 40000), [op('2026-09-03', 5000, cat(1), 'Продукты')]) });
  let text = await bodyText(r.page, 'pace-body');
  assert.match(text, /Мало истории для обычного темпа: нужно хотя бы два прошлых месяца с расходами\./);
  assert.doesNotMatch(text, /Обычно к этому дню/);
  assert.doesNotMatch(text, /К концу месяца/);
  await r.page.close();

  r = await open('pace', '2026-11-01', '2026-11-30', { now });
  assert.match(await bodyText(r.page, 'pace-body'), /Этот месяц ещё не начался\./);
  await r.page.close();

  r = await open('pace', '2026-09-01', '2026-09-30', { now });
  assert.match(await bodyText(r.page, 'pace-body'), /Нет расходов в этом месяце\./);
  await r.page.close();

  r = await open('pace', '2026-09-01', '2026-09-30', { now, opsStatus: 500 });
  assert.match(await bodyText(r.page, 'pace-body'), /Не удалось загрузить темп месяца:/);
  await r.page.close();
});

test('темп: подсказка по дню содержит «потрачено» и «обычно»; нога перевода не входит', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const ops = [].concat(monthOps('2026-07', 20000, 40000), monthOps('2026-08', 20000, 40000),
    [op('2026-09-03', 25000, cat(1), 'Продукты'), op('2026-09-04', 99000, TRANSFER, 'Transfer')]);
  const { page } = await open('pace', '2026-09-01', '2026-09-30', { ops, now: '2026-09-10T12:00:00' });
  await bodyText(page, 'pace-body');
  const box = await page.locator('#pace-svg').boundingBox();
  await page.mouse.move(box.x + box.width * 0.2, box.y + box.height / 2);
  await page.mouse.move(box.x + box.width * 0.22, box.y + box.height / 2); // второй mousemove: раньше он прятал подсказку
  assert.ok(await page.locator('#w1-hint').isVisible(), 'подсказка видна, а не только лежит в DOM');
  const hint = norm(await page.locator('#w1-hint').innerText());
  assert.match(hint, /^\d+ сентября\s*потрачено[\s\S]*обычно/); // заголовок дня и строки со значками, как на «Обзоре»
  assert.equal(await page.locator('#w1-hint .month-chart-tooltip-row .pace-key').count(), 2);
  assert.match(norm(await page.locator('#pace-body').textContent()), /Потрачено[\s\S]*25 000/); // без 99 000 ноги перевода
  await page.close();
});

// --- «Темп месяца» по категории --------------------------------------------

function paceCatOps() {
  const other = [op('2026-06-07', 9000, cat(2), 'Кафе'), op('2026-07-07', 9000, cat(2), 'Кафе'),
    op('2026-08-07', 9000, cat(2), 'Кафе'), op('2026-09-04', 3000, cat(2), 'Кафе')];
  return [].concat(monthOps('2026-06', 20000, 40000), monthOps('2026-07', 20000, 40000), monthOps('2026-08', 20000, 40000),
    [op('2026-09-03', 25000, cat(1), 'Продукты')], other);
}

test('темп по категории: «Темп →» на «Структуре расходов», среднее за месяц и прогноз только по ней', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const structure = structureReport([
    { account_uuid: cat(1), account_name: 'Продукты', amount_eq: '25000' },
    { account_uuid: cat(2), account_name: 'Кафе', amount_eq: '3000' },
  ]);
  const { page } = await open('struct', '2026-09-01', '2026-09-30', { ops: paceCatOps(), structure, now: '2026-09-10T12:00:00' });
  await page.waitForSelector('.struct-pace');
  await page.locator('.struct-pace[data-pace-cat="' + cat(1) + '"]').click();
  assert.strictEqual(await title(page), 'Темп месяца');
  const text = await bodyText(page, 'pace-body');
  assert.strictEqual(await page.locator('#pace-cat').inputValue(), cat(1));
  assert.match(text, /Потрачено[\s\S]*25 000/); // без 3 000 «Кафе»
  assert.match(text, /В среднем за месяц[\s\S]*60 000/);
  assert.match(text, /по 3 прошлым месяцам/);
  assert.match(text, /К концу месяца[\s\S]*65 000/); // 25 000 + (60 000 − 20 000)
  assert.match(page.url(), new RegExp('cat=' + cat(1)));
  // «← Назад» возвращает на «Структуру расходов».
  await page.locator('#reports-back-btn').click();
  assert.strictEqual(await title(page), 'Структура расходов');
  await page.close();
});

test('темп по категории: обычный заход — все категории; выбор в списке и F5 сохраняют категорию', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const { page } = await open('pace', '2026-09-01', '2026-09-30', { ops: paceCatOps(), now: '2026-09-10T12:00:00' });
  let text = await bodyText(page, 'pace-body');
  assert.strictEqual(await page.locator('#pace-cat').inputValue(), '');
  assert.match(text, /Потрачено[\s\S]*28 000/); // 25 000 + 3 000
  assert.doesNotMatch(text, /В среднем за месяц/);
  await page.locator('#pace-cat').selectOption(cat(2));
  text = await bodyText(page, 'pace-body');
  assert.match(text, /Потрачено[\s\S]*3 000/);
  assert.match(text, /В среднем за месяц[\s\S]*9 000/);
  assert.match(page.url(), new RegExp('cat=' + cat(2)));
  await page.reload();
  await bodyText(page, 'pace-body');
  assert.strictEqual(await page.locator('#pace-cat').inputValue(), cat(2));
  // Заход через меню сбрасывает категорию.
  await page.locator('.nav-item[data-view="over"]').click();
  await page.locator('.nav-item[data-view="pace"]').click();
  await bodyText(page, 'pace-body');
  assert.strictEqual(await page.locator('#pace-cat').inputValue(), '');
  await page.close();
});
