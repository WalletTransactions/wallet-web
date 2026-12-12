'use strict';
// «Сравнить с»: по умолчанию — предыдущий период, выбор запоминается и есть в самом
// разделе «Что изменилось».

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const lib = require('../lib');

let browser;
let ctx;
let skipReason = '';

before(async () => {
  await lib.start();
  browser = await lib.launch();
  try {
    ctx = await lib.newUserContext(browser);
    await lib.seedLedger(ctx.context);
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

test('по умолчанию «Предыдущим периодом»; смена в «Что изменилось» синхронна и запоминается', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const page = await ctx.context.newPage();
  const moves = [];
  page.on('request', (r) => { if (r.url().includes('/api/reports/expense-biggest-moves')) moves.push(r.url()); });
  await page.goto('/');
  await page.locator('.nav-item[data-view="change"]').click();
  await page.locator('#change-cmp-mode-btn').waitFor({ state: 'visible' });
  assert.strictEqual(await page.locator('#change-cmp-mode').inputValue(), 'prev');
  assert.strictEqual(await page.locator('#structure-cmp-mode').inputValue(), 'prev');
  await page.waitForFunction(() => !/Выберите период сравнения/.test(document.getElementById('change-body').textContent));
  assert.ok(moves.length > 0, 'запрос сдвигов ушёл без ручного выбора');

  await lib.pillSelect(page, 'change-cmp-mode', 'year');
  assert.strictEqual(await page.locator('#structure-cmp-mode').inputValue(), 'year', 'пилюля «Обзора» синхронна');
  assert.strictEqual(await page.evaluate(() => localStorage.getItem('reportsCmpMode')), 'year');

  await page.reload();
  await page.locator('.nav-item[data-view="change"]').click();
  await page.locator('#change-cmp-mode-btn').waitFor({ state: 'visible' });
  assert.strictEqual(await page.locator('#change-cmp-mode').inputValue(), 'year', 'выбор пережил перезагрузку');
  await page.close();
});
