'use strict';
// «Кошельки и остатки»: необязательный чекбокс «Скрыть архивные» (запоминается в браузере).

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

test('«Скрыть архивные» прячет архивный кошелёк и переживает перезагрузку', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const page = await ctx.context.newPage();
  // К ответу добавляем архивную копию единственного кошелька сида.
  await page.route('**/api/reports/wallet-turnover*', async (route) => {
    const resp = await route.fetch();
    const j = await resp.json();
    j.wallets.push(Object.assign({}, j.wallets[0], {
      account_uuid: '00000000-0000-4000-8000-00000000a001', account_name: 'Старый архивный', is_archived: true,
    }));
    await route.fulfill({ response: resp, json: j });
  });
  await page.goto('/');
  await page.locator('.nav-item[data-view="wal"]').click();
  await page.locator('.wallet-row').first().waitFor();
  assert.strictEqual(await page.locator('.wallet-row').count(), 2, 'по умолчанию архивные видны');
  assert.ok(!(await page.locator('#wallet-hide-archived').isChecked()));
  await page.locator('#wallet-hide-archived').check();
  assert.strictEqual(await page.locator('.wallet-row').count(), 1);
  assert.strictEqual(await page.locator('.wallet-row.archived').count(), 0);
  await page.reload();
  await page.locator('.nav-item[data-view="wal"]').click();
  await page.locator('.wallet-row').first().waitFor();
  assert.ok(await page.locator('#wallet-hide-archived').isChecked(), 'выбор запомнен');
  assert.strictEqual(await page.locator('.wallet-row').count(), 1);
  await page.locator('#wallet-hide-archived').uncheck();
  assert.strictEqual(await page.locator('.wallet-row').count(), 2);
  await page.close();
});
