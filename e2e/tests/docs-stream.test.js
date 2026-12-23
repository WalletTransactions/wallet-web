'use strict';
// «Справка»: ответ по мере генерации (change docs-answer-stream). wallet-docs
// подменён целиком (lib.setStub) — модель в тесте не участвует.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const lib = require('../lib');

const Q = 'Как работает вход?';
const SOURCES = [{ repo: 'google-auth', capability: 'google-login', heading: 'Вход' }];
let browser;
let ctx;
let skipReason = process.env.E2E_SITE === 'deployed' ? 'подмена потока — только с локальным сервером' : '';
let reply;
let asks; // {accept, body}
let closed; // соединение закрыл браузер

function json(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
  return true;
}
function ev(type, data) { return 'event: ' + type + '\ndata: ' + JSON.stringify(data) + '\n\n'; }
function gate() {
  let open;
  const p = new Promise((r) => { open = r; });
  return { wait: p, open };
}

before(async () => {
  if (skipReason) return;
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
  lib.setStub(null);
  if (ctx) await ctx.context.close();
  if (browser) await browser.close();
  await lib.stop();
});
beforeEach(() => {
  asks = [];
  closed = false;
  lib.setStub((req, res) => {
    if (req.url === '/api/docs/status') return json(res, 200, { enabled: true });
    if (req.url !== '/api/docs/ask') return false;
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      asks.push({ accept: req.headers.accept, body: JSON.parse(body) });
      res.on('close', () => { closed = !res.writableFinished; });
      reply(res);
    });
    return true;
  });
});

async function ask(viewport) {
  const page = await ctx.context.newPage();
  if (viewport) await page.setViewportSize(viewport);
  await page.goto('/#/reports/docs?from=2026-01-01&to=2026-01-31');
  await page.locator('#docs-question').fill(Q);
  await page.locator('#docs-ask-btn').click();
  return page;
}
const text = (page) => page.locator('#docs-answer-text').innerText();
function sse(res) { res.writeHead(200, { 'Content-Type': 'text/event-stream' }); }

for (const name of Object.keys(lib.VIEWPORTS)) {
  test('текст появляется частями, затем «Источники» — ' + name, async (t) => {
    if (skipReason) return t.skip(skipReason);
    const g1 = gate();
    const g2 = gate();
    reply = async (res) => {
      await g1.wait;
      sse(res);
      res.write(ev('delta', { text: 'Вход идёт ' }));
      await g2.wait;
      res.write(ev('delta', { text: ' через Google.' }));
      res.end(ev('done', { answer: 'Вход идёт через Google.', sources: SOURCES }));
    };
    const page = await ask(lib.VIEWPORTS[name]);
    assert.match(await page.locator('#docs-result').innerText(), /Ищу ответ…/);
    g1.open();
    await page.waitForSelector('#docs-answer-text');
    assert.strictEqual(await text(page), 'Вход идёт');
    assert.strictEqual(await page.locator('.docs-sources').count(), 0);
    assert.ok(await page.locator('#docs-ask-btn').isDisabled());
    assert.strictEqual(await page.locator('#docs-result').getAttribute('aria-busy'), 'true');
    g2.open();
    await page.waitForSelector('.docs-sources');
    assert.strictEqual(await text(page), 'Вход идёт через Google.');
    assert.ok(await page.locator('#docs-ask-btn').isEnabled());
    assert.strictEqual(await page.locator('#docs-result').getAttribute('aria-busy'), 'false');
    assert.strictEqual(asks[0].accept, 'text/event-stream');
    assert.deepStrictEqual(asks[0].body, { question: Q });
    const over = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    assert.ok(over <= 0, 'горизонтальная прокрутка ' + over);
    await page.close();
  });
}

test('сервер ответил целиком', async (t) => {
  if (skipReason) return t.skip(skipReason);
  reply = (res) => json(res, 200, { answer: 'Готово.', sources: SOURCES });
  const page = await ask();
  await page.waitForSelector('.docs-sources');
  assert.strictEqual(await text(page), 'Готово.');
  await page.close();
});

const FAILS = [
  ['событие error', (res) => { sse(res); res.write(ev('delta', { text: 'Кусок' })); setTimeout(() => res.end(ev('error', { error: 'llm_unavailable' })), 400); }, 'Сервис ответов недоступен', true],
  ['поток закрыт без done', (res) => { sse(res); res.write(ev('delta', { text: 'Кусок' })); setTimeout(() => res.end(), 400); }, 'Нет связи. Попробуйте позже.', true],
  ['соединение оборвано', (res) => { sse(res); res.write(ev('delta', { text: 'Кусок' })); setTimeout(() => res.destroy(), 400); }, 'Нет связи. Попробуйте позже.', true],
  ['503 до потока', (res) => json(res, 503, { error: 'llm_unavailable' }), 'Сервис ответов недоступен', false],
  ['429 до потока', (res) => json(res, 429, { error: 'too_many_requests' }), 'Слишком много вопросов подряд. Подождите минуту.', false],
];
for (const [name, fn, message, partial] of FAILS) {
  test('сбой: ' + name, async (t) => {
    if (skipReason) return t.skip(skipReason);
    reply = fn;
    const page = await ask();
    if (partial) await page.waitForSelector('#docs-answer-text');
    await page.waitForSelector('.ai-status-fail');
    assert.strictEqual(await page.locator('.ai-status-fail').innerText(), message);
    assert.strictEqual(await page.locator('.docs-answer').count(), 0);
    assert.strictEqual(await page.locator('#docs-question').inputValue(), Q);
    assert.ok(await page.locator('#docs-ask-btn').isEnabled());
    await page.waitForTimeout(300);
    assert.strictEqual(asks.length, 1);
    await page.close();
  });
}

test('уход с экрана закрывает соединение, при возврате пусто', async (t) => {
  if (skipReason) return t.skip(skipReason);
  reply = (res) => { sse(res); res.write(ev('delta', { text: 'Кусок' })); };
  const page = await ask();
  await page.waitForSelector('#docs-answer-text');
  await page.locator('.reports-nav').getByText('Обзор', { exact: true }).click();
  for (let i = 0; i < 30 && !closed; i++) await page.waitForTimeout(100);
  assert.ok(closed, 'соединение осталось открытым');
  await page.locator('#nav-group-docs button').click();
  await page.waitForSelector('#docs-question');
  assert.strictEqual(await page.locator('#docs-question').inputValue(), '');
  assert.strictEqual(await page.locator('#docs-result').innerText(), '');
  await page.close();
});

test('разметка, разорванная между кусками, и HTML в ответе', async (t) => {
  if (skipReason) return t.skip(skipReason);
  const answer = '## Вход\n\n- **Google** вход\n- пароль <img src=x onerror="window.__xss=1">\n';
  reply = async (res) => {
    sse(res);
    for (let i = 0; i < answer.length; i += 5) {
      res.write(ev('delta', { text: answer.slice(i, i + 5) }));
      await new Promise((r) => setTimeout(r, 15));
    }
    res.end(ev('done', { answer, sources: [] }));
  };
  const page = await ask();
  await page.waitForFunction(() => document.getElementById('docs-result').getAttribute('aria-busy') === 'false');
  const streamed = await page.locator('#docs-answer-text').innerHTML();
  assert.match(streamed, /<h3>Вход<\/h3>/);
  assert.match(streamed, /<strong>Google<\/strong>/);
  assert.strictEqual(await page.locator('#docs-answer-text img').count(), 0);
  assert.strictEqual(await page.evaluate(() => window.__xss), undefined);
  reply = (res) => json(res, 200, { answer, sources: [] });
  await page.locator('#docs-ask-btn').click();
  await page.waitForFunction(() => document.getElementById('docs-result').getAttribute('aria-busy') === 'false');
  assert.strictEqual(await page.locator('#docs-answer-text').innerHTML(), streamed);
  await page.close();
});
