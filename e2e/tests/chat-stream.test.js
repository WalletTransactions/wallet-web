'use strict';
// Поток событий чата (GET /api/ai/jobs/{id}/events): куски, инструмент,
// переподключение, запасной путь. wallet-ai подменён целиком (lib.setStub).

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert');
const lib = require('../lib');

const ANSWER = 'За октябрь — 2899.00 EUR.';
let browser;
let ctx;
let skipReason = process.env.E2E_SITE === 'deployed' ? 'подмена потока — только с локальным сервером' : '';
let events; // (req, res, n) — ответ на n-е открытие потока
let opens; // Last-Event-ID каждого открытия
let finished;

function json(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
  return true;
}
function sse(res) { res.writeHead(200, { 'Content-Type': 'text/event-stream' }); }
function ev(id, type, data) { return 'id: ' + id + '\nevent: ' + type + '\ndata: ' + JSON.stringify(data) + '\n\n'; }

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
  opens = [];
  finished = false;
  lib.setStub((req, res) => {
    if (req.url === '/api/ai/status') return json(res, 200, { enabled: true, features: ['chat'] });
    if (req.url === '/api/ai/jobs' && req.method === 'POST') return json(res, 202, { job_id: 'j1', status: 'queued' });
    if (req.url === '/api/ai/jobs/j1/events') {
      opens.push(req.headers['last-event-id'] || '');
      events(req, res, opens.length);
      return true;
    }
    if (req.url.startsWith('/api/ai/jobs/j1')) {
      if (finished) return json(res, 200, { job_id: 'j1', kind: 'chat', status: 'done', result: { text: ANSWER, provider: 'lmstudio' } });
      setTimeout(() => json(res, 200, { job_id: 'j1', kind: 'chat', status: 'running' }), 200);
      return true;
    }
    return false;
  });
});

async function ask() {
  const page = await ctx.context.newPage();
  await page.goto('/');
  await page.locator('#chat-fab').click();
  await page.locator('#chat-input').fill('сколько за няню в октябре?');
  await page.locator('#chat-send').click();
  return page;
}
async function finalAnswer(page) {
  await page.waitForSelector('.chat-sign', { timeout: 15000 });
  assert.match(await page.locator('.chat-msg-ai').last().innerText(), /2899\.00 EUR\.[\s\S]*LM Studio/);
}

test('куски видны по мере прихода, tool сбрасывает текст', async (t) => {
  if (skipReason) return t.skip(skipReason);
  let step;
  const gate = new Promise((r) => { step = r; });
  events = async (req, res) => {
    sse(res);
    res.write(ev(1, 'delta', { text: 'Сейчас посмотрю' }));
    await gate;
    res.write(ev(2, 'tool', { name: 'search_operations', outcome: 'ok' }) + ev(3, 'delta', { text: 'За октябрь' }));
    setTimeout(() => { finished = true; res.end(ev(4, 'done', { text: ANSWER })); }, 700);
  };
  const page = await ask();
  await page.waitForFunction(() => document.querySelector('.chat-live')?.textContent === 'Сейчас посмотрю');
  step();
  await page.waitForFunction(() => document.querySelector('.chat-live')?.textContent === 'За октябрь');
  await finalAnswer(page);
  assert.deepStrictEqual(opens, ['']);
  await page.close();
});

test('обрыв — продолжение с Last-Event-ID без повторов', async (t) => {
  if (skipReason) return t.skip(skipReason);
  events = (req, res, n) => {
    sse(res);
    if (n === 1) return res.end(ev(7, 'delta', { text: 'За ' }));
    res.write(ev(8, 'delta', { text: 'октябрь' }));
    return setTimeout(() => { finished = true; res.end(ev(9, 'done', { text: ANSWER })); }, 700);
  };
  const page = await ask();
  await page.waitForFunction(() => document.querySelector('.chat-live')?.textContent === 'За октябрь');
  await finalAnswer(page);
  assert.deepStrictEqual(opens, ['', '7']);
  await page.close();
});

test('потока нет или он пустой — итог через ожидание задания', async (t) => {
  if (skipReason) return t.skip(skipReason);
  events = (req, res) => json(res, 404, { error: 'not found' });
  let page = await ask();
  finished = true;
  await finalAnswer(page);
  await page.close();

  opens = [];
  finished = false;
  events = (req, res) => { sse(res); res.end(': ping\n\n'); };
  page = await ask();
  await page.waitForTimeout(800);
  finished = true;
  await finalAnswer(page);
  assert.strictEqual(opens.length, 3); // три пустых закрытия подряд — и запасной путь
  await page.close();
});
