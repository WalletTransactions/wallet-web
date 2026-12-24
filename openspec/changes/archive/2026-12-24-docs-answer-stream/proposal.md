# Proposal

## Why
На экране «Справка» человек несколько секунд смотрит на «Ищу ответ…», хотя модель уже пишет. wallet-docs научится отдавать ответ потоком (change `docs-answer-stream` в wallet-docs), веб должен его показывать.

## What Changes
- «Справка» просит ответ потоком и показывает текст по мере генерации; источники появляются в конце.
- Если сервер ответил целиком, экран работает как раньше.

## Capabilities

### New Capabilities

### Modified Capabilities
- `docs-assistant`: «Вопрос и ответ» — «Ищу ответ…» до первого куска; добавляется показ ответа по мере генерации.

## Impact
- `site/app.js` (`docsAsk`, `renderDocsResult`, общий с чатом разбор кадров), `README.md`, e2e.
- Нужны wallet-docs `docs-answer-stream` и wallet-gateway `proxy-post-sse-stream`; без них веб можно выкатить, ответ придёт целиком.
