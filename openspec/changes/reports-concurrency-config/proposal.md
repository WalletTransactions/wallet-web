## Why

[wallet-api#71](https://github.com/WalletTransactions/wallet-api/issues/71): экран «Отчёты» шлёт пачку из 8–10 параллельных GET; на Raspberry Pi 1 (одно ядро) они мешают друг другу и не укладываются в таймаут гейтвея.

## What Changes

- `entrypoint/42-web-config.sh` пишет `/etc/nginx/config.json` из `WEB_REPORTS_MAX_CONCURRENCY`, nginx отдаёт `GET /config.json`.
- `app.js`: `limitedReportFetch` пропускает не более N одновременных запросов `/api/reports/*` (FIFO); 0 или нет файла — без предела, как раньше.
- VERSION 1.2.0.

## Capabilities

### Modified Capabilities
- `static-hosting`: публичный `/config.json`.
- `reports-shell`: предел параллельных запросов отчётов.

## Impact

- `wallet-web`: `Containerfile`, `nginx.conf`, `entrypoint/42-web-config.sh`, `site/app.js`, README.
