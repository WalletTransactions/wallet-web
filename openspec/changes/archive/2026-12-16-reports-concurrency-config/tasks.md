# Tasks

## 1. Код

- [x] 1.1 `entrypoint/42-web-config.sh`, `location = /config.json`, `Containerfile`
- [x] 1.2 `app.js`: `limitedReportFetch`, README, VERSION 1.2.0

## 2. Проверка

- [x] 2.1 `node --check site/app.js`
- [x] 2.2 CI PR #86 зелёный, rc v1.2.0-rc.1 на test; Pi 1: `/config.json` = `{"reports_max_concurrency":1}`

## 3. Закрытие

- [x] 3.1 Change архивирован, требования синхронизированы в `openspec/specs/{static-hosting,reports-shell}`
