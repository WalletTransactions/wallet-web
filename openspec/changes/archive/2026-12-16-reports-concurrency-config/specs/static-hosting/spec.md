## ADDED Requirements

### Requirement: Настройки клиента в /config.json
Контейнер SHALL на каждом старте писать настройки клиента из окружения (`WEB_REPORTS_MAX_CONCURRENCY`) в `/etc/nginx/config.json`, а nginx SHALL отдавать их по `GET /config.json` без токена и с `Cache-Control: no-store`. Значение, не являющееся целым неотрицательным числом, SHALL останавливать запуск контейнера с ошибкой; не заданное — давать `0`.

#### Scenario: Значение по умолчанию
- **WHEN** `WEB_REPORTS_MAX_CONCURRENCY` не задана
- **THEN** `GET /config.json` возвращает `{"reports_max_concurrency":0}`

#### Scenario: Неверное значение
- **WHEN** `WEB_REPORTS_MAX_CONCURRENCY=abc`
- **THEN** контейнер не стартует, в stderr — причина
