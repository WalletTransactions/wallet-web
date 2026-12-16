# static-hosting Specification

## Purpose

Как сервис отдаёт SPA: образ nginx со статикой из `site/`, SPA-фолбэк на
`index.html`, правила кэширования и версия в адресах своих скриптов и стилей,
сжатие, документация `/docs` и `/openapi.yaml`. Собственного HTTP API и
конфигурации окружения у сервиса нет.

## Requirements

### Requirement: Только статика
Сервис SHALL отдавать только файлы из `site/` через nginx без проксирования и
серверного кода. Вся динамика — запросы браузера через wallet-gateway, для
которого этот сервис — маршрут по умолчанию.

#### Scenario: Запрос API напрямую к сервису
- **WHEN** кто-то запрашивает `/api/reports/balance` прямо у контейнера wallet-web
- **THEN** nginx отдаёт `index.html` (фолбэк), а не данные

### Requirement: SPA-фолбэк
Для пути без соответствующего файла nginx SHALL отдавать `index.html` со
статусом `200`, чтобы клиентские адреса (`/join/<token>`, hash «Отчётов»)
открывались прямым заходом.

#### Scenario: Прямой заход по ссылке-приглашению
- **WHEN** браузер открывает `/join/abc`
- **THEN** приходит `index.html`, и SPA сама разбирает путь

### Requirement: Состав страницы
`index.html` SHALL быть оболочкой с заголовком «Кошельки», фавиконкой
`/favicon.svg`, стилями `/style.css`, вендоренной библиотекой
`/vendor/qrcode-generator/qrcode.js` и `/app.js`; до запуска скрипта видна
надпись «Загрузка…».

#### Scenario: Скрипт ещё грузится
- **WHEN** страница открыта, а `app.js` не выполнился
- **THEN** пользователь видит карточку с «Загрузка…»

### Requirement: Свежие версии после выката
Ответы nginx SHALL нести `Cache-Control: no-cache` (переспрос по ETag), а при
сборке образа адреса `/app.js` и `/style.css` в `index.html` SHALL получать
`?v=<первые 10 символов md5 файла>`. Сборка образа MUST падать, если подстановка
не произошла.

#### Scenario: Выкатили новый app.js
- **WHEN** после выката телефон открывает страницу, ранее закэшированную
- **THEN** `index.html` переспрашивается, содержит новый `app.js?v=<хэш>`, и браузер загружает новый скрипт

### Requirement: Сжатие
nginx SHALL сжимать gzip ответы типов CSS, JavaScript, JSON и SVG, а также HTML
(nginx сжимает `text/html` всегда при включённом gzip), от 256 байт.

#### Scenario: Загрузка app.js
- **WHEN** браузер с `Accept-Encoding: gzip` запрашивает `/app.js`
- **THEN** ответ приходит сжатым

### Requirement: Никаких внешних запросов
Страница MUST NOT загружать с внешних адресов скрипты, стили и шрифты:
библиотеки (QR-код, Swagger UI) лежат в `site/vendor/`, шрифты — системные.
Единственный внешний ресурс — аватарка из поля `picture` ответа `/auth/me`
(адрес Google); если она не загрузилась, вместо неё показывается кружок с первой
буквой имени.

#### Scenario: Стенд без интернета
- **WHEN** стенд в LAN без доступа наружу
- **THEN** приложение, QR-код подключения бота и `/docs` работают полностью, а в сайдбаре вместо аватарки — кружок с буквой

### Requirement: Документация сервиса
`/openapi.yaml` SHALL отдавать спецификацию, описывающую только SPA-фолбэк и два
адреса документации, а `/docs` (`site/docs/index.html`) — Swagger UI поверх неё.
Контракты `/auth/*`, `/api/*`, `/admin/*` описаны в репозиториях соответствующих
сервисов. Эти адреса доступны только при прямом обращении к контейнеру:
wallet-gateway сам обслуживает `/docs`, `/openapi.yaml` и
`/vendor/swagger-ui/*` и спецификацию wallet-web в свой список не включает.

#### Scenario: Открыта документация напрямую
- **WHEN** пользователь открывает `/docs/` на прямом адресе контейнера wallet-web
- **THEN** показывается Swagger UI со спецификацией wallet-web (`/docs` без слэша nginx перенаправляет `301` на `/docs/`)

#### Scenario: Документация через гейтвей
- **WHEN** пользователь открывает `/docs` (без слэша) через wallet-gateway
- **THEN** показывается Swagger UI самого гейтвея, а не wallet-web

### Requirement: Без конфигурации окружения
Сервис MUST NOT требовать `.env` или переменных окружения: все адреса в `app.js`
относительные. Контейнер слушает порт `80`.

#### Scenario: Запуск контейнера
- **WHEN** образ запущен без переменных окружения
- **THEN** nginx стартует, и `nginx -t` проходит

### Requirement: Проверка в CI
CI SHALL на каждый push в `main` и pull request (кроме изменений только `*.md`),
а также по ручному запуску, собирать образ и проверять конфиг командой
`nginx -t`; образ никуда не публикуется. Новый запуск для той же ветки отменяет
незавершённый.

#### Scenario: Сломанный nginx.conf
- **WHEN** в pull request конфиг nginx содержит синтаксическую ошибку
- **THEN** шаг «Check nginx config» падает

### Requirement: Версия сборки
`GET /version` (внутри сети контура) и `GET /version.json` (публично, через
гейтвей) SHALL отдавать один и тот же JSON `{"build", "git_commit", "service",
"started_at", "version"}` с заголовком `Cache-Control: no-store`. Значения:
`service` = `wallet-web`; `version` — из файла `VERSION`; `build` — из
`--build-arg APP_BUILD`, без него `<VERSION>-dev`; `git_commit` — из
`--build-arg GIT_COMMIT`, без него `unknown`; `started_at` — момент запуска
контейнера в ISO-8601 UTC (`2026-11-03T19:24:28Z`).

#### Scenario: Локальная сборка
- **WHEN** образ собран без `--build-arg` и запущен
- **THEN** `GET /version` отвечает `{"build":"<VERSION>-dev","git_commit":"unknown","service":"wallet-web","started_at":"<время запуска>","version":"<VERSION>"}`

#### Scenario: Через гейтвей
- **WHEN** браузер без входа запрашивает `GET /version.json` через wallet-gateway
- **THEN** ответ `200` с тем же JSON, что `/version` внутри контура, а не `index.html`

#### Scenario: Перезапуск контейнера
- **WHEN** контейнер wallet-web перезапущен без пересборки образа
- **THEN** `started_at` — время нового запуска, `build` и `git_commit` прежние

### Requirement: Настройки клиента в /config.json
Контейнер SHALL на каждом старте писать настройки клиента из окружения (`WEB_REPORTS_MAX_CONCURRENCY`) в `/etc/nginx/config.json`, а nginx SHALL отдавать их по `GET /config.json` без токена и с `Cache-Control: no-store`. Значение, не являющееся целым неотрицательным числом, SHALL останавливать запуск контейнера с ошибкой; не заданное — давать `0`.

#### Scenario: Значение по умолчанию
- **WHEN** `WEB_REPORTS_MAX_CONCURRENCY` не задана
- **THEN** `GET /config.json` возвращает `{"reports_max_concurrency":0}`

#### Scenario: Неверное значение
- **WHEN** `WEB_REPORTS_MAX_CONCURRENCY=abc`
- **THEN** контейнер не стартует, в stderr — причина
