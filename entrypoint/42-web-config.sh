#!/bin/sh
# Настройки веб-клиента из окружения контейнера → /etc/nginx/config.json, его отдаёт
# location = /config.json (nginx.conf), а app.js читает при первом запросе отчёта.
# Запускается /docker-entrypoint.sh образа nginx перед nginx, на каждом старте.
#
#   WEB_REPORTS_MAX_CONCURRENCY — сколько запросов /api/reports/* веб держит в полёте
#   одновременно. 0 или пусто (по умолчанию) — без ограничения, как раньше: экран
#   «Отчёты» шлёт пачку из 8–10 параллельных GET. 1 — строго по одному (медленный
#   хост: Raspberry Pi 1, где одно ядро и пачка тяжёлых отчётов не укладывается в
#   таймаут гейтвея, wallet-api#71). Не целое неотрицательное число — ошибка старта:
#   лучше упасть, чем молча получить пачку на слабом хосте.
set -eu
raw="${WEB_REPORTS_MAX_CONCURRENCY:-0}"
case "$raw" in
    ''|*[!0-9]*) echo "42-web-config: WEB_REPORTS_MAX_CONCURRENCY должен быть целым >= 0, получено '$raw'" >&2; exit 1 ;;
esac
printf '{"reports_max_concurrency":%s}\n' "$((raw + 0))" > /etc/nginx/config.json
