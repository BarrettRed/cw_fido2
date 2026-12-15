# Протокол испытаний прототипа fido2-kii-auth

- Источник: `TC-01.json`…`TC-15.json` (по материалам прогона от 10.12.2026)
- Последняя отметка времени: `2026-12-10T13:09:53.399951Z`
- Версия сборки: `1.0`
- Итого: PASS = 15, FAIL = 0, NOT RUN = 0

## Результаты испытаний ТС-1–ТС-15

| Код | Тест-кейс | Вид | Результат | HTTP | Аудит / примечание |
| --- | --- | --- | --- | --- | --- |
| ТС-1 (`TC-01`) | Регистрация двух токенов | e2e (эмулятор) | **PASS** | `201, 201, 201, 201, 201` | `user.create, invite.create, invite.create, reg.success, reg.success`; эмулятор Chromium Virtual Authenticator (AAGUID=01020304-0506-0708-0102-030405060708, fmt=packed); registered 2 token... |
| ТС-2 (`TC-02`) | Штатный вход по WebAuthn | e2e (эмулятор) | **PASS** | `200, 200` | `auth.success, session.created`; эмулятор Chromium: login via https://auth.rsk.test/login, __Host-sid HttpOnly/Secure/SameSite=Strict, /api/me role=di... |
| ТС-3 (`TC-03`) | Фишинговый домен (RP ID) | e2e (эмулятор) | **PASS** | `200` | эмулятор Chromium on https://auth.rsk-phish.test: к /api/* запросов нет; браузер выполнил служебный GET /.well-known/... |
| ТС-4 (`TC-04`) | Подмена origin на сервере | unit | **PASS** | `201, 401` | `reg.success, auth.fail.origin`; Valid rpIdHash with foreign origin https://auth.rsk-phish.test rejected with 401 and auth.fail.origin (high) |
| ТС-5 (`TC-05`) | Повторный challenge (replay) | unit | **PASS** | `201, 200, 401` | `reg.success, auth.success, session.created, auth.fail.challenge`; Replay of previously accepted assertion rejected with 401 and auth.fail.challenge |
| ТС-6 (`TC-06`) | Просроченный challenge | unit | **PASS** | `201, 401, 200` | `reg.success, auth.fail.challenge, auth.success, session.created`; Challenge rejected at +121s (401, auth.fail.challenge) and accepted at +119s (200, auth.success) |
| ТС-7 (`TC-07`) | Запрещённый AAGUID / none | unit | **PASS** | `400, 400, 400` | `reg.reject.aaguid, reg.reject.attestation, reg.reject.attestation`; Strict mode rejected unknown AAGUID (reg.reject.aaguid), untrusted CA root and none attestation (reg.reject.attestation) |
| ТС-8 (`TC-08`) | backup_eligible=true | unit | **PASS** | `400, 201, 401` | `reg.reject.be, reg.success, auth.fail.be`; Rejected BE=1 during registration (reg.reject.be) and authentication (auth.fail.be, high) |
| ТС-9 (`TC-09`) | Отсутствие UV (uv=false) | unit | **PASS** | `201, 401, 400` | `reg.success, auth.fail.uv, reg.reject.uv`; Rejected UV=0 during authentication (auth.fail.uv) and registration (reg.reject.uv) |
| ТС-10 (`TC-10`) | Отзыв токена и задержка | e2e (эмулятор) | **PASS** | `200, 204, 401, 401` | `token.revoke, session.revoked, auth.fail.credential`; 8,49 мс от подтверждения отзыва до первого отказа по сессии |
| ТС-11 (`TC-11`) | Откат sign_count (клон) | unit | **PASS** | `200, 401, 401, 204, 200, 200, 200, 200` | `reg.success, auth.success, session.created, stepup.success, reg.success, auth.success, session.created, auth.fail.counter, auth.fail.credential, token.clear_suspect, auth.success, session.created, reg.success, auth.success, session.created, auth.success, session.created, auth.success, session.created`; Counter regression (5->3) marked suspect=True, blocked 6 until clear-suspect, allowed 7; zero-counter 0->0 passed 3/3 |
| ТС-12 (`TC-12`) | Целостность журнала и якорь | unit | **PASS** | `200, 200, 200, 200, 200, 200, 200, 200, 200, 200, 200` | `audit.verify`; Verified all 5 subcases: (a) row 25 hash tamper, (b) row 30 gap, (c) tail truncation (-3 rows), (d) full chain recomp... |
| ТС-13 (`TC-13`) | Аварийный доступ break-glass | unit | **PASS** | `401, 202, 401, 409, 200, 200, 401, 401, 202, 202, 401` | `reg.success, auth.success, session.created, stepup.success, reg.success, auth.success, session.created, stepup.success, reg.success, auth.fail.breakglass_closed, breakglass.request, auth.fail.breakglass_closed, breakglass.approve, auth.success, session.created, breakglass.use, auth.fail.breakglass_closed, breakglass.request, breakglass.approve, auth.fail.breakglass_closed, auth.success, session.created, stepup.success, breakglass.request, auth.success, session.created, stepup.success, breakglass.expired, breakglass.request, auth.fail.breakglass_closed`; Verified dual-control breakglass (a-ж): closed->pending->409 same-admin->opened->single use->900s window expiry->900s... |
| ТС-14 (`TC-14`) | Сравнение с TOTP (RFC 6238) | unit | **PASS** | `404, 200, 401` | Код принят в текущем интервале. Через 31 с тот же код отклонён. Ретрансляция не выполнялась. |
| ТС-15 (`TC-15`) | Нагрузочный тест (300 польз.) | load | **PASS** | `200` | `auth.success, session.created`; attempts=3091, successes=3091, achieved_rps=5.151/s, success_rate=100.000%, m1_p95=70.50ms, m3_e2e_p95=99.48ms, audit... |

## Пояснения к показателям

В ТС-10 отсчёт начинается после подтверждения отзыва. В исходной записи TC-10 сохранён технический порог проверки. Сравнение с ним не подтверждает соблюдение минутного срока обработки обращения пользователя.

В ТС-15 средняя частота входов и серверная задержка относятся к одному профилю нагрузки. Параметры стенда приведены в [отчёте об измерениях](measurements.md).
