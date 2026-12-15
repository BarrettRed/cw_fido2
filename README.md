# Вход на портал по FIDO2

Учебный прототип диспетчерского портала с беспарольным входом по аппаратному ключу. Браузер работает с токеном через WebAuthn. Сервер проверяет подпись, одноразовый вызов и привязку ответа к домену портала.

Поддерживаются регистрация по приглашению, резервный ключ, отзыв сессий и повторное подтверждение важных операций. События записываются в журнал с цепочкой хешей SHA-256.

## Запуск в Windows

Понадобятся Git, Python 3.12 или новее, Docker Desktop с запущенным движком Linux и свободные порты 443 и 55432. Команды выполняются в PowerShell.

1. Откройте `C:\Windows\System32\drivers\etc\hosts` от имени администратора и добавьте строку.

   ```text
   127.0.0.1 auth.rsk.test auth.rsk-phish.test
   ```

2. Скачайте проект и создайте локальный TLS-сертификат.

   ```powershell
   git clone https://github.com/BarrettRed/cw_fido2.git
   cd cw_fido2
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install "cryptography==51.0.1"
   .\.venv\Scripts\python.exe nginx/gen_certs.py
   ```

3. Запустите PostgreSQL, FastAPI и nginx. Миграции применяются автоматически.

   ```powershell
   docker compose up -d --build --wait
   curl.exe --cacert nginx/certs/ca.pem https://auth.rsk.test/healthz
   ```

   Ожидаемый ответ — `{"status":"ok"}`. Для работы WebAuthn добавьте созданный `nginx/certs/ca.pem` в доверенные центры сертификации отдельного тестового профиля браузера. Откройте [страницу входа](https://auth.rsk.test/login). Адрес `localhost` не подходит, поскольку сервер проверяет домен.

## Первый вход с токеном

По умолчанию включена строгая проверка аттестации. Нужен FIDO2-токен с настроенным PIN, поддержкой проверки пользователя и аттестацией с цепочкой сертификатов `x5c`. Синхронизируемые ключи не допускаются.

Получите у производителя AAGUID модели и корневой сертификат аттестации в формате PEM. Сохраните сертификат в файле `token-root.pem` в каталоге проекта. Сертификат nginx для этой проверки не подходит.

Выполните команду один раз на пустой базе.

```powershell
$aaguid = Read-Host "AAGUID модели токена"
Get-Content -Raw .\token-root.pem | docker compose exec -T app python -m app.cli bootstrap-admin admin --aaguid $aaguid --root-stdin
```

Команда добавит модель в список разрешённых и создаст администратора. Скопируйте значение `invite_code` из последней строки ответа. В течение 10 минут откройте [регистрацию](https://auth.rsk.test/register), введите код и подтвердите операцию на токене. Затем [войдите](https://auth.rsk.test/login) под именем `admin`.

## Проверка без токена

При запущенном PostgreSQL можно проверить серверную логику с программным аутентификатором. Модульные тесты используют отдельную базу `fido2_test`.

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.lock
.\.venv\Scripts\python.exe -m pytest tests/unit -q
```

Браузерные тесты из `tests/e2e` очищают основную базу стенда перед прогоном. Запускайте их только в отдельном тестовом окружении.

## Остановка

`docker compose down` остановит контейнеры и сохранит базу. Для повторного запуска выполните `docker compose up -d --wait`.
