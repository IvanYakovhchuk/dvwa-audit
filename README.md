# РГР з дисципліни «Безпека програмного забезпечення» — Варіант 23

**Об’єкт аудиту:** DVWA (*Damn Vulnerable Web Application*, `digininja/DVWA`, коміт `5c41a21910ff71d9aabfa356193c2fb9af035661`)  
**Технологічний стек:** PHP `8.4.29`, Apache `2.4.72 (Debian 13 trixie)`, MariaDB `10.11.20`, Nginx `1.27.5`  
**Профіль аудиту:** ін’єкції команд ОС (*OS Command Injection*, CWE-78)

## Правове застереження та заходи безпеки

Усі дії в межах цієї роботи виконуються **виключно над власною розгорнутою ціллю DVWA у локальному ізольованому Docker-середовищі** (`http://127.0.0.1:4280`). Контейнери застосунку (`rgr23_dvwa_app`) та СУБД (`rgr23_dvwa_db`) розміщені у внутрішній мережі `dvwa_isolated` (`internal: true`) без маршруту до зовнішніх мереж. Усі облікові дані, записи БД та тестові дані є синтетичними. Застосування інструментів аудиту до сторонніх систем без письмового дозволу власника заборонено та тягне відповідальність за ст. 361–363-1 Кримінального кодексу України.

## Межі оцінювання (Scope)

- **Точка доступу:** `http://127.0.0.1:4280` (read-only проксі Nginx на loopback → ізольований контейнер DVWA).
- **Пріоритетний модуль (профіль варіанта):** `vulnerabilities/exec/` (`low.php`, `medium.php`, `high.php`, `impossible.php`).
- **Суміжні модулі та конфігурація в межах аудиту:** `login.php`, `security.php`, `dvwa/includes/dvwaPage.inc.php`, `config/config.inc.php`, `dvwa/includes/DBMS/MySQL.php`, `vulnerabilities/sqli/`, `vulnerabilities/fi/`, `vulnerabilities/api/` (залежності Composer).
- **Базовий рівень безпеки DVWA для аудиту:** `low`, із додатковим порівняльним аналізом обходу чорних списків у модулі `exec` на рівнях `medium` і `high`.
- **Поза межами оцінювання (Out of Scope):** хостова ОС, Docker Desktop, зовнішні сервіси (reCAPTCHA, сторонні API ШІ).

## Розгортання ізольованого стенда

Секрети БД не зберігаються у репозиторії (виправлення `V-03`, CWE-798). Після клонування репозиторію створіть локальний `dvwa/config/config.inc.php` із шаблону (файл виключено з Git, але каталог `./dvwa` монтується в контейнер) та задайте синтетичні змінні середовища у зовнішньому `.env`-файлі (за зразком `.env.example`) або в поточній оболонці:

```bash
cp dvwa/config/config.inc.php.dist dvwa/config/config.inc.php
docker compose --env-file /path/to/stand.env up -d --build
docker compose ps
```

Після запуску ініціалізуйте синтетичну БД на `http://127.0.0.1:4280/setup.php` (кнопка *Create / Reset Database*), далі виконайте вхід на `http://127.0.0.1:4280/login.php` із синтетичним паролем із змінної середовища `DVWA_ADMIN_PASSWORD` (щонайменше 12 символів, без жорстко закодованих значень за замовчуванням; зберігається в MariaDB як хеш `bcrypt` із сіллю, `V-05`).

### Запуск регресійних тестів і повторного сканування (Етап 4)

```bash
export DVWA_ADMIN_PASSWORD="<synthetic-password-min-12-chars>"
pytest -v tests/test_security_regressions.py
python scans/run_scans.py after --skip-db-update
```

### Перевірка ізоляції мережі

```bash
docker exec rgr23_dvwa_app ping -c 1 -W 2 1.1.1.1
# Очікуваний вивід: ping: connect: Network is unreachable
```

## Структура репозиторію

- `Dockerfile`, `docker-compose.yml`, `nginx.conf` — ізольований стенд DVWA + MariaDB + loopback-проксі.
- `dvwa/` — вихідний код DVWA (підключений через bind mount для внесення виправлень і відстеження `git diff`).
- `threat_model/` — модель загроз (Етап 1): `threat_model.md`, `dfd.mmd`, `dfd.png`, `attack_tree.png`, `cvss.py`, `scoring.py`.
- `scans/` — конфігурації та результати автоматизованого сканування (Етап 2).
- `tests/` — регресійні тести безпеки (Етап 4).
