# Зведення та тріаж результатів автоматизованого аналізу («до виправлень»)

**Об’єкт:** DVWA (`rgr-dvwa-audit`, upstream commit `5c41a21910ff71d9aabfa356193c2fb9af035661`, Варіант 23 — PHP, ін’єкції команд ОС)  
**Скрипт запуску:** [`run_scans.py`](run_scans.py) (`python scans/run_scans.py before`, спільна база `trivy-db` із прогоном `after`)

## 1. Зведення по інструментах

| Інструмент | Категорія | Версія / образ | Файл звіту | Сирі знахідки |
|------------|-----------|----------------|------------|---------------|
| Semgrep | SAST (taint + pattern) | `1.189.0` (`semgrep/semgrep:latest`, з `proc_open` у sinks) | `before/semgrep.json` | 29 (18 ERROR, 11 WARNING) |
| PHPStan | SAST (типи / якість PHP) | `2.x` (`phpstan.phar`, level 2) | `before/phpstan.json` | 36 (у 18 файлах після `scanFiles`) |
| Trivy FS | SCA (Composer) + Misconfig | `aquasec/trivy:latest` | `before/trivy_fs.json` | 0 у `composer.lock`; 4 у `dvwa/Dockerfile` |
| Trivy Image | SCA (Debian 13.8 + Composer) | `aquasec/trivy:latest` (спільна `trivy-db`) | `before/trivy_image.json` | 2058 ОС (2 CRIT, 145 HIGH, 599 MED, 926 LOW, 386 UNK); 0 Composer |
| Trivy SBOM | SBOM (CycloneDX) | CycloneDX `1.7` | `before/sbom.json` | 205 компонентів (1 ОС, 1 застосунок, 203 бібліотеки, 6 Composer) |
| Gitleaks | Пошук секретів | `zricethezav/gitleaks:latest` | `before/gitleaks.json` | 24 знахідки |

## 2. Таблиця тріажу (True Positive / False Positive)

| ID | Інструмент | Локація / компонент | Правило / CWE / CVE | Вердикт | Технічне обґрунтування |
|----|------------|---------------------|---------------------|---------|------------------------|
| F-01 | Semgrep | `dvwa/vulnerabilities/exec/source/low.php:10,14` (6 знахідок) | `rgr23-php-os-command-injection-taint`, `tainted-exec` (CWE-78) | **TP** | Пряма конкатенація `$_REQUEST['ip']` у `shell_exec('ping -c 4 ' . $target)` без перевірки; рядок 14 виконується в Debian-контейнері. |
| F-02 | Semgrep | `dvwa/vulnerabilities/exec/source/medium.php:19,23` (6 знахідок) | `rgr23-php-os-command-injection-taint`, `tainted-exec` (CWE-78, CWE-184) | **TP** | Чорний список видаляє лише `&&` і `;`, пропускаючи `|`, `&`, `$(...)` та двокроковий обхід `&;&` → `&&`. |
| F-03 | Semgrep | `dvwa/vulnerabilities/exec/source/high.php:26,30` (6 знахідок) | `rgr23-php-os-command-injection-taint`, `tainted-exec` (CWE-78, CWE-184) | **TP** | Помилка в чорному списку: `'| '` містить пробіл, тому `127.0.0.1|echo ...` виконує довільну команду ОС. |
| F-04 | Semgrep | `dvwa/vulnerabilities/exec/source/impossible.php:22,26` (6 знахідок) | `rgr23-php-os-command-injection-taint`, `tainted-exec` | **FP** | Taint-рушій не розпізнає ручну валідацію 4 октетів (`explode('.')` + `is_numeric()`). Експлуатація CWE-78 неможлива (рекомендація defense-in-depth — `proc_open()`). |
| F-05 | Semgrep | `dvwa/vulnerabilities/sqli/source/low.php:10,31` (2 знахідки) | `tainted-sql-string` (CWE-89) | **TP** | Пряма підстановка `$_REQUEST['id']` у SQL-запит `SELECT first_name, last_name FROM users WHERE user_id = '$id'`. |
| F-06 | Semgrep | `dvwa/vulnerabilities/fi/source/high.php:7` (1 знахідка) | `tainted-filename` (CWE-918 → уточнено CWE-22/CWE-98) | **TP** | Перевірка `fnmatch("file*", $file)` обходиться URI `file:///etc/passwd` (LFI / Path Traversal, а не мережевий SSRF). |
| F-07 | Semgrep | `dvwa/login.php:27` (1 знахідка) | `rgr23-php-weak-md5-password-hash` (CWE-916) | **TP** | Пароль хешується MD5 без солі (`md5($pass)`), що не відповідає вимогам стійкості. |
| F-08 | Semgrep | `dvwa/dvwa/includes/dvwaPage.inc.php:651` (1 знахідка) | `rgr23-php-weak-md5-password-hash` (уточнено CWE-330) | **TP (інший клас)** | Це генератор CSRF-токена `md5(uniqid())`, не хеш пароля (FP для CWE-916), але `uniqid()` передбачуваний за часом — реальний дефект CWE-330. |
| F-09 | PHPStan | `exec/sqli/fi` (31 попередження `might not be defined`); `sqli/test.php` (4 `mssql_*`), `session-input.php` (1) | PHPStan level 2 | **FP (31) / TP (5)** | 31 попередження про `$html`/`$page`/`$_DVWA`/`$database` — FP процедурних `require_once`; 4 виклики видаленого `mssql_*` і пробіл після `?>` у `session-input.php` — TP якості коду. |
| F-10 | Trivy Image | `linux-libc-dev@6.12.122-1` | `CVE-2026-143060` (CVSS 9,1 Red Hat / 8,1 NVD, CRIT) | **FP (Not Affected)** | Пакет містить лише заголовні файли C; вразливий модуль ядра `ksmbd` у контейнері не запущений. |
| F-11 | Trivy Image | `libxml2@2.12.7+dfsg+really2.9.14-2.1+deb13u3` (фактично 2.9.14) | `CVE-2026-6653` (CVSS 9,8 NVD / 5,9 Red Hat, `fix=None`) | **TP (залишковий)** | Debian trixie позначив як незначну (no-DSA); модуль `exec` не парсить недовірений XML; віднесено до плану оновлення базового образу (розділ 5). |
| F-12 | Trivy Image | 37 ОС-пакетів Debian 13.8 (145 HIGH, 599 MED, 926 LOW, 386 UNK) | Згруповані ОС CVE базового образу `php:8.4-apache` | **TP (залишковий ОС)** | Системні бібліотеки контейнера без прямого виклику з модуля `exec`; усуваються плановим перезбиранням на оновленому базовому образі (розділ 5). |
| F-13 | Trivy FS | `dvwa/Dockerfile` (4 misconfig) | `DS-0002` (HIGH), `DS-0029` (HIGH), `DS-0013` (MED), `DS-0026` (LOW) | **TP (інфраструкт.)** | `DS-0029` (`--no-install-recommends`) уже виправлено у нашому кореневому `Dockerfile`; `DS-0002` (root Apache), `DS-0013` (`RUN cd ...`) і `DS-0026` (немає `HEALTHCHECK`) зафіксовано як залишкові ризики (розділ 5). |
| F-14 | Gitleaks | `dvwa/config/config.inc.php:21`, `.bak`, `.dist`, `docker-compose.yml`, `dvwa/compose.yml` (8 знахідок) | `dvwa-hardcoded-db-password`, `docker-compose-hardcoded-db-secret` (CWE-798, CWE-530) | **TP** | Жорстко закодований резервний пароль БД у робочій конфігурації, Compose-файлах і вебдоступному `config.inc.php.bak`. |
| F-15 | Gitleaks | `dvwa/README.*.md` (15 файлів), `dvwa/vulnerabilities/csrf/help/help.php:54` (1) | `dvwa-hardcoded-db-password`, `generic-api-key` | **FP** | Документаційні приклади налаштування та демонстраційний CSRF-токен у довідці, не дійсні секрети. |
