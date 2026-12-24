# Порівняння результатів автоматизованого сканування «до» і «після» виправлень (Етап 4)

**Об’єкт:** DVWA (`rgr-dvwa-audit`, upstream commit `5c41a21910ff71d9aabfa356193c2fb9af035661`, Варіант 23 — PHP, ін’єкції команд ОС)  
**Конвеєр запуску:** `python scans/run_scans.py before` → виправлення `V-01`–`V-05` + `T-10` → `python scans/run_scans.py after --skip-db-update` (спільна база `trivy-db`)  
**Регресійні тести:** `pytest -v tests/test_security_regressions.py` — **61 passed, 0 failed** (33,77 с)

## 1. Зведена таблиця «до / після»

| Інструмент | До виправлень (`scans/before`) | Після виправлень (`scans/after`) | Зміна ($\Delta$) | Аналіз змін |
|---|---|---|---|---|
| **Semgrep 1.189.0 (усього)** | 29 (18 ERROR, 11 WARNING) | 5 (3 ERROR, 2 WARNING) | −24 (−82,8 %) | Усунуто всі 20 TP у цільових файлах (`V-01`–`V-05`) та 6 FP у `impossible.php`. Залишились 3 позапрофільні TP (`F-05` `sqli/low.php`, `F-06` `fi/high.php`) та 2 FP спільнотних правил на `proc_open()` у `safe_ping.php:42`. |
| **Semgrep (власні правила з `proc_open` у sinks)** | 10 | 0 | −10 (−100 %) | Повне усунення спрацювань власних правил CWE-78 (включно з `proc_open(...)` у sinks) та CWE-916; правило коректно розпізнає `filter_var(..., FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)` як санітайзер і спрацьовує на небезпечному `proc_open($_POST['ip'], ...)`. |
| **PHPStan 2.x (level 2)** | 36 (18 файлів) | 31 (14 файлів) | −5 (−13,9 %) | Усі змінені файли `exec/source/*` та `safe_ping.php` (включно з циклом тайм-ауту `stream_select`/`proc_terminate`) проходять аналіз із 0 зауважень. |
| **Gitleaks (`--no-git`)** | 24 (8 TP, 16 FP) | 16 (0 TP, 16 FP) | −8 TP (−100 % TP) | Усунуто всі 8 істинних витоків паролів БД (`config.inc.php`, `.dist`, `.bak`, `docker-compose.yml`, `dvwa/compose.yml`); залишились лише 16 документаційних FP у `README.*.md` і `csrf/help/help.php` (каталоги `scans/`, `threat_model/`, `patches/` у allowlist). |
| **Trivy FS (Composer + IaC)** | 0 CVE; 4 misconfig | 0 CVE; 4 misconfig | 0 | 6 Composer-залежностей без відомих CVE; `DS-0002`, `DS-0013`, `DS-0026` у `dvwa/Dockerfile` — залишкові інфраструктурні ризики (розділ 5). |
| **Trivy Image + SBOM (спільна `trivy-db`)** | 0 Composer; 2058 ОС (2 CRIT, 145 HIGH); 205 комп. | 0 Composer; 2058 ОС (2 CRIT, 145 HIGH); 205 комп. | 0 | Обидва образи проскановано з однією базою `trivy-db` (`--skip-db-update`): жодної нової вразливості ОС не внесено; `CVE-2026-143060` (FP) та `CVE-2026-6653` (`libxml2` 2.9.14, no-DSA) без змін. |

## 2. Пояснення залишкових знахідок Semgrep (`scans/after/semgrep.json`)

1. **`dvwa/vulnerabilities/exec/source/safe_ping.php:42`** (`php.lang.security.tainted-exec`, `php.lang.security.injection.tainted-exec` — 2 спрацювання) — **False Positive**: перед викликом `proc_open()` виконується сувора перевірка за білим списком IPv4 (`filter_var(..., FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)`) та цілочисельна канонізація (`ip2long` → `long2ip`), а сам `proc_open()` отримує масив аргументів `['/bin/ping', '-c', '4', '-W', '2', $canonicalIp]`, тому системна оболонка `/bin/sh` ніколи не викликається. Коментарі приглушення (`# nosemgrep`) навмисно не додавалися задля прозорості аудиту.
2. **`dvwa/vulnerabilities/sqli/source/low.php:10,31`** (2 спрацювання, `F-05`, CWE-89) та **`dvwa/vulnerabilities/fi/source/high.php:7`** (1 спрацювання, `F-06`, CWE-22/98) — **позапрофільні True Positive**, внесені до плану усунення залишкових ризиків у розділі 5.
