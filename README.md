# sdlc-sec-demo
Інтеграція безпеки в SDLC

[![Security checks](https://github.com/TrepTrep/sdlc-sec-demo/actions/workflows/sast.yml/badge.svg)](https://github.com/TrepTrep/sdlc-sec-demo/actions/workflows/sast.yml)

Навчальний вебзастосунок на Flask і SQLite. У репозиторії збережено виправлену версію, тести й докази локальної перевірки. Сервіс працює лише на 127.0.0.1 із тимчасовими даними під час перевірки.

## GitHub Actions

[Успішний запуск № 1](https://github.com/TrepTrep/sdlc-sec-demo/actions/runs/50295347318) для [коміту b5fd43d](https://github.com/TrepTrep/sdlc-sec-demo/commit/b5fd43d7f320e3686b19ddc6171e2929be45008a) перевірив код, залежності, HTTPS і роботу з базою даних. Усі 26 тестів пройдено. [Завантажити артефакт](https://github.com/TrepTrep/sdlc-sec-demo/actions/runs/50295347318/artifacts/17226286959) можна до 01.01.2027, увійшовши в GitHub.

[Збережена копія результатів CI](evidence/ci/run-1/) містить усі сім файлів артефакту. Окремі протоколи можна відкрити без завантаження ZIP.

- [SAST — Bandit](evidence/ci/run-1/bandit.json)
- [DAST — перевірки HTTPS](evidence/ci/run-1/dast.json)
- [Залежності](evidence/ci/run-1/sca.json), [дані](evidence/ci/run-1/data.json), [регресійні тести](evidence/ci/run-1/tests.txt)

## Результати локальної перевірки

| Метод | До змін | Після змін |
|---|---|---|
| Статичний аналіз Bandit | [3 зауваження](evidence/before/bandit.json) | [0 зауважень](evidence/after/bandit.json) |
| Динамічна перевірка HTTPS | [5 з 15 пройдено](evidence/before/dast.json) | [15 з 15 пройдено](evidence/after/dast.json) |
| Дані й конфігурація | [0 з 5 пройдено](evidence/before/data.json) | [5 з 5 пройдено](evidence/after/data.json) |
| Аналіз залежностей | [1 унікальна проблема](evidence/before/sca.json) | [0 збігів у семи пакетах](evidence/after/sca.json) |
| Регресійні тести | — | [6 з 6 пройдено](evidence/after/tests.txt) |

[GitHub Actions](https://github.com/TrepTrep/sdlc-sec-demo/actions) виконує перевірку поточного коду. Звіти кожного запуску зберігаються в розділі Artifacts протягом 14 діб. Для завантаження увійдіть до GitHub. Таблиця вище посилається на збережені локальні протоколи, які можна переглянути окремо.

## Матеріали
- [Підсумковий аудит](docs/audit-report.md), [специфікація](docs/requirements-security.md), [модель STRIDE](docs/threat-model.md), [первинний аналіз даних](docs/data-analysis.md).
- [Ризики](docs/risk-register.csv), [трекер](docs/issues.csv), [ролі](docs/roles.md), [SAST](docs/sast-process.md), [DAST](docs/dast-process.md).
- evidence/before і evidence/after — незмінені знімки сканувань. Для читання у браузері відкрийте data.html і dast.html. Для SAST, SCA й модульних тестів див. bandit.json, sca.json та after/tests.txt.
- src/ — Flask та SQLite. tools/check.py — локальна перевірка. tests/ — регресія. .github/workflows/sast.yml — один конвеєр для всіх етапів.

## Перевірка у Linux
Потрібні Python 3.12 з venv, GNU Make, curl, OpenSSL 3 і доступ до PyPI для інсталяції та SCA. Виконайте команди з кореня проєкту.
```sh
python3 -m venv .venv
. .venv/bin/activate
make init
make -k verify
```
Тимчасовий сервер працює лише на 127.0.0.1. Нові звіти у reports/ не змінюють evidence/. Для повтору без доступу до бази advisory після встановлення залежностей виконайте make -k sast dast test. Результат SCA може змінитися з часом.

## Історія змін

Ідентифікатори у локальному аудиті та CSV стосуються навчальної історії Git у додатку до звіту. У публічному репозиторії окремо зафіксовано вимоги й первинні результати, виправлений застосунок і перевірки. Первинна версія з навчальними паролями до публічного коду не входить.

## Ручна демонстрація за потреби
У новому каталозі проєкту після активації середовища задайте унікальний ключ, демонстраційний пароль і шляхи до власної локальної пари TLS. Для короткої демонстрації Linux можна виконати у Bash:
```bash
umask 077
export SECRET_KEY="$(openssl rand -hex 32)"
export TLS_CERT=local.pem TLS_KEY=local.key
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 -keyout "$TLS_KEY" -out "$TLS_CERT"
read -rs -p 'Пароль alice для нової бази (від 16 символів) ' DEMO_PASSWORD
export DEMO_PASSWORD
python src/db.py
unset DEMO_PASSWORD
python src/app.py
```
Перевірте з іншого термінала командою curl --cacert local.pem https://127.0.0.1:5000/ . Самопідписаний сертифікат призначено лише для стенда. Зупинення — Ctrl+C. Повторна ініціалізація не змінює пароль наявного запису. Для нової демонстрації виберіть новий DB_PATH. Дані та ключі не включено в комплект.
