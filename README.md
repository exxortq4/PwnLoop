# PwnLoop

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-17171B?style=for-the-badge&labelColor=26262E" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/Flask-3.0%2B-17171B?style=for-the-badge&labelColor=26262E" alt="Flask 3.0+" />
  <img src="https://img.shields.io/badge/Storage-SQLite-17171B?style=for-the-badge&labelColor=26262E" alt="SQLite" />
  <img src="https://img.shields.io/badge/Platform-Linux_%7C_WSL-17171B?style=for-the-badge&labelColor=4E525E" alt="Linux или WSL" />
</p>

<p align="center">
  <a href="#о-проекте">О проекте</a> &nbsp;&middot;&nbsp;
  <a href="#структура-проекта">Структура</a> &nbsp;&middot;&nbsp;
  <a href="#быстрый-старт">Быстрый старт</a> &nbsp;&middot;&nbsp;
  <a href="#учебная-лаборатория">Учебная лаба</a> &nbsp;&middot;&nbsp;
  <a href="#интерфейс">Интерфейс</a> &nbsp;&middot;&nbsp;
  <a href="#тесты">Тесты</a> &nbsp;&middot;&nbsp;
  <a href="docs/reference.md">Подробная справка</a>
</p>

## О проекте

**PwnLoop** — локальная веб-панель для автоматизации задач на CTF-соревнованиях. Она группирует найденные страницы, задачи, логи и флаги по прогонам, позволяя отследить источник каждого результата. Веб-интерфейс и API работают на **Flask**, а история прогонов, флаги и настройки хранятся в **SQLite**.

Используйте PwnLoop только в учебных лабораториях и на соревнованиях, где у вас есть явное разрешение на тестирование указанных хостов.

## Структура проекта

~~~text
PwnLoop/
├── app.py
├── lab.py
├── farm/
│   ├── core.py
│   ├── db.py
│   ├── settings.py
│   ├── logger.py
│   ├── scope.py
│   ├── httpz.py
│   ├── crawler.py
│   ├── exploits.py
│   ├── internal.py
│   ├── runner.py
│   ├── sandbox.py
│   ├── flags.py
│   ├── templates/index.html
│   └── static/
│       ├── app.js
│       └── style.css
├── docker/Dockerfile
├── docs/
│   ├── reference.md
│   └── screenshots/
├── tests/
├── wordlists/common.txt
├── requirements.txt
└── start.sh
~~~

## Быстрый старт

Требуется **Python 3.10+** (Linux, WSL или Windows). Из корня проекта выполните:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
~~~

Откройте в браузере [http://127.0.0.1:5000](http://127.0.0.1:5000). По умолчанию панель слушает только loopback-интерфейс (`127.0.0.1`).

## Учебная лаборатория

В проект включён автономный учебный стенд без реальных уязвимостей. Его можно запустить кнопкой **«Запустить лабу»** на боковой панели интерфейса или вручную из корня проекта:

~~~bash
python lab.py
~~~

Откройте [http://127.0.0.1:8081/](http://127.0.0.1:8081/) и выберите сценарий (SQLi, XSS или LFI). На каждой странице отображается статический пример и уникальный тестовый флаг. Для работы лабы используется только стандартная библиотека Python. Для остановки нажмите `Ctrl+C` (или кнопку в боковой панели).

## Интерфейс

![PwnLoop Dashboard](docs/screenshots/dashboard.png)

| Раздел | Описание |
| --- | --- |
| Обзор | Запуск нового прогона, общая статистика, активные задачи и последние флаги |
| Эксплойты | Управление встроенными и пользовательскими проверками |
| Страницы | Найденные краулером URL, формы и эндпоинты за выбранный прогон |
| Задачи | Очередь выполнения и подробный вывод отдельных задач |
| Флаги | Собранные уникальные флаги и история их отправки |
| Логи | Журнал событий фермы в реальном времени |
| Настройки | Разрешённые хосты (scope), лимиты, изоляция и параметры инструментов |

## Тесты

При активном виртуальном окружении запустите набор тестов из корня проекта:

~~~bash
python -m unittest discover -s tests -v
~~~

Тесты используют локальные HTTP-фикстуры для проверки обработки URL, ограничений scope, дедупликации флагов и работы API.
