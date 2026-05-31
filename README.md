# lekFWanalyzer

lekFWanalyzer — это инструмент для анализа правил межсетевого экрана, который сравнивает:
- программный анализ правил;
- ИИ-анализ через LLM (OpenRouter/OpenAI, GigaChat, Ollama).

Проект позволяет находить аномалии, сравнивать два подхода и получать структурированные результаты.

## Ключевые возможности

- Анализ правил firewall на предмет аномалий и конфликтов
- Сравнение результата программного анализа и ИИ-анализа
- Веб-интерфейс на Streamlit и API на FastAPI
- Поддержка CSV и `iptables-save`
- Опциональное сохранение результатов в MongoDB

## Структура проекта

```plain
.
├── backend/                   # FastAPI API и анализаторы
│   ├── main.py
│   ├── database.py
│   └── analyzers/
│       ├── ai_engine.py
│       └── programmatic.py
├── frontend/                  # Streamlit UI
│   └── app.py
├── tests/                     # Тестовые наборы данных
├── requirements.txt           # Зависимости Python
├── README.md                  # Документация проекта
└── .github/workflows/         # GitHub Actions CI
```

## Быстрый старт

```bash
git clone https://github.com/<username>/<repository>.git
cd lekFWanalyzer7
python -m venv .venv
.venv\Scripts\activate     # Windows
# или
source .venv/bin/activate    # Linux/macOS
pip install -r requirements.txt
```

## Конфигурация

Создайте файл `.env` в корне проекта и добавьте параметры для провайдера ИИ и, при необходимости, MongoDB.

### Пример `.env`

```env
OPENAI_API_KEY= ...
GIGACHAT_AUTH_KEY= ...
GIGACHAT_MODEL=GigaChat-2-Max
GIGACHAT_VERIFY_SSL=false

LLAMA_BASE_URL=http://localhost:11434/v1
LLAMA_MODEL=qwen3.5:27b
LLAMA_SSH_HOST=ollama
LLAMA_SSH_CONFIG= ...
LLAMA_SSH_LOCAL_PORT=11434
LLAMA_SSH_REMOTE_HOST=localhost
LLAMA_SSH_REMOTE_PORT=11434

OPENROUTER_MODEL=openai/gpt-4o

```

> Не храните секреты в репозитории. Файл `.env` добавлен в `.gitignore`.

## Запуск

### API сервер

```bash
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

### Веб-интерфейс

```bash
streamlit run frontend/app.py
```

### Альтернативные команды

- `run_backend.bat` / `run_backend.ps1`
- `run_frontend.bat` / `run_frontend.ps1`
- `run_all.bat` / `run_all.ps1`

## API

### GET `/health`
Возвращает статус сервиса.

### POST `/analyze`
Принимает файл в `multipart/form-data` с полем `file` и возвращает JSON с результатами анализа.

### POST `/analyze/stream`
Возвращает поток событий NDJSON с дополнительным логом и итоговым результатом.

## Поддерживаемые форматы

- CSV с колонками `action`, `protocol`, `src`, `dst`, `d_port` и альтернативными синонимами
- Формат `iptables-save` с правилами `-A` / `-I` и `-j`
- Streamlit UI принимает `.csv`, `.json`, `.xml`, `.txt`, `.conf`

## Локальная разработка и публикация

1. Создайте репозиторий на GitHub.
2. Выполните в корне проекта:

```bash
git init
git add .
git commit -m "Initial commit"
git branch -M main
git remote add origin https://github.com/<username>/<repository>.git
git push -u origin main
```

3. При необходимости добавьте секреты GitHub Actions в настройки репозитория.

## GitHub Actions

Налаштован базовый CI, который устанавливает зависимости и проверяет синтаксис Python.

## Зависимости

Зависимости проекта перечислены в `requirements.txt`. Рекомендуется использовать Python 3.10+.

## Лицензия

MIT License

"# lekFWanalyzer" 
"# lekFWanalyzer" 
