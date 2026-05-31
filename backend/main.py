from fastapi import FastAPI, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
import asyncio
import csv
import io
import json
import logging
import re
import time
from typing import List, Tuple, Dict, Any, Optional, Callable, Awaitable

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("lekfw.backend")
try:
    from .analyzers.programmatic import analyze_rules_programmatic
    from .analyzers.ai_engine import analyze_rules_ai, explain_differences_ai
    from .database import save_analysis
except ImportError:  # pragma: no cover
    # Если запустить main.py напрямую, относительные импорты могут не сработать.
    from backend.analyzers.programmatic import analyze_rules_programmatic
    from backend.analyzers.ai_engine import analyze_rules_ai, explain_differences_ai
    from backend.database import save_analysis

app = FastAPI()

# Разрешаем фронтенду обращаться к бэкенду
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health_check():
    return {
        "status": "ok",
        "service": "lekFWanalyzer-backend",
    }


def _normalize_csv_key(raw_key: str) -> str:
    return str(raw_key or "").strip().lower().replace("-", "_").replace(" ", "_")


def _map_csv_row_to_policy(row: dict) -> dict:
    key_aliases = {
        "interface": {"interface", "iface", "intf"},
        "protocol": {"protocol", "proto"},
        "src": {"src", "source", "source_ip", "src_ip", "from"},
        "s_port": {"s_port", "sport", "src_port", "source_port"},
        "dst": {"dst", "dest", "destination", "destination_ip", "dst_ip", "to"},
        "d_port": {"d_port", "dport", "dst_port", "destination_port", "port"},
        "action": {"action", "policy", "rule_action"},
    }

    normalized = {_normalize_csv_key(k): v for k, v in row.items()}
    mapped = {}
    for target, aliases in key_aliases.items():
        for alias in aliases:
            if alias in normalized and str(normalized[alias]).strip() != "":
                mapped[target] = str(normalized[alias]).strip()
                break
    return mapped


def _parse_csv_rules(rules_text: str) -> Tuple[List[Dict[str, Any]], List[int]]:
    sample = rules_text[:2048]
    delimiter = ","
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        delimiter = dialect.delimiter
    except Exception:
        # Если не удалось определить разделитель — используем запятую.
        delimiter = ","

    reader = csv.DictReader(io.StringIO(rules_text), delimiter=delimiter)
    policies: List[Dict[str, Any]] = []
    rule_line_numbers: List[int] = []

    # DictReader пропускает строку заголовков, поэтому первая "правила" строка обычно 2-я.
    # Берём максимально приближённую нумерацию: индекс yield + 2.
    for idx, row in enumerate(reader):
        if not row:
            continue
        mapped = _map_csv_row_to_policy(row)
        if mapped:
            policies.append(mapped)
            rule_line_numbers.append(idx + 2)

    return policies, rule_line_numbers


def _split_text_rules_with_line_numbers(rules_text: str) -> List[Tuple[int, str]]:
    """
    Делит входной текст на непустые строки и возвращает пары: (номер_строки_в_файле, строка).
    Нумерация строк — как в самом файле (1-based).
    """
    out: List[Tuple[int, str]] = []
    for i, line in enumerate(rules_text.splitlines(), start=1):
        s = line.strip()
        if s:
            out.append((i, s))
    return out


def _filter_iptables_rule_lines_with_line_numbers(rules_text: str) -> List[Tuple[int, str]]:
    """
    Для iptables-save `programmatic` парсит только строки правил вида `-A`/`-I ... -j ...`.
    Если передать AI все непустые строки (включая секции `*raw`, `:CHAIN ...`, `COMMIT`),
    тогда `rule_number` для AI и programmatic не совпадут и сравнение станет "зеркальным".
    """
    out: List[Tuple[int, str]] = []
    for i, line in enumerate(rules_text.splitlines(), start=1):
        s = line.strip()
        if not s:
            continue
        # comment / пустое / commit / служебные строки
        if s.startswith("#") or s.upper() in {"COMMIT"}:
            continue
        # Берём только типичные iptables-save строки правил
        # Пример: `-A PREROUTING ... -j DNAT ...`
        if re.search(r"(^|\s)-[AI]\s+", s, flags=re.IGNORECASE) and re.search(
            r"(?:^|\s)-j\s+", s, flags=re.IGNORECASE
        ):
            out.append((i, s))
    return out


def _build_comparison(prog_result: Dict[str, Any], ai_result: Dict[str, Any]) -> Dict[str, Any]:
    """
    Строит структурированное сравнение результатов:
    - only_programmatic: аномалии есть только в программном анализе
    - only_ai: аномалии есть только в AI анализе
    - disagree: аномалии есть у обоих, но типы различаются
    """
    comp: Dict[str, Any] = {
        "only_programmatic": [],
        "only_ai": [],
        "disagree": [],
    }

    def index_by_rule(issues: List[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
        """
        Возвращает:
        {
          rule_number: { "anomalies": [..], "rule_text": str }
        }
        """
        result: Dict[int, Dict[str, Any]] = {}
        for it in issues or []:
            rn = it.get("rule_number")
            if rn is None:
                continue
            anomaly = str(it.get("anomaly", "")).strip()
            if not anomaly:
                continue
            rule_text = str(it.get("rule_text", "") or "")
            conflict_with = it.get("conflict_with_rule_number")
            if rn not in result:
                result[rn] = {"anomalies": set(), "rule_text": rule_text, "conflicts_with": set()}
            result[rn]["anomalies"].add(anomaly)
            if conflict_with:
                result[rn]["conflicts_with"].add(conflict_with)
            # если rule_text пустой в первый раз, обновим
            if not result[rn]["rule_text"] and rule_text:
                result[rn]["rule_text"] = rule_text
        # Приводим к стабильному виду
        out: Dict[int, Dict[str, Any]] = {}
        for rn, v in result.items():
            out[rn] = {
                "anomalies": sorted(v["anomalies"]), 
                "rule_text": v.get("rule_text", ""),
                "conflicts_with": sorted(v.get("conflicts_with", set()))
            }
        return out

    p_idx = index_by_rule(prog_result.get("issues_detailed") or [])
    a_idx = index_by_rule(ai_result.get("issues_detailed") or [])

    all_rules = sorted(set(p_idx.keys()) | set(a_idx.keys()))

    for rn in all_rules:
        p_entry = p_idx.get(rn, None)
        a_entry = a_idx.get(rn, None)
        p_anoms = p_entry.get("anomalies", []) if p_entry else []
        a_anoms = a_entry.get("anomalies", []) if a_entry else []
        if p_anoms and not a_anoms:
            comp["only_programmatic"].append(
                {
                    "rule_number": rn,
                    "programmatic_anomalies": p_anoms,
                    "rule_text": (p_entry or {}).get("rule_text", ""),
                    "conflict_with_rule_number": (p_entry or {}).get("conflicts_with", [None])[0] if (p_entry or {}).get("conflicts_with") else None,
                }
            )
        elif a_anoms and not p_anoms:
            comp["only_ai"].append(
                {
                    "rule_number": rn,
                    "ai_anomalies": a_anoms,
                    "rule_text": (a_entry or {}).get("rule_text", ""),
                    "conflict_with_rule_number": (a_entry or {}).get("conflicts_with", [None])[0] if (a_entry or {}).get("conflicts_with") else None,
                }
            )
        elif p_anoms and a_anoms and p_anoms != a_anoms:
            p_conflicts = (p_entry or {}).get("conflicts_with", [])
            a_conflicts = (a_entry or {}).get("conflicts_with", [])
            # Use AI conflict if available, otherwise programmatic
            conflict_with = a_conflicts[0] if a_conflicts else (p_conflicts[0] if p_conflicts else None)
            comp["disagree"].append(
                {
                    "rule_number": rn,
                    "programmatic_anomalies": p_anoms,
                    "ai_anomalies": a_anoms,
                    "rule_text": (p_entry or a_entry or {}).get("rule_text", ""),
                    "conflict_with_rule_number": conflict_with,
                }
            )

    only_prog_anoms_count = sum(
        len(it.get("programmatic_anomalies") or []) for it in comp["only_programmatic"]
    )
    only_ai_anoms_count = sum(len(it.get("ai_anomalies") or []) for it in comp["only_ai"])
    disagree_anoms_count = sum(
        len(it.get("programmatic_anomalies") or []) + len(it.get("ai_anomalies") or [])
        for it in comp["disagree"]
    )

    comp["summary"] = {
        "only_programmatic_count": len(comp["only_programmatic"]),
        "only_ai_count": len(comp["only_ai"]),
        "disagree_count": len(comp["disagree"]),
        "only_programmatic_anomalies_count": only_prog_anoms_count,
        "only_ai_anomalies_count": only_ai_anoms_count,
        "disagree_anomalies_count": disagree_anoms_count,
        "programmatic_score": prog_result.get("score"),
        "ai_score": ai_result.get("score"),
    }

    return comp


async def _analysis_read_error_result(exc: Exception) -> Dict[str, Any]:
    prog_result = {
        "type": "programmatic",
        "issues": [f"Ошибка чтения файла: {exc}"],
        "score": 0,
        "anomalies_count": 0,
        "rules_analyzed": 0,
    }
    ai_result = {
        "type": "ai",
        "error": f"Ошибка чтения файла: {exc}",
        "issues": [],
        "score": 0,
    }
    full_result = {
        "programmatic": prog_result,
        "ai": ai_result,
        "analysis_log": [f"Ошибка чтения файла: {exc}"],
    }
    await save_analysis(full_result)
    return full_result


async def _run_analysis_core(
    fname: str,
    contents: bytes,
    log_callback: Optional[Callable[[str], Awaitable[None]]] = None,
) -> Dict[str, Any]:
    rules_text = contents.decode("utf-8", errors="replace")
    logger.info(
        "Файл прочитан: %s, размер=%s байт, строк символов=%s",
        fname,
        len(contents),
        len(rules_text),
    )
    analysis_log: List[str] = []
    log_buf = analysis_log

    async def emit(msg: str) -> None:
        log_buf.append(msg)
        if log_callback is not None:
            await log_callback(msg)

    await emit(f"Файл «{fname}» прочитан ({len(contents)} байт).")

    # Лимиты, чтобы гарантированно укладываться в <= 3 минуты суммарно
    # (programmatic ~ O(n^2), поэтому лимит по числу правил критичен).
    MAX_RULES = 500
    MAX_RULES_PROGRAMMATIC = MAX_RULES
    MAX_RULES_AI = MAX_RULES
    TOTAL_BUDGET_SEC = 1000
    PROGRAMMATIC_BUDGET_SEC = 140
    AI_BUDGET_SEC = 1000

    programmatic_input: Any = rules_text
    ai_input: str = rules_text
    skipped_from_line_programmatic: Optional[int] = None
    skipped_from_line_ai: Optional[int] = None
    rules_count: Optional[int] = None
    included_rules_count: Optional[int] = None

    if fname.lower().endswith(".csv"):
        parsed_rules_all, rule_line_numbers = _parse_csv_rules(rules_text)
        rules_count = len(parsed_rules_all)
        logger.info("CSV: распознано правил: %s", rules_count)

        used_rules = parsed_rules_all
        if rules_count > MAX_RULES:
            skipped_from_line_programmatic = rule_line_numbers[MAX_RULES]
            skipped_from_line_ai = skipped_from_line_programmatic

            logger.warning(
                "Лимит анализа: обрабатываются только первые %s правил. Остальные начиная со строки %s будут пропущены.",
                MAX_RULES,
                skipped_from_line_programmatic,
            )
            used_rules = parsed_rules_all[:MAX_RULES]

        programmatic_input = used_rules
        included_rules_count = len(used_rules)
        # Для AI даём те же правила, но пронумерованные явно, чтобы rule_number совпадал.
        ai_lines: List[str] = []
        for i, r in enumerate(used_rules, start=1):
            ai_lines.append(
                "Rule "
                + str(i)
                + ": action="
                + str(r.get("action", ""))
                + ", protocol="
                + str(r.get("protocol", ""))
                + ", src="
                + str(r.get("src", ""))
                + ", s_port="
                + str(r.get("s_port", "ANY"))
                + ", dst="
                + str(r.get("dst", ""))
                + ", d_port="
                + str(r.get("d_port", "ANY"))
                + ", interface="
                + str(r.get("interface", "ANY"))
            )
        ai_input = "\n".join(ai_lines)
        await emit(
            f"Распознано правил (CSV): {rules_count}; к анализу включено {included_rules_count}."
        )
    else:
        # Важно: режем только строки правил, чтобы `rule_number` в AI совпадал с programmatic.
        split_rules = _filter_iptables_rule_lines_with_line_numbers(rules_text)
        rules_count = len(split_rules)
        included = split_rules
        if rules_count > MAX_RULES_PROGRAMMATIC:
            skipped_from_line_programmatic = split_rules[MAX_RULES_PROGRAMMATIC][0]
            logger.warning(
                "Лимит программного анализа: обрабатываются только первые %s непустых строк. "
                "Остальные начиная со строки %s будут пропущены.",
                MAX_RULES_PROGRAMMATIC,
                skipped_from_line_programmatic,
            )
            included = split_rules[:MAX_RULES_PROGRAMMATIC]
            programmatic_input = "\n".join([s for _, s in included])
        else:
            programmatic_input = "\n".join([s for _, s in included])
        included_rules_count = len(included)

        if rules_count > MAX_RULES_AI:
            skipped_from_line_ai = split_rules[MAX_RULES_AI][0]
        # Важно: включённые правила для AI совпадают с включёнными для programmatic.
        ai_lines: List[str] = []
        for idx, (_, line_text) in enumerate(included, start=1):
            ai_lines.append(f"Rule {idx}: {line_text}")
        ai_input = "\n".join(ai_lines)
        await emit(
            f"Найдено строк правил: {rules_count}; к анализу включено {included_rules_count}."
        )

    if skipped_from_line_programmatic is not None:
        await emit(
            f"Внимание: программный анализ обрезан по лимиту (остальные правила со строки файла {skipped_from_line_programmatic})."
        )
    if skipped_from_line_ai is not None and skipped_from_line_ai != skipped_from_line_programmatic:
        await emit(
            f"Внимание: AI анализ обрезан по лимиту (остальные правила со строки файла {skipped_from_line_ai})."
        )

    # 1. Программный анализ (в потоке, чтобы не блокировать event loop)
    t0 = time.perf_counter()
    logger.info("Старт программного анализа…")
    try:
        prog_result = await asyncio.wait_for(
            asyncio.to_thread(analyze_rules_programmatic, programmatic_input),
            timeout=PROGRAMMATIC_BUDGET_SEC,
        )
        await emit(f"Программный анализ готов за {time.perf_counter() - t0:.2f} с.")
    except asyncio.TimeoutError:
        logger.warning(
            "Программный анализ пропущен: превысил лимит %s сек.",
            PROGRAMMATIC_BUDGET_SEC,
        )
        prog_result = {
            "type": "programmatic",
            "error": f"Программный анализ пропущен: превышен лимит {PROGRAMMATIC_BUDGET_SEC} сек.",
            "issues": [],
            "issues_detailed": [],
            "score": 0,
            "anomalies_count": 0,
            "rules_analyzed": min(rules_count or 0, MAX_RULES_PROGRAMMATIC),
        }
        await emit(
            f"Программный анализ пропущен: превышен лимит {PROGRAMMATIC_BUDGET_SEC} с."
        )
    logger.info("Программный анализ готов за %.2f с", time.perf_counter() - t0)

    # 2. ИИ Анализ
    t1 = time.perf_counter()
    ai_elapsed = time.perf_counter() - t0
    if ai_elapsed >= TOTAL_BUDGET_SEC:
        ai_result = {
            "type": "ai",
            "error": "Пропущен AI-анализ: не осталось времени в лимите.",
            "issues": [],
            "issues_detailed": [],
            "score": 0,
        }
        logger.warning("AI анализ пропущен из-за общего лимита времени.")
        await emit("AI анализ пропущен: исчерпан общий лимит времени на запрос.")
    else:
        logger.info("Старт AI анализа…")
        await emit("Запуск AI анализа, ожидайте ответа модели…")
        try:
            ai_result = await asyncio.wait_for(
                asyncio.to_thread(analyze_rules_ai, ai_input),
                timeout=AI_BUDGET_SEC,
            )
            await emit(f"AI анализ готов за {time.perf_counter() - t1:.2f} с.")
        except asyncio.TimeoutError:
            logger.warning("AI анализ пропущен: превысил лимит %s сек.", AI_BUDGET_SEC)
            ai_result = {
                "type": "ai",
                "error": f"AI анализ пропущен: превышен лимит {AI_BUDGET_SEC} сек.",
                "issues": [],
                "issues_detailed": [],
                "score": 0,
            }
            await emit(f"AI анализ пропущен: превышен лимит {AI_BUDGET_SEC} с.")
        logger.info("AI анализ готов за %.2f с", time.perf_counter() - t1)

    # 3. Сохраняем в базу (обёртка внутри database.py)
    comparison = _build_comparison(prog_result, ai_result)
    comparison_explanation = None
    ai_error = ai_result.get("error")
    comparison_summary = comparison.get("summary", {}) or {}
    any_diff = (
        (comparison_summary.get("only_programmatic_count", 0) or 0)
        + (comparison_summary.get("only_ai_count", 0) or 0)
        + (comparison_summary.get("disagree_count", 0) or 0)
    ) > 0
    # Объяснение по расхождениям нужно даже когда AI-анализ вернул пустой список аномалий.
    # Тогда объяснение как раз будет про "только programmatic" расхождения.
    if not any_diff:
        await emit(
            "Расхождений между программным и ИИ-анализом нет — объяснение расхождений не запрашивалось."
        )
    elif ai_error:
        await emit(
            "Объяснение расхождений (ИИ) не запускалось: AI-анализ завершился с ошибкой или был пропущен."
        )
    elif time.perf_counter() - t0 > (TOTAL_BUDGET_SEC - 25):
        logger.warning("AI объяснение пропущено: осталось мало времени до общего лимита.")
        await emit(
            "Объяснение расхождений (ИИ) пропущено: не осталось времени в общем лимите запроса."
        )
    else:
        t_exp = time.perf_counter()
        try:
            logger.info("Старт AI объяснения различий…")
            await emit("Запуск объяснения расхождений (ИИ)…")
            comparison_explanation = await asyncio.wait_for(
                asyncio.to_thread(
                    explain_differences_ai,
                    comparison,
                    included_rules_count,
                ),
                timeout=120,
            )
            logger.info("AI объяснение готово")
            await emit(
                f"Объяснение расхождений (ИИ) готово за {time.perf_counter() - t_exp:.2f} с."
            )
        except asyncio.TimeoutError:
            logger.warning("AI объяснение пропущено: превышен лимит 120 сек")
            await emit("Объяснение расхождений (ИИ) пропущено: превышен лимит времени.")
        except Exception as e:
            logger.warning("AI объяснение не удалось: %s", e)
            await emit("Объяснение расхождений (ИИ) не выполнено из-за ошибки.")

    full_result = {
        "programmatic": prog_result,
        "ai": ai_result,
        "comparison": comparison,
        "comparison_explanation": comparison_explanation,
    }
    t2 = time.perf_counter()
    saved = await save_analysis(full_result)
    save_dt = time.perf_counter() - t2
    if saved:
        await emit(f"Сохранение результата в базу завершено за {save_dt:.2f} с.")
    else:
        await emit("Сохранение в базу не выполнено (нет подключения или ошибка записи).")
    full_result["analysis_log"] = analysis_log
    logger.info("Сохранение в Mongo за %.2f с", save_dt)

    # Прячем мета-информацию в ответ, чтобы UI мог (если захочет) показывать причины сокращения.
    full_result["meta"] = {
        "rules_count": rules_count,
        "max_rules_programmatic": MAX_RULES_PROGRAMMATIC,
        "max_rules_ai": MAX_RULES_AI,
        "skipped_from_line_programmatic": skipped_from_line_programmatic,
        "skipped_from_line_ai": skipped_from_line_ai,
        "total_budget_sec": TOTAL_BUDGET_SEC,
    }
    logger.info("Сводка анализа завершена: %s", fname)
    return full_result


@app.post("/analyze")
async def run_analysis(file: UploadFile = File(...)):
    fname = file.filename or "(без имени)"
    logger.info("POST /analyze начало: файл=%s", fname)
    try:
        contents = await file.read()
    except Exception as e:
        return await _analysis_read_error_result(e)
    result = await _run_analysis_core(fname, contents, None)
    logger.info("POST /analyze завершён успешно")
    return result


@app.post("/analyze/stream")
async def run_analysis_stream(file: UploadFile = File(...)):
    fname = file.filename or "(без имени)"
    logger.info("POST /analyze/stream: файл=%s", fname)
    try:
        contents = await file.read()
    except Exception as e:

        async def err_only():
            yield (
                json.dumps(
                    {"type": "error", "message": f"Ошибка чтения файла: {e}"},
                    ensure_ascii=False,
                )
                + "\n"
            ).encode("utf-8")

        return StreamingResponse(err_only(), media_type="application/x-ndjson")

    logger.info("Файл прочитан (stream): %s, %s байт", fname, len(contents))

    async def event_generator():
        queue: asyncio.Queue = asyncio.Queue()

        async def on_log(msg: str) -> None:
            await queue.put({"type": "log", "message": msg})

        async def worker() -> None:
            try:
                result = await _run_analysis_core(fname, contents, on_log)
                await queue.put({"type": "done", "result": result})
            except Exception as ex:
                logger.exception("Ошибка потокового анализа")
                await queue.put({"type": "error", "message": str(ex)})

        task = asyncio.create_task(worker())
        try:
            while True:
                item = await queue.get()
                yield (json.dumps(item, ensure_ascii=False) + "\n").encode("utf-8")
                if item.get("type") in ("done", "error"):
                    break
            await task
        except asyncio.CancelledError:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            raise
        finally:
            logger.info("POST /analyze/stream завершён: %s", fname)

    return StreamingResponse(event_generator(), media_type="application/x-ndjson")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)