import html
import json
import streamlit as st
import requests
import pandas as pd

st.set_page_config(
    page_title="Firewall Analyzer",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
<style>
    .block-container {
        max-width: 100% !important;
        width: 100% !important;
        padding-top: 0.75rem !important;
        padding-bottom: 1rem !important;
        padding-left: 1.25rem !important;
        padding-right: 1.25rem !important;
    }
    div[data-testid="stAppViewContainer"],
    div[data-testid="stAppViewContainer"] > section.main {
        min-height: 100vh;
    }
    .main > div {
        max-width: 100%;
    }
    div.analysis-log-box {
        background: linear-gradient(180deg, #1a1d23 0%, #14161c 100%);
        color: #e6e9ef;
        font-family: "JetBrains Mono", "Cascadia Code", Consolas, ui-monospace, monospace;
        font-size: 0.88rem;
        padding: 1rem 1.25rem;
        border-radius: 10px;
        border: 1px solid #2d3340;
        box-shadow: inset 0 1px 0 rgba(255,255,255,0.04);
        max-height: min(320px, 40vh);
        overflow-y: auto;
        line-height: 1.6;
        margin-bottom: 1.25rem;
    }
    div.analysis-log-box p.log-line {
        margin: 0;
        padding: 0.2rem 0;
        border-bottom: 1px solid rgba(255,255,255,0.04);
    }
    div.analysis-log-box p.log-line:last-child {
        border-bottom: none;
    }
</style>
""",
    unsafe_allow_html=True,
)


def _log_box_html(entries: list, hint: str = "Подключение к серверу…") -> str:
    if not entries:
        inner = f'<p class="log-line">{html.escape(hint)}</p>'
    else:
        inner = "".join(
            f'<p class="log-line">{html.escape(str(line))}</p>' for line in entries
        )
    return f'<div class="analysis-log-box" aria-label="Ход анализа">{inner}</div>'


st.title("🛡️ Firewall Analyzer Unified")

st.write("Загрузите файл с правилами фаервола для анализа.")

uploaded_file = st.file_uploader("Выберите файл", type=["txt", "conf", "csv"])

if uploaded_file is not None:
    if st.button("Запустить анализ"):
        st.subheader("Ход анализа")
        log_ph = st.empty()
        log_ph.markdown(_log_box_html([]), unsafe_allow_html=True)
        files = {
            "file": (
                uploaded_file.name or "rules.txt",
                uploaded_file.getvalue(),
                "text/csv" if (uploaded_file.name or "").lower().endswith(".csv") else "text/plain",
            )
        }
        try:
            with requests.post(
                "http://localhost:8000/analyze/stream",
                files=files,
                stream=True,
                timeout=300,
            ) as response:
                if response.status_code != 200:
                    st.error(f"Ошибка сервера: HTTP {response.status_code} - {response.text}")
                    st.stop()
                buf = ""
                log_lines: list = []
                data = None
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        buf += chunk.decode("utf-8", errors="replace")
                    while "\n" in buf:
                        line, buf = buf.split("\n", 1)
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        et = ev.get("type")
                        if et == "log":
                            log_lines.append(ev.get("message", ""))
                            log_ph.markdown(_log_box_html(log_lines), unsafe_allow_html=True)
                        elif et == "error":
                            st.error(ev.get("message", "Ошибка анализа"))
                            st.stop()
                        elif et == "done":
                            data = ev.get("result")
                tail = buf.strip()
                if tail and data is None:
                    try:
                        ev = json.loads(tail)
                        if ev.get("type") == "done":
                            data = ev.get("result")
                        elif ev.get("type") == "error":
                            st.error(ev.get("message", "Ошибка анализа"))
                            st.stop()
                    except json.JSONDecodeError:
                        pass
                if data is None:
                    st.error("Сервер закрыл поток без итогового результата.")
                    st.stop()

            st.success("Анализ завершён!")
            server_log = data.get("analysis_log") or []
            if server_log:
                log_ph.markdown(_log_box_html(server_log), unsafe_allow_html=True)

            meta = data.get("meta", {}) or {}
            sp_prog = meta.get("skipped_from_line_programmatic")
            sp_ai = meta.get("skipped_from_line_ai")
            if sp_prog is not None:
                st.warning(
                    f"Лимит: программный анализ обрабатывал не все правила. Пропуск со строки {sp_prog}."
                )
            if sp_ai is not None:
                st.warning(
                    f"Лимит: AI анализ обрабатывал не все правила. Пропуск со строки {sp_ai}."
                )

            st.subheader("🤖 Программный анализ")
            prog = data.get("programmatic", {})
            breakdown = prog.get("score_breakdown") or {}
            if breakdown:
                st.caption(
                    "Score вычисляется по формуле: "
                    + str(breakdown.get("score_formula", "")).replace("\\n", " ")
                    + f" (rules_with_anomalies={breakdown.get('rules_with_anomalies')}, "
                    + f"issues_count={breakdown.get('issues_count')}, "
                    + f"penalty={breakdown.get('penalty')})."
                )
            else:
                st.caption(
                    "Score программного анализа — число 0..100 (ниже = больше проблем)."
                )
            st.metric("Score", prog.get("score", 0))
            prog_details = prog.get("issues_detailed", [])
            if prog_details:
                df = pd.DataFrame(prog_details)
                if "rule_number" in df.columns:
                    df = df.sort_values("rule_number")
                if "source" in df.columns:
                    df = df.drop(columns=["source"])
                df = df.rename(
                    columns={
                        "rule_number": "Номер правила",
                        "rule_text": "Правило",
                        "anomaly": "Аномалия",
                        "conflict_with_rule_number": "Конфликт с правилом",
                        "conflict_with_rule_text": "Правило конфликта",
                    }
                )
                st.dataframe(df, use_container_width=True, hide_index=True)
            else:
                st.info("Аномалий не обнаружено")
            if prog.get("error"):
                st.error(prog.get("error"))

            st.subheader("🧠 ИИ Анализ")
            ai = data.get("ai", {})
            if ai.get("error"):
                st.caption("Score ИИ отсутствует из-за ошибки (поставлено 0).")
            else:
                ai_bd = ai.get("score_breakdown") or {}
                if ai_bd:
                    st.caption(
                        "Score ИИ считается на сервере по числу находок (не из ответа модели): "
                        + str(ai_bd.get("score_formula", "")).replace("\\n", " ")
                        + f" (issues_count={ai_bd.get('issues_count')}, "
                        + f"rules_with_anomalies={ai_bd.get('rules_with_anomalies')}, "
                        + f"penalty={ai_bd.get('penalty')})."
                    )
                else:
                    st.caption(
                        "Score ИИ — 0..100: чем выше, тем больше обнаружено аномалий в ответе модели."
                    )
            st.metric("Score", ai.get("score", 0))
            ai_details = ai.get("issues_detailed", [])
            if ai_details:
                df = pd.DataFrame(ai_details)
                if "rule_number" in df.columns:
                    df = df.sort_values("rule_number")
                if "source" in df.columns:
                    df = df.drop(columns=["source"])
                if "conflict_with_rule_number" not in df.columns:
                    df["conflict_with_rule_number"] = ""
                if "conflict_with_rule_text" not in df.columns:
                    df["conflict_with_rule_text"] = ""
                df = df.rename(
                    columns={
                        "rule_number": "Номер правила",
                        "rule_text": "Правило",
                        "anomaly": "Аномалия",
                        "conflict_with_rule_number": "Конфликт с правилом",
                        "conflict_with_rule_text": "Правило конфликта",
                    }
                )
                df = df[
                    [
                        "Номер правила",
                        "Правило",
                        "Аномалия",
                        "Конфликт с правилом",
                        "Правило конфликта",
                    ]
                ]
                st.dataframe(df, use_container_width=True, hide_index=True)
            elif ai.get("issues"):
                st.write(ai.get("issues"))
            else:
                st.info("Аномалий не обнаружено")
            if ai.get("error"):
                st.warning(f"AI анализ недоступен: {ai.get('error')}")

            st.subheader("⚖️ Сравнение")
            comparison = data.get("comparison", {}) or {}

            st.caption(
                "Примечание: оба анализа используют один и тот же набор правил (с тем же лимитом). "
                "Для AI правила передаются в текстовом виде формата `Rule N: ...`."
            )

            only_prog = comparison.get("only_programmatic") or []
            only_ai = comparison.get("only_ai") or []
            disagree = comparison.get("disagree") or []

            exp = data.get("comparison_explanation") or {}
            explanation_by_rule = {}
            for it in exp.get("by_rule") or []:
                rn = it.get("rule_number")
                if rn is None:
                    continue
                try:
                    explanation_by_rule[int(rn)] = it.get("likely_reason") or ""
                except Exception:
                    continue

            by_rule_map = {}

            def ensure(rn):
                if rn not in by_rule_map:
                    by_rule_map[rn] = {"prog": [], "ai": []}

            for it in only_prog:
                rn = it.get("rule_number")
                if rn is None:
                    continue
                rn = int(rn)
                ensure(rn)
                by_rule_map[rn]["prog"] = it.get("programmatic_anomalies") or []

            for it in only_ai:
                rn = it.get("rule_number")
                if rn is None:
                    continue
                rn = int(rn)
                ensure(rn)
                by_rule_map[rn]["ai"] = it.get("ai_anomalies") or []

            for it in disagree:
                rn = it.get("rule_number")
                if rn is None:
                    continue
                rn = int(rn)
                ensure(rn)
                by_rule_map[rn]["prog"] = it.get("programmatic_anomalies") or []
                by_rule_map[rn]["ai"] = it.get("ai_anomalies") or []

            rows = []
            for rn in sorted(by_rule_map.keys()):
                prog_list = by_rule_map[rn].get("prog") or []
                ai_list = by_rule_map[rn].get("ai") or []
                prog_str = ", ".join(prog_list) if prog_list else "Нормальное правило"
                ai_str = ", ".join(ai_list) if ai_list else "Нормальное правило"
                expl = (explanation_by_rule.get(rn) or "").strip()
                if not expl:
                    # Если нет объяснения для конкретного правила, используем общее объяснение
                    general_exp = (exp.get("explanation") or "").strip()
                    if general_exp:
                        # Берем первые 200 символов общего объяснения
                        expl = general_exp[:200] + "..." if len(general_exp) > 200 else general_exp
                    elif prog_list and not ai_list:
                        expl = (
                            "ИИ не нашёл подтверждения этим аномалиям; "
                            f"возможна разница из-за парсинга/интерпретации. "
                            f"Programmatic: {prog_str}"
                        )
                    elif ai_list and not prog_list:
                        expl = (
                            "ИИ нашёл аномалии, но programmatic их не обнаружил; "
                            "возможна разница из-за эвристик/ограничений формата правил. "
                            f"AI: {ai_str}"
                        )
                    else:
                        expl = "Нет объяснения для этого правила."
                rows.append(
                    {
                        "Номер правила": rn,
                        "Аномалии программного анализа": prog_str,
                        "Аномалии ИИ анализа": ai_str,
                        "Объяснение ИИ": expl,
                    }
                )

            if rows:
                df = pd.DataFrame(rows)
                # Высота по числу строк, без лишнего пустого места под таблицей
                _cmp_h = int(44 + min(len(rows), 40) * 36)
                st.dataframe(
                    df,
                    use_container_width=True,
                    hide_index=True,
                    height=max(72, min(_cmp_h, 900)),
                )

            general = exp.get("general_reasons") or []
            full_explanation = exp.get("explanation", "").strip()
            
            if (general or full_explanation) and not exp.get("error"):
                with st.expander("Общие причины расхождений (ИИ)"):
                    if full_explanation:
                        st.markdown("**Полное объяснение:**")
                        st.markdown(f"```\n{full_explanation[:2000]}\n```")
                    if general:
                        st.markdown("**Топ причин:**")
                        for r in general[:10]:
                            st.write(f"- {r}")

        except requests.Timeout:
            st.error(
                "Сервер отвечает слишком долго (таймаут 5 мин). "
                "Откройте терминал с uvicorn: там должны появиться строки «POST /analyze начало» и «Старт программного анализа». "
                "Если их нет — запрос не доходит до backend (порт/URL)."
            )
        except Exception as e:
            st.error(f"Ошибка подключения к серверу: {e}")
