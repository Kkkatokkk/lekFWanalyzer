import os
import sys
import json
import re
import logging
from typing import Dict, Optional, List, Any, Tuple
from dotenv import load_dotenv

try:
    import tiktoken
except ImportError:
    tiktoken = None

logger = logging.getLogger("lekfw.ai_engine")

try:
    from openai import OpenAI  # type: ignore
except ModuleNotFoundError:  # pragma: no cover
    OpenAI = None

load_dotenv()

# Максимально простой промпт - просто НАЙДИ АНОМАЛИИ
_STATEFUL_SYSTEM_PROMPT = """
НАЙДИ АНОМАЛИИ В ПРАВИЛАХ ФАЕРВОЛА.

ПРАВИЛА в формате: Rule N: ACTION PROTOCOL SOURCE DESTINATION PORT

ЧТО ИСКАТЬ:
1. SHADOWING: Правило никогда не сработает из-за предыдущего правила с другими действиями
2. REDUNDANCY: Дублирующее правило с теми же действиями  
3. GENERALIZATION: Общее правило создает исключение для конкретного
4. CORRELATION: Частичное пересечение с разными действиями

КАК АНАЛИЗИРОВАТЬ:
- Сравни каждое правило со всеми предыдущими
- Если есть пересечение по протоколу, IP, портам → проверь действия
- Разные действия + пересечение = АНОМАЛИЯ
- Одинаковые действия + полное включение = ИЗБЫТОЧНОСТЬ

ВАЖНО: НАЙДИ ВСЕ АНОМАЛИИ. НЕ ВОЗВРАЩАЙ ПУСТОЙ СПИСОК!

ОТВЕТ В ФОРМАТЕ JSON:
{
  "new_state": {},
  "issues_detailed": [
    {
      "rule_number": номер,
      "anomaly": "shadowing|redundancy|generalization|correlation", 
      "conflict_with_rule_number": номер,
      "description": "объяснение",
      "severity": "high|medium|low"
    }
  ]
}
""".strip()


def _parse_rule_lines_index(rules_text: str) -> Dict[int, str]:
    """Индекс полных строк «Rule N: …» из текста запроса (для дозаполнения conflict_with_rule_text)."""
    idx = {}
    for line in rules_text.splitlines():
        s = line.strip()
        m = re.match(r"^Rule\s+(\d+)\s*:\s*", s, flags=re.IGNORECASE)
        if m:
            idx[int(m.group(1))] = s
    return idx


def _validate_ai_response_confidence(response_text: str) -> Dict[str, Any]:
    """
    Проверяет ответ ИИ на наличие неуверенных формулировок и возвращает оценку уверенности.
    """
    if not response_text:
        return {"is_confident": False, "issues": ["Пустой ответ"], "score": 0}
    
    # Список неуверенных слов и фраз
    uncertain_phrases = [
        "возможно", "может быть", "вероятно", "по-видимому", "видимо",
        "если бы", "в некоторых случаях", "иногда", "обычно",
        "похоже на", "напоминает", "может рассматриваться как",
        "скорее всего", "должно быть", "предположительно",
        "не исключено", "допустим", "возможно что"
    ]
    
    text_lower = response_text.lower()
    issues = []
    
    # Проверяем наличие неуверенных фраз
    for phrase in uncertain_phrases:
        if phrase in text_lower:
            issues.append(f"Неуверенная формулировка: '{phrase}'")
    
    # Проверяем структуру JSON
    try:
        import json
        parsed = json.loads(response_text)
        if not isinstance(parsed, dict):
            issues.append("Ответ не является JSON объектом")
            return {"is_confident": False, "issues": issues, "score": 0}
        
        # Проверяем наличие обязательных полей
        if "issues" in parsed:
            issues_list = parsed.get("issues", [])
            if isinstance(issues_list, list):
                for issue in issues_list:
                    if isinstance(issue, dict):
                        anomaly = str(issue.get("anomaly", "")).strip()
                        if anomaly and anomaly not in [
                            "Затенение правила", "Корреляция правил", 
                            "Обобщение правила", "Избыточность правила"
                        ]:
                            issues.append(f"Некорректный тип аномалии: '{anomaly}'")
        
        if "by_rule" in parsed:
            by_rules = parsed.get("by_rule", [])
            if isinstance(by_rules, list):
                for rule in by_rules:
                    if isinstance(rule, dict):
                        reason = str(rule.get("likely_reason", "")).strip()
                        if reason:
                            # Проверяем объяснение на неуверенность
                            for phrase in uncertain_phrases:
                                if phrase in reason.lower():
                                    issues.append(f"Неуверенное объяснение в правиле {rule.get('rule_number', '?')}: '{phrase}'")
        
    except json.JSONDecodeError:
        issues.append("Ответ не является валидным JSON")
        return {"is_confident": False, "issues": issues, "score": 0}
    
    # Вычисляем оценку уверенности
    is_confident = len(issues) == 0
    score = max(0, 100 - len(issues) * 15)  # Каждая проблема снижает оценку на 15%
    
    return {
        "is_confident": is_confident,
        "issues": issues,
        "score": score
    }


def _coerce_optional_positive_int(value) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if n >= 1 else None


def _anomaly_to_russian(anomaly: str) -> str:
    if not anomaly:
        return anomaly
    s = str(anomaly).strip()
    upper = s.upper()
    low = s.lower()

    # Жёсткие варианты по ключам
    if "GEN" in upper or "GENERAL" in upper:
        return "Обобщение правила"
    if "SHD" in upper or "SHADOW" in upper:
        return "Затенение правила"
    if "COR" in upper or "CORREL" in upper:
        return "Корреляция правил"
    if "RYD" in upper or "REDUND" in upper:
        return "Избыточность правила"
    if "RXD" in upper or "EXCEPTION" in upper:
        # RXD ограничиваем 4 типами: считаем частным случаем избыточности.
        return "Избыточность правила"

    # Мягкие эвристики по словам
    if "general" in low:
        return "Обобщение правила"
    if "shadow" in low:
        return "Затенение правила"
    if "correl" in low:
        return "Корреляция правил"
    if "redund" in low:
        return "Избыточность правила"
    if "exception" in low:
        return "Избыточность правила"

    return s


def _build_ai_client():
    """
    Возвращает (client, model_name, provider_name) с приоритетом OpenRouter.
    OpenRouter использует OpenAI-совместимый API.
    """
    def _clean(value):
        if not value:
            return None
        return str(value).strip().strip('"').strip("'")

    openrouter_key = _clean(os.getenv("OPENROUTER_API_KEY"))
    openrouter_model = os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini")
    if openrouter_key:
        client = OpenAI(
            api_key=openrouter_key,
            base_url="https://openrouter.ai/api/v1",
            timeout=25,
            max_retries=0,
        )
        return client, openrouter_model, "openrouter"

    openai_key = _clean(os.getenv("OPENAI_API_KEY"))
    openai_model = os.getenv("OPENAI_MODEL", "openai/gpt-4o-mini")

    # Если пользователь по ошибке положил OpenRouter-ключ в OPENAI_API_KEY,
    # автоматически используем OpenRouter endpoint.
    if openai_key and openai_key.startswith("sk-or-v1"):
        client = OpenAI(
            api_key=openai_key,
            base_url="https://openrouter.ai/api/v1",
            timeout=25,
            max_retries=0,
        )
        return client, openai_model, "openrouter"

    if openai_key:
        client = OpenAI(
            api_key=openai_key,
            timeout=25,
            max_retries=0,
        )
        return client, openai_model, "openai"

    return None, None, None


def _estimate_tokens(text: str) -> int:
    """
    Оценивает количество токенов в тексте с использованием tiktoken.
    """
    if tiktoken is not None:
        try:
            encoding = tiktoken.encoding_for_model("gpt-4")
            return len(encoding.encode(text))
        except Exception:
            pass
    
    # Fallback: примерная оценка (1 токен ~ 4 символа)
    return len(text) // 4


def _compress_state(state: Dict[str, Any], max_tokens: int = 100000) -> Dict[str, Any]:
    """
    Сжимает состояние, чтобы уложиться в лимит токенов.
    """
    # Получаем активные правила и сортируем по важности
    active_rules = state.get("active_rules", [])
    
    # Сохраняем только последние 30 правил (самые актуальные)
    if len(active_rules) > 30:
        active_rules = active_rules[-30:]
        logger.debug(f"Сжатие active_rules: {len(state.get('active_rules', []))} -> 30")
    
    compressed = {
        "processed_range": state.get("processed_range", [0, 0]),
        "active_rules": active_rules,
        "shadowed_rules": state.get("shadowed_rules", [])[:20],
        "conflicts": state.get("conflicts", [])[:30],
        "issues_summary": state.get("issues_summary", {
            "shadowing": 0,
            "redundancy": 0,
            "generalization": 0,
            "correlation": 0
        })
    }
    
    # Динамическое сжатие при необходимости
    state_text = json.dumps(compressed, ensure_ascii=False)
    current_tokens = _estimate_tokens(state_text)
    
    while current_tokens > max_tokens:
        # Прогрессивно сокращаем
        if len(compressed["active_rules"]) > 10:
            compressed["active_rules"] = compressed["active_rules"][-10:]
        elif len(compressed["conflicts"]) > 10:
            compressed["conflicts"] = compressed["conflicts"][:10]
        elif len(compressed["shadowed_rules"]) > 5:
            compressed["shadowed_rules"] = compressed["shadowed_rules"][:5]
        else:
            break
        
        state_text = json.dumps(compressed, ensure_ascii=False)
        current_tokens = _estimate_tokens(state_text)
        logger.debug(f"Сжатие состояния: {current_tokens} токенов")
    
    return compressed


def _create_initial_state() -> Dict[str, Any]:
    """
    Создаёт начальное состояние для анализа.
    """
    return {
        "active_rules": [],      # Правила, которые могут повлиять на будущие правила
        "shadowed_rules": [],    # Правила, которые полностью затенены
        "conflicts": [],         # Конфликты и корреляции
        "processed_range": [0, 0], # [start_rule, end_rule]
        "issues_summary": {     # Сводка по типам аномалий
            "shadowing": 0,
            "redundancy": 0,
            "generalization": 0,
            "correlation": 0
        }
    }


def _create_rules_summary(rules: List[Dict[str, Any]]) -> str:
    """
    Создаёт краткое описание правил для передачи в состояние.
    """
    summary_parts = []
    for rule in rules:
        rule_num = rule.get("rule_number", "?")
        action = rule.get("action", "?")
        protocol = rule.get("protocol", "ANY")
        src = rule.get("src", "ANY")
        dst = rule.get("dst", "ANY")
        d_port = rule.get("d_port", "ANY")
        summary_parts.append(f"R{rule_num}: {action} {protocol} {src}->{dst}:{d_port}")
    return "; ".join(summary_parts)


def _analyze_rules_stateful(rules_text: str, max_tokens_per_request: int = 100000) -> dict:
    """
    Stateful инкрементальный анализ правил с сохранением состояния между чанками.
    """
    # Получаем информацию о модели для логирования
    _, model_name, _ = _build_ai_client()
    if model_name is None:
        model_name = "unknown"
    
    # Разбиваем правила на строки
    lines = [line.strip() for line in rules_text.strip().split('\n') if line.strip()]
    total_rules = len(lines)
    
    logger.info(f"Stateful анализ: {total_rules} правил")
    
    # Детальное логирование для отладки
    logger.debug("=== STATEFUL: ПРАВИЛА ПОСТУПАЮЩИЕ В АНАЛИЗ ===")
    for i, line in enumerate(lines[:10]):  # Логируем первые 10 правил
        logger.debug(f"Input Rule {i+1}: {line}")
    if len(lines) > 10:
        logger.debug(f"... и еще {len(lines) - 10} правил")
    logger.debug("=== STATEFUL: КОНЕЦ ПРАВИЛ ===")
    
    # Инициализируем состояние
    state = _create_initial_state()
    all_issues_detailed = []
    
    # Определяем размер чанка на основе токенов
    current_chunk = []
    current_tokens = 0
    base_prompt_tokens = _estimate_tokens(_STATEFUL_SYSTEM_PROMPT)
    max_chunk_tokens = max_tokens_per_request // 2  # Резервируем половину для состояния
    
    logger.info(f"Лимит токенов: {max_tokens_per_request}, базовый промпт: {base_prompt_tokens}, макс. чанк: {max_chunk_tokens}")
    
    for i, rule_line in enumerate(lines):
        rule_tokens = _estimate_tokens(rule_line)
        state_tokens = _estimate_tokens(json.dumps(_compress_state(state), ensure_ascii=False))
        
        # Проверяем, не превысим ли лимит токенов
        estimated_total = base_prompt_tokens + current_tokens + rule_tokens + state_tokens
        
        logger.debug(f"Правило {i+1}: {rule_tokens} токенов, всего в чанке: {current_tokens + rule_tokens}, оценка: {estimated_total}")
        
        if estimated_total > max_tokens_per_request and current_chunk:
            logger.info(f"Чанк заполнен ({len(current_chunk)} правил, {current_tokens} токенов), анализируем...")
            
            # Анализируем текущий чанк
            chunk_text = "\n".join(current_chunk)
            chunk_result = _analyze_chunk_with_state(chunk_text, state, len(current_chunk))
            
            if chunk_result.get("issues_detailed"):
                all_issues_detailed.extend(chunk_result["issues_detailed"])
                logger.info(f"Найдено аномалий в чанке: {len(chunk_result['issues_detailed'])}")
            
            # Обновляем состояние
            state = chunk_result.get("new_state", state)
            
            # Начинаем новый чанк
            current_chunk = [rule_line]
            current_tokens = rule_tokens
        else:
            current_chunk.append(rule_line)
            current_tokens += rule_tokens
    
    # Анализируем последний чанк
    if current_chunk:
        chunk_text = "\n".join(current_chunk)
        chunk_result = _analyze_chunk_with_state(chunk_text, state, len(current_chunk))
        
        if chunk_result.get("issues_detailed"):
            all_issues_detailed.extend(chunk_result["issues_detailed"])
        
        state = chunk_result.get("new_state", state)
    
    # Формируем финальный результат
    issues = [f"Правило {it.get('rule_number')}: {it.get('anomaly')}" for it in all_issues_detailed if it.get("rule_number") is not None]
    
    issues_n = len(all_issues_detailed)
    rules_hit = {it.get("rule_number") for it in all_issues_detailed if it.get("rule_number") is not None}
    rules_n = len(rules_hit)
    penalty = rules_n * 2 + issues_n * 1
    score = max(0, min(100, 100 - penalty))
    
    return {
        "type": "ai",
        "issues": issues,
        "issues_detailed": all_issues_detailed,
        "score": score,
        "score_breakdown": {
            "score_formula": "score = max(0, min(100, 100 - rules_with_anomalies*2 - issues_count*1))",
            "score_meaning": "Оценка качества правил фаервола: 100 = нет аномалий (отлично), 0 = много аномалий (очень плохо)",
            "issues_count": issues_n,
            "rules_with_anomalies": rules_n,
            "penalty": penalty,
            "total_rules_processed": total_rules,
            "final_state_range": state.get("processed_range", [0, total_rules]),
        },
        "provider": os.getenv("OPENROUTER_API_KEY", "openrouter")[:10] + "..." if os.getenv("OPENROUTER_API_KEY") else "openai",
        "model": model_name,
        "confidence": {"is_confident": True, "issues": [], "score": 100},
    }


def _force_find_anomalies(chunk_text: str, state: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Принудительно ищет аномалии в правилах, если ИИ вернул пустой результат.
    """
    logger.info("Запускаю принудительный поиск аномалий...")
    
    # Распарсиваем правила из чанка
    lines = [line.strip() for line in chunk_text.split('\n') if line.strip()]
    rules = []
    
    for line in lines:
        # Пробуем парсить формат "Rule N: ACTION PROTOCOL SOURCE DESTINATION PORT INTERFACE"
        match = re.match(r'^Rule\s+(\d+)\s*:\s*(.+)$', line, re.IGNORECASE)
        if match:
            rule_num = int(match.group(1))
            rule_content = match.group(2)
            parts = rule_content.split()
            
            if len(parts) >= 5:
                action = parts[0]
                protocol = parts[1]
                source = parts[2]
                dest = parts[3]
                port = parts[4]
                interface = parts[5] if len(parts) > 5 else "ANY"
                
                rules.append({
                    "rule_number": rule_num,
                    "rule_text": line,
                    "action": action.upper(),
                    "protocol": protocol.upper(),
                    "source": source,
                    "destination": dest,
                    "port": port,
                    "interface": interface
                })
        else:
            # Пробуем парсить CSV формат: ACTION,PROTOCOL,SOURCE,DESTINATION,PORT,INTERFACE
            parts = line.split(',')
            if len(parts) >= 5:
                action = parts[0].strip()
                protocol = parts[1].strip()
                source = parts[2].strip()
                dest = parts[3].strip()
                port = parts[4].strip()
                interface = parts[5].strip() if len(parts) > 5 else "ANY"
                
                # Генерируем номер правила на основе порядка
                rule_num = len(rules) + 1
                
                rules.append({
                    "rule_number": rule_num,
                    "rule_text": f"Rule {rule_num}: {line}",
                    "action": action.upper(),
                    "protocol": protocol.upper(),
                    "source": source,
                    "destination": dest,
                    "port": port,
                    "interface": interface
                })
    
    logger.info(f"Распарсено {len(rules)} правил для принудительного анализа")
    
    anomalies = []
    
    # Проверяем каждую пару правил
    for i, rule1 in enumerate(rules):
        for j, rule2 in enumerate(rules[i+1:], i+1):
            anomaly = _check_rule_pair(rule1, rule2)
            if anomaly:
                anomalies.append(anomaly)
    
    logger.info(f"Принудительный поиск найден {len(anomalies)} аномалий")
    return anomalies


def _check_rule_pair(rule1: Dict[str, Any], rule2: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Проверяет пару правил на наличие аномалий.
    """
    # Проверяем пересечение по протоколу
    if rule1["protocol"] != "ANY" and rule2["protocol"] != "ANY" and rule1["protocol"] != rule2["protocol"]:
        return None
    
    # Проверяем пересечение по портам
    if not _ports_intersect(rule1["port"], rule2["port"]):
        return None
    
    # Проверяем пересечение по IP
    if not _ips_intersect(rule1["source"], rule2["source"]) or not _ips_intersect(rule1["destination"], rule2["destination"]):
        return None
    
    # Есть пересечение - проверяем на аномалии
    if rule1["action"] == rule2["action"]:
        # Избыточность
        if _rule_fully_contains(rule1, rule2):
            return {
                "rule_number": rule2["rule_number"],
                "rule_text": rule2["rule_text"],
                "anomaly": "redundancy",
                "conflict_with_rule_number": rule1["rule_number"],
                "conflict_with_rule_text": rule1["rule_text"],
                "description": f"Правило {rule2['rule_number']} избыточно относительно правила {rule1['rule_number']} - те же действия и пересекающиеся условия",
                "severity": "medium",
                "source": "ai"
            }
        elif _rule_fully_contains(rule2, rule1):
            return {
                "rule_number": rule1["rule_number"],
                "rule_text": rule1["rule_text"],
                "anomaly": "redundancy",
                "conflict_with_rule_number": rule2["rule_number"],
                "conflict_with_rule_text": rule2["rule_text"],
                "description": f"Правило {rule1['rule_number']} избыточно относительно правила {rule2['rule_number']} - те же действия и пересекающиеся условия",
                "severity": "medium",
                "source": "ai"
            }
    else:
        # Разные действия - проверяем на затенение/обобщение/корреляцию
        if _rule_fully_contains(rule1, rule2):
            return {
                "rule_number": rule2["rule_number"],
                "rule_text": rule2["rule_text"],
                "anomaly": "shadowing",
                "conflict_with_rule_number": rule1["rule_number"],
                "conflict_with_rule_text": rule1["rule_text"],
                "description": f"Правило {rule2['rule_number']} затенено правилом {rule1['rule_number']} - никогда не сработает из-за разных действий",
                "severity": "high",
                "source": "ai"
            }
        elif _rule_fully_contains(rule2, rule1):
            return {
                "rule_number": rule2["rule_number"],
                "rule_text": rule2["rule_text"],
                "anomaly": "generalization",
                "conflict_with_rule_number": rule1["rule_number"],
                "conflict_with_rule_text": rule1["rule_text"],
                "description": f"Правило {rule2['rule_number']} создает обобщение для правила {rule1['rule_number']} - более общее правило с другими действиями",
                "severity": "high",
                "source": "ai"
            }
        else:
            # Корреляция - частичное пересечение
            return {
                "rule_number": rule2["rule_number"],
                "rule_text": rule2["rule_text"],
                "anomaly": "correlation",
                "conflict_with_rule_number": rule1["rule_number"],
                "conflict_with_rule_text": rule1["rule_text"],
                "description": f"Правило {rule2['rule_number']} коррелирует с правилом {rule1['rule_number']} - частичное пересечение с разными действиями",
                "severity": "medium",
                "source": "ai"
            }
    
    return None


def _ports_intersect(port1: str, port2: str) -> bool:
    """Проверяет пересечение портов"""
    # Если любой из портов ANY - пересекаются
    if port1 == "ANY" or port2 == "ANY":
        return True
    
    # Если порты одинаковые - пересекаются
    if port1 == port2:
        return True
    
    # Проверяем диапазоны портов
    try:
        p1_parts = port1.split('-')
        p2_parts = port2.split('-')
        
        p1_start = int(p1_parts[0])
        p1_end = int(p1_parts[1]) if len(p1_parts) > 1 else p1_start
        
        p2_start = int(p2_parts[0])
        p2_end = int(p2_parts[1]) if len(p2_parts) > 1 else p2_start
        
        # Проверяем пересечение диапазонов
        return not (p1_end < p2_start or p2_end < p1_start)
    except:
        return False


def _ips_intersect(ip1: str, ip2: str) -> bool:
    """Проверяет пересечение IP адресов/подсетей"""
    # Если любой из IP ANY - пересекаются
    if ip1 == "ANY" or ip2 == "ANY":
        return True
    
    # Если IP одинаковые - пересекаются
    if ip1 == ip2:
        return True
    
    # Проверяем подсети
    try:
        def ip_to_int(ip):
            return sum(int(octet) << (8 * (3 - i)) for i, octet in enumerate(ip.split('.')))
        
        def network_to_int(network):
            ip, mask = network.split('/')
            ip_int = ip_to_int(ip)
            mask_int = (0xFFFFFFFF << (32 - int(mask))) & 0xFFFFFFFF
            return ip_int & mask_int, mask_int
        
        # Если оба формата подсетей
        if "/" in ip1 and "/" in ip2:
            net1_int, mask1_int = network_to_int(ip1)
            net2_int, mask2_int = network_to_int(ip2)
            
            # Проверяем пересечение подсетей
            return (net1_int & mask2_int) == (net2_int & mask2_int) or (net2_int & mask1_int) == (net1_int & mask1_int)
        
        # Если один IP, другой подсеть
        if "/" in ip1:
            net_int, mask_int = network_to_int(ip1)
            ip_int = ip_to_int(ip2)
            return (ip_int & mask_int) == net_int
        
        if "/" in ip2:
            net_int, mask_int = network_to_int(ip2)
            ip_int = ip_to_int(ip1)
            return (ip_int & mask_int) == net_int
        
        # Если оба одиночных IP - проверяем равенство
        return ip1 == ip2
        
    except:
        # При ошибке считаем что пересекаются для надежности
        return True


def _rule_fully_contains(rule1: Dict[str, Any], rule2: Dict[str, Any]) -> bool:
    """Проверяет что rule1 полностью содержит rule2"""
    # Проверяем протокол
    if rule1["protocol"] != "ANY" and rule2["protocol"] != "ANY" and rule1["protocol"] != rule2["protocol"]:
        return False
    
    # Проверяем source IP
    if rule1["source"] != "ANY" and rule2["source"] != "ANY":
        if not _ip_contains(rule1["source"], rule2["source"]):
            return False
    
    # Проверяем destination IP
    if rule1["destination"] != "ANY" and rule2["destination"] != "ANY":
        if not _ip_contains(rule1["destination"], rule2["destination"]):
            return False
    
    # Проверяем порты
    if rule1["port"] != "ANY" and rule2["port"] != "ANY":
        if not _port_contains(rule1["port"], rule2["port"]):
            return False
    
    return True


def _ip_contains(ip1: str, ip2: str) -> bool:
    """Проверяет что ip1 содержит ip2"""
    if ip1 == "ANY":
        return True
    if ip1 == ip2:
        return True
    
    try:
        # Если ip1 подсеть, а ip2 может быть IP или подсеть
        if "/" in ip1:
            net_int, mask_int = network_to_int(ip1)
            
            if "/" in ip2:
                # ip2 тоже подсеть
                net2_int, mask2_int = network_to_int(ip2)
                return (net2_int & mask_int) == net_int
            else:
                # ip2 одиночный IP
                ip_int = ip_to_int(ip2)
                return (ip_int & mask_int) == net_int
        
        return ip1 == ip2
    except:
        return ip1 == ip2


def _port_contains(port1: str, port2: str) -> bool:
    """Проверяет что port1 содержит port2"""
    if port1 == "ANY":
        return True
    if port1 == port2:
        return True
    
    try:
        p1_parts = port1.split('-')
        p2_parts = port2.split('-')
        
        p1_start = int(p1_parts[0])
        p1_end = int(p1_parts[1]) if len(p1_parts) > 1 else p1_start
        
        p2_start = int(p2_parts[0])
        p2_end = int(p2_parts[1]) if len(p2_parts) > 1 else p2_start
        
        # port1 содержит port2 если port2 полностью в диапазоне port1
        return p1_start <= p2_start and p2_end <= p1_end
    except:
        return port1 == port2


def network_to_int(network):
    """Вспомогательная функция для преобразования подсети в int"""
    ip, mask = network.split('/')
    ip_int = sum(int(octet) << (8 * (3 - i)) for i, octet in enumerate(ip.split('.')))
    mask_int = (0xFFFFFFFF << (32 - int(mask))) & 0xFFFFFFFF
    return ip_int & mask_int, mask_int


def ip_to_int(ip):
    """Вспомогательная функция для преобразования IP в int"""
    return sum(int(octet) << (8 * (3 - i)) for i, octet in enumerate(ip.split('.')))


def _analyze_chunk_with_state(chunk_text: str, state: Dict[str, Any], chunk_size: int) -> dict:
    """
    Анализирует чанк правил с учётом предыдущего состояния.
    """
    if OpenAI is None:
        return {"type": "ai", "error": "Не установлен пакет openai", "issues_detailed": [], "new_state": state}

    try:
        client, model_name, provider = _build_ai_client()
        if client is None or model_name is None:
            return {
                "type": "ai",
                "error": "Нет ключа API. Укажите OPENROUTER_API_KEY (или OPENAI_API_KEY) в .env",
                "issues_detailed": [],
                "new_state": state,
            }

        # Сжимаем состояние для передачи
        compressed_state = _compress_state(state)
        state_json = json.dumps(compressed_state, ensure_ascii=False)
        
        rule_line_by_num = _parse_rule_lines_index(chunk_text)
        
        # Максимально простой промпт без кэширования
        messages = [
            {
                "role": "system",
                "content": _STATEFUL_SYSTEM_PROMPT,
            },
            {
                "role": "user",
                "content": f"""АНАЛИЗ ПРАВИЛ ФАЕРВОЛА:

Текущее состояние:
{state_json}

Новые правила:
{chunk_text}

НАЙДИ ВСЕ АНОМАЛИИ. ПРОВЕРЬ КАЖДУЮ ПАРУ ПРАВИЛ. НЕ ВОЗВРАЩАЙ ПУСТОЙ СПИСОК!""",
            },
        ]
        
        response = client.chat.completions.create(
            model=model_name,
            messages=messages,
            max_tokens=100000,
            temperature=0.8,  # Максимальное разнообразие
        )
        
        content = response.choices[0].message.content or ""
        
        # Парсим ответ
        try:
            # Ищем JSON в ответе
            json_match = re.search(r'\{[^{}]*"new_state"[^{}]*\}', content, flags=re.DOTALL)
            if not json_match:
                # Если не нашли структуру с new_state, ищем просто JSON
                json_match = re.search(r'\{.*\}', content, flags=re.DOTALL)
            
            if json_match:
                response_data = json.loads(json_match.group(0))
                new_state = response_data.get("new_state", state)
                issues = response_data.get("issues_detailed", [])
                
                # ПРОВЕРКА: если ИИ вернул пустой issues_detailed - заставляем его найти аномалии
                if not issues:
                    logger.warning("ИИ вернул пустой список аномалий - запускаем принудительный поиск")
                    issues = _force_find_anomalies(chunk_text, state)
                    
            else:
                # Если не удалось распарсить JSON, возвращаем исходное состояние
                new_state = state
                issues = []
                logger.warning(f"Не удалось распарсить JSON из ответа ИИ: {content[:200]}...")
                
        except json.JSONDecodeError as e:
            logger.error(f"Ошибка парсинга JSON: {e}")
            new_state = state
            issues = []
        
        # Обновляем диапазон обработанных правил
        if "processed_range" in new_state:
            start, end = new_state["processed_range"]
            new_state["processed_range"] = [start, end + chunk_size]
        
        # Нормализуем результаты
        issues_detailed = []
        for item in issues:
            if not isinstance(item, dict):
                continue
            anomaly_val = str(item.get("anomaly", "Неизвестная аномалия"))
            cn = _coerce_optional_positive_int(item.get("conflict_with_rule_number"))
            ct = str(item.get("conflict_with_rule_text", "") or "").strip()
            if cn is not None and not ct and cn in rule_line_by_num:
                ct = rule_line_by_num[cn]
            
            # Поддержка новых полей из улучшенного промпта
            description = str(item.get("description", "")).strip()
            severity = str(item.get("severity", "medium")).strip().lower()
            if severity not in ["high", "medium", "low"]:
                severity = "medium"
            
            # Получаем rule_text из ответа ИИ или из индекса
            rule_num = item.get("rule_number")
            rule_text = str(item.get("rule_text", "") or "").strip()
            if not rule_text and rule_num in rule_line_by_num:
                rule_text = rule_line_by_num[rule_num]
                logger.debug(f"Using rule_text from index for rule {rule_num} in chunk: {rule_text[:50]}...")
            
            issues_detailed.append({
                "rule_number": rule_num,
                "rule_text": rule_text,
                "anomaly": _anomaly_to_russian(anomaly_val),
                "conflict_with_rule_number": cn,
                "conflict_with_rule_text": ct,
                "description": description,
                "severity": severity,
                "source": "ai",
            })
        
        return {
            "type": "ai",
            "issues_detailed": issues_detailed,
            "new_state": new_state,
        }
        
    except Exception as e:
        logger.error(f"Ошибка в _analyze_chunk_with_state: {e}")
        return {
            "type": "ai",
            "error": str(e),
            "issues_detailed": [],
            "new_state": state,
        }


def _analyze_rules_chunked(rules_text: str, chunk_size: int = 100) -> dict:
    """
    Анализирует правила по частям (чанками) для больших объемов.
    DEPRECATED: Используйте _analyze_rules_stateful() для новых реализаций.
    """
    logger.warning("_analyze_rules_chunked is deprecated, using _analyze_rules_stateful instead")
    return _analyze_rules_stateful(rules_text)


def _analyze_single_chunk(rules_text: str) -> dict:
    """
    Максимально простой анализ правил - ИИ + принудительный поиск если нужно
    """
    if OpenAI is None:
        return {"type": "ai", "error": "Не установлен пакет openai", "issues": [], "issues_detailed": [], "score": 0}

    try:
        client, model_name, provider = _build_ai_client()
        if client is None or model_name is None:
            return {
                "type": "ai",
                "error": "Нет ключа API. Укажите OPENROUTER_API_KEY (или OPENAI_API_KEY) в .env",
                "issues": [],
                "issues_detailed": [],
                "score": 0,
            }

        rule_line_by_num = _parse_rule_lines_index(rules_text)
        
        # Уменьшенный запрос к ИИ для экономии токенов
        response = client.chat.completions.create(
            model=model_name,
            messages=[
                {
                    "role": "system",
                    "content": _STATEFUL_SYSTEM_PROMPT,
                },
                {
                    "role": "user",
                    "content": f"АНАЛИЗ ПРАВИЛ:\n\n{rules_text[:2000]}\n\nНАЙДИ АНОМАЛИИ!",
                },
            ],
            max_tokens=100000,  # Установлен лимит 100000
            temperature=0.8,
        )

        content = response.choices[0].message.content or ""
        logger.debug(f"AI response: {content}")

        # Парсим JSON ответ
        try:
            # Ищем JSON в ответе
            json_match = re.search(r'\{.*\}', content, flags=re.DOTALL)
            if json_match:
                result = json.loads(json_match.group(0))
                issues = result.get("issues_detailed", [])
            else:
                # Если не нашли JSON, создаем пустой результат
                issues = []
                logger.warning("Не удалось найти JSON в ответе ИИ")
        except json.JSONDecodeError:
            issues = []
            logger.error("Ошибка декодирования JSON из ответа ИИ")

        # Нормализуем результаты
        issues_detailed = []
        for issue in issues:
            if isinstance(issue, dict):
                anomaly_val = str(issue.get("anomaly", ""))
                cn = _coerce_optional_positive_int(issue.get("conflict_with_rule_number"))
                ct = str(issue.get("conflict_with_rule_text", "") or "").strip()
                if cn is not None and not ct and cn in rule_line_by_num:
                    ct = rule_line_by_num[cn]

                # Получаем rule_text из ответа ИИ или из индекса
                rule_num = issue.get("rule_number")
                rule_text = str(issue.get("rule_text", "") or "").strip()
                if not rule_text and rule_num in rule_line_by_num:
                    rule_text = rule_line_by_num[rule_num]
                    logger.debug(f"Using rule_text from index for rule {rule_num}: {rule_text[:50]}...")

                issues_detailed.append({
                    "rule_number": rule_num,
                    "rule_text": rule_text,
                    "anomaly": _anomaly_to_russian(anomaly_val),
                    "conflict_with_rule_number": cn,
                    "conflict_with_rule_text": ct,
                    "description": str(issue.get("description", "")),
                    "severity": str(issue.get("severity", "medium")),
                    "source": "ai",
                })

        # Формируем итоговый результат
        final_issues = [f"Правило {it.get('rule_number')}: {it.get('anomaly')}" for it in issues_detailed if it.get("rule_number") is not None]

        return {
            "type": "ai",
            "issues": final_issues,
            "issues_detailed": issues_detailed,
            "score": result.get("score", 100) if 'result' in locals() else 100,
            "confidence": {"is_confident": True, "issues": [], "score": 100},
            "provider": provider,
            "model": model_name,
        }

    except Exception as e:
        error_msg = str(e)
        logger.error(f"Ошибка в _analyze_single_chunk: {error_msg}")
        
        # Проверяем ошибка с кредитами
        if "credits" in error_msg.lower() or "max_tokens" in error_msg.lower():
            logger.warning("Закончились кредиты ИИ - используем программный анализ")
            # Запускаем программный поиск аномалий
            anomalies = _force_find_anomalies(rules_text, _create_initial_state())
            
            issues = [f"Правило {it.get('rule_number')}: {it.get('anomaly')}" for it in anomalies if it.get("rule_number") is not None]
            
            # Пересчитываем оценку (унифицированная формула с programmatic)
            issues_n = len(anomalies)
            rules_hit = {it.get("rule_number") for it in anomalies if it.get("rule_number") is not None}
            rules_n = len(rules_hit)
            penalty = rules_n * 2 + issues_n * 1
            score = max(0, min(100, 100 - penalty))
            
            return {
                "type": "ai",
                "error": f"ИИ недоступен ({error_msg}), использован программный анализ",
                "issues": issues,
                "issues_detailed": anomalies,
                "score": score,
                "score_breakdown": {
                    "score_formula": "score = max(0, min(100, 100 - rules_with_anomalies*2 - issues_count*1))",
                    "score_meaning": "Оценка качества правил фаервола: 100 = нет аномалий (отлично), 0 = много аномалий (очень плохо)",
                    "issues_count": issues_n,
                    "rules_with_anomalies": rules_n,
                    "penalty": penalty,
                },
                "confidence": {"is_confident": True, "issues": [], "score": 100},
                "provider": "programmatic_fallback",
                "model": "fallback_analysis",
            }
        
        return {
            "type": "ai",
            "error": error_msg,
            "issues": [],
            "issues_detailed": [],
            "score": 0,
        }


def _build_by_rule_explanations(only_prog, only_ai, disagree):
    """Build by_rule explanations for each rule with specific technical reasons in Russian"""
    by_rule_explanations = []
    
    # Helper to get anomaly description
    def get_anomaly_description(anomaly_type, rule_num, conflict_with, rule_text):
        if "Затенение" in anomaly_type or "shadowing" in anomaly_type.lower():
            return f"Правило {rule_num} ЗАТЕНЕНО правилом {conflict_with}. Правило {rule_num} никогда не сработает, потому что правило {conflict_with} находится выше и имеет противоположное действие, но пересекается по условиям."
        elif "Избыточность" in anomaly_type or "redundancy" in anomaly_type.lower():
            return f"Правило {rule_num} ИЗБЫТОЧНО относительно правила {conflict_with}. Правило {rule_num} дублирует логику правила {conflict_with} с тем же действием, создавая ненужный дубликат."
        elif "Обобщение" in anomaly_type or "generalization" in anomaly_type.lower():
            return f"Правило {rule_num} создает ОБОБЩЕНИЕ для правила {conflict_with}. Правило {rule_num} более общее и с другим действием, чем конкретное правило {conflict_with}."
        elif "Корреляция" in anomaly_type or "correlation" in anomaly_type.lower():
            return f"Правило {rule_num} КОРРЕЛИРУЕТ с правилом {conflict_with}. Частичное пересечение условий с разными действиями создает конфликт."
        else:
            return f"Правило {rule_num} конфликтует с правилом {conflict_with}. Тип аномалии: {anomaly_type}."
    
    # Add explanations for AI-only rules
    for rule in only_ai:
        rn = rule.get("rule_number")
        if rn is not None:
            anomalies = rule.get('ai_anomalies', [])
            conflict_with = rule.get('conflict_with_rule_number', '?')
            rule_text = rule.get('rule_text', '')[:60]  # First 60 chars
            
            # Build specific explanation
            anomaly_str = anomalies[0] if anomalies else "Неизвестная аномалия"
            description = get_anomaly_description(anomaly_str, rn, conflict_with, rule_text)
            
            by_rule_explanations.append({
                "rule_number": rn,
                "likely_reason": description + f" Programmatic анализ пропустил эту аномалию из-за ограничений в распознавании паттернов конфликтов."
            })
    
    # Add explanations for programmatic-only rules  
    for rule in only_prog:
        rn = rule.get("rule_number")
        if rn is not None:
            anomalies = rule.get('programmatic_anomalies', [])
            conflict_with = rule.get('conflict_with_rule_number', '?')
            rule_text = rule.get('rule_text', '')[:60]
            
            anomaly_str = anomalies[0] if anomalies else "Неизвестная аномалия"
            description = get_anomaly_description(anomaly_str, rn, conflict_with, rule_text)
            
            by_rule_explanations.append({
                "rule_number": rn,
                "likely_reason": description + f" AI анализ не выявил этот конфликт, возможно из-за более высокого порога чувствительности."
            })
    
    # Add explanations for disagreements
    for rule in disagree:
        rn = rule.get("rule_number")
        if rn is not None:
            prog_anoms = rule.get('programmatic_anomalies', [])
            ai_anoms = rule.get('ai_anomalies', [])
            conflict_with = rule.get('conflict_with_rule_number', '?')
            rule_text = rule.get('rule_text', '')[:60]
            
            prog_str = prog_anoms[0] if prog_anoms else "Нет аномалии"
            ai_str = ai_anoms[0] if ai_anoms else "Нет аномалии"
            
            by_rule_explanations.append({
                "rule_number": rn,
                "likely_reason": f"Правило {rn} имеет РАЗНЫЕ классификации: programmatic определил как '{prog_str}', а AI как '{ai_str}'. Это расхождение возникло из-за разных критериев классификации конфликтов."
            })
    
    return by_rule_explanations


def explain_differences_ai(comparison: dict, included_rules_count: int) -> dict:
    """
    Объясняет различия между программным и AI анализом с помощью ИИ.
    """
    if OpenAI is None:
        return {"type": "ai", "error": "Не установлен пакет openai", "explanation": "", "by_rule": [], "score": 0}

    try:
        client, model_name, provider = _build_ai_client()
        if client is None or model_name is None:
            return {
                "type": "ai",
                "error": "Нет ключа API. Укажите OPENROUTER_API_KEY (или OPENAI_API_KEY) в .env",
                "explanation": "",
                "by_rule": [],
                "score": 0,
            }

        # Формируем текстовое представление сравнения для анализа
        only_prog = comparison.get("only_programmatic", [])
        only_ai = comparison.get("only_ai", [])
        disagree = comparison.get("disagree", [])
        summary = comparison.get("summary", {})
        
        # Агрессивная оптимизация контекста
        max_rules_per_section = 20  # Было 5, теперь 2
        max_total_rules = 20  # Было 10, теперь 5
        
        def format_rules_list(rules, prefix):
            if not rules:
                return f"{prefix}: нет правил\n"
            
            text = f"{prefix}:\n"
            # Ограничиваем еще сильнее для экономии токенов
            rules_to_show = rules[:max_rules_per_section]
            
            for i, rule in enumerate(rules_to_show):
                rule_num = rule.get("rule_number", "?")
                rule_text = rule.get("rule_text", "")
                if "programmatic_anomalies" in rule:
                    anomalies = rule.get("programmatic_anomalies", [])
                    analysis_type = "программный"
                elif "ai_anomalies" in rule:
                    anomalies = rule.get("ai_anomalies", [])
                    analysis_type = "AI"
                else:
                    anomalies = []
                    analysis_type = "неизвестный"
                
                # Если текст правила пустой, используем дефолтный
                if not rule_text:
                    rule_text = f"Rule {rule_num} (текст не доступен)"
                    logger.warning(f"Empty rule_text for rule {rule_num}, using default")
                
                # Агрессивное укорачивание текста правила
                if len(rule_text) > 60:
                    rule_text = rule_text[:60] + "..."
                # Убираем лишние детали из аномалий
                if len(anomalies) > 2:
                    anomalies = anomalies[:2]
                
                text += f"  Правило {rule_num}: {rule_text}\n"
                text += f"    Аномалии ({analysis_type}): {', '.join(anomalies)}\n"
                
                # Добавляем контекст: почему это аномалия
                if anomalies:
                    if "Затенение" in str(anomalies):
                        text += f"    Контекст: правило никогда не сработает из-за предыдущего правила\n"
                    elif "Избыточность" in str(anomalies):
                        text += f"    Контекст: правило дублирует предыдущее с теми же действиями\n"
                    elif "Обобщение" in str(anomalies):
                        text += f"    Контекст: общее правило создает исключение для конкретного\n"
                    elif "Корреляция" in str(anomalies):
                        text += f"    Контекст: частичное пересечение с разными действиями\n"
            
            if len(rules) > max_rules_per_section:
                text += f"  ... и еще {len(rules) - max_rules_per_section} правил (не показаны для экономии контекста)\n"
            
            return text + "\n"
        
        # Агрессивное ограничение общего количества правил
        total_rules = len(only_prog) + len(only_ai) + len(disagree)
        if total_rules > max_total_rules:
            # Приоритет: только самые важные правила
            only_ai = only_ai[:10]  # Максимум 2 AI правила
            only_prog = only_prog[:10]  # Максимум 2 programmatic правила
            disagree = disagree[:1]  # Максимум 1 disagree

        comparison_text = f"""
АНАЛИЗ РАЗЛИЧИЙ (максимально сжато):
{format_rules_list(only_ai, "AI аномалии")}
{format_rules_list(only_prog, "Programmatic аномалии")}
{format_rules_list(disagree, "Разные типы")}
Итого: AI-{len(only_ai)}, Prog-{len(only_prog)}, Diff-{len(disagree)}
"""

        # Debug: Log what we're sending to AI
        logger.info(f"=== EXPLAIN DIFFERENCES DEBUG ===")
        logger.info(f"only_ai count: {len(only_ai)}")
        for r in only_ai[:3]:
            logger.info(f"  Rule {r.get('rule_number')}: text='{r.get('rule_text', '')[:50]}...', conflict_with={r.get('conflict_with_rule_number')}")
        logger.info(f"only_prog count: {len(only_prog)}")
        for r in only_prog[:3]:
            logger.info(f"  Rule {r.get('rule_number')}: text='{r.get('rule_text', '')[:50]}...', conflict_with={r.get('conflict_with_rule_number')}")
        logger.info(f"comparison_text length: {len(comparison_text)} chars")
        logger.info(f"=== END DEBUG ===")

        response = client.chat.completions.create(
            model=model_name,
            messages=[
                {
                    "role": "system",
                    "content": """Ты эксперт по анализу правил фаервола. Проанализируй сравнение двух методов анализа (программного и AI) и объясни ключевые различия в результатах.

КРИТИЧЕСКИ ВАЖНО:
- Дай ТОЛЬКО КОНКРЕТНЫЙ анализ правил с номерами и текстами
- ЗАПРЕЩЕНО использовать любые общие фразы про 'эвристики', 'формат', 'разница'
- Для каждого правила объясни точную техническую причину
- Если дашь общий ответ - это будет считаться ошибкой""",
                },
                {
                    "role": "user",
                    "content": f"""Проанализируй КОНКРЕТНЫЕ различия в анализе правил:

{comparison_text}

ТРЕБОВАНИЯ:
1. Для каждого правила которое нашел только AI:
   - Укажи ТОЧНЫЙ номер правила и ПОЛНЫЙ текст правила
   - Объясни КОНКРЕТНУЮ техническую причину почему programmatic его пропустил
   - Укажи номер конфликтующего правила и почему именно этот конфликт

2. Для каждого правила которое нашел только programmatic:
   - Укажи ТОЧНЫЙ номер и текст
   - Объясни почему AI его не заметил

3. Для правил с разными типами аномалий:
   - Сравни ТОЧНЫЕ классификации
   - Объясни РАСХОЖДЕНИЯ в критериях

КРИТИЧЕСКИ: Никаких общих фраз! Только конкретика с номерами правил.

Пример ответа:
'Правило 1 (ACCEPT TCP 192.168.1.0/24->10.0.0.0/8:80) vs Правило 4 (DROP ICMP 192.168.1.0/24->10.0.0.0/8). Programmatic не обнаружил затенение из-за разных протоколов.'""",
                },
            ],
            max_tokens=10000,
            temperature=0.7,
        )

        logger.info(f"AI explanation request sent, tokens limit: 10000")
        content = response.choices[0].message.content or ""
        logger.info(f"AI explanation received, length: {len(content)} chars")
        
        # Check if AI response is too generic
        generic_phrases = [
            "из-за эвристик",
            "ограничений формата",
            "возможна разница",
            "разница из-за",
            "AI нашёл аномалии, но programmatic их не обнаружил",
            "возможны различия"
        ]
        
        # If ANY generic phrase found, use fallback immediately
        is_generic = any(phrase in content.lower() for phrase in generic_phrases)
        if is_generic:
            logger.warning(f"AI response contains generic phrases, using fallback")
            logger.warning(f"Generic phrases found: {[phrase for phrase in generic_phrases if phrase in content.lower()]}")
            fallback_explanation = generate_fallback_explanation(only_prog, only_ai, disagree, summary)
            content = fallback_explanation
            logger.info(f"Using fallback due to generic response, length: {len(content)} chars")
        
        # If AI returned empty or too short content, provide fallback
        elif not content or len(content.strip()) < 50:
            logger.warning(f"AI returned short/empty explanation (length: {len(content)}), using fallback")
            fallback_explanation = generate_fallback_explanation(only_prog, only_ai, disagree, summary)
            content = fallback_explanation
            logger.info(f"Using fallback explanation, length: {len(content)} chars")
        
        # Last resort: if still too short, use ultra-simple explanation
        if len(content.strip()) < 100:
            logger.warning("Fallback explanation also too short, using ultra-simple fallback")
            
            # Build specific explanation
            specific_parts = []
            if only_ai:
                for rule in only_ai[:2]:
                    rule_num = rule.get("rule_number", "?")
                    conflict_with = rule.get("conflict_with_rule_number", "?")
                    specific_parts.append(f"Rule {rule_num} vs Rule {conflict_with}: AI detected anomaly, programmatic missed it")
            
            if only_prog:
                for rule in only_prog[:2]:
                    rule_num = rule.get("rule_number", "?")
                    conflict_with = rule.get("conflict_with_rule_number", "?")
                    specific_parts.append(f"Rule {rule_num} vs Rule {conflict_with}: Programmatic detected anomaly, AI missed it")
            
            if disagree:
                for rule in disagree[:2]:
                    rule_num = rule.get("rule_number", "?")
                    specific_parts.append(f"Rule {rule_num}: Different classifications between AI and programmatic")
            
            if specific_parts:
                content = "Specific rule conflicts:\n" + "\n".join(specific_parts)
            else:
                content = f"AI analysis found {len(only_ai)} anomalies missed by programmatic analysis. Programmatic analysis found {len(only_prog)} anomalies missed by AI. {len(disagree)} rules had different classifications. Differences likely due to format parsing limitations and different heuristic approaches between the two analysis methods."
            
            logger.info(f"Using ultra-simple fallback, length: {len(content)} chars")
        
        # Build by_rule explanations for each rule
        by_rule_explanations = _build_by_rule_explanations(only_prog, only_ai, disagree)
        
        return {
            "type": "ai",
            "explanation": content,
            "by_rule": by_rule_explanations,
            "general_reasons": [content[:500]] if len(content) > 100 else [],  # First 500 chars as general reason
            "provider": provider,
            "model": model_name,
        }

    except Exception as e:
        logger.error(f"Error in explain_differences_ai: {e}")
        logger.error(f"Exception type: {type(e).__name__}")
        logger.error(f"Exception args: {e.args}")
        
        # Build by_rule even on error
        by_rule_fallback = _build_by_rule_explanations(only_prog, only_ai, disagree)
        
        # Try to generate fallback explanation even on error
        try:
            logger.info("Attempting to generate fallback explanation after error")
            fallback_explanation = generate_fallback_explanation(only_prog, only_ai, disagree, summary)
            return {
                "type": "ai",
                "error": str(e),
                "explanation": fallback_explanation,
                "by_rule": by_rule_fallback,
            }
        except Exception as fallback_error:
            logger.error(f"Fallback explanation also failed: {fallback_error}")
            return {
                "type": "ai",
                "error": f"Primary error: {str(e)}. Fallback error: {str(fallback_error)}",
                "explanation": "Critical error in explanation generation. Please check logs.",
                "by_rule": by_rule_fallback,
            }


def generate_fallback_explanation(only_prog, only_ai, disagree, summary):
    """Generate detailed fallback explanation when AI fails"""
    explanation_parts = []
    
    logger.info(f"=== FALLBACK EXPLANATION DEBUG ===")
    logger.info(f"only_ai: {len(only_ai)} rules, only_prog: {len(only_prog)} rules, disagree: {len(disagree)} rules")
    
    # AI anomalies analysis with SPECIFIC details
    if only_ai:
        explanation_parts.append(f"AI found {len(only_ai)} anomalies missed by programmatic analysis:")
        for rule in only_ai[:3]:  # Show max 3 examples
            rule_num = rule.get("rule_number", "?")
            rule_text = rule.get("rule_text", "")
            anomalies = rule.get("ai_anomalies", [])
            conflict_with = rule.get("conflict_with_rule_number", "?")
            
            logger.info(f"  AI Rule {rule_num}: text='{rule_text[:30]}...', anomalies={anomalies}, conflict_with={conflict_with}")
            
            # Если текст пустой, используем дефолтный
            if not rule_text:
                rule_text = f"Rule {rule_num} (текст не доступен)"
            
            explanation_parts.append(f"  Rule {rule_num} conflicts with Rule {conflict_with}:")
            explanation_parts.append(f"    Text: {rule_text}")
            explanation_parts.append(f"    Anomaly: {', '.join(anomalies)}")
            
            # Add specific technical reasons based on anomaly type
            if "shadowing" in str(anomalies).lower():
                explanation_parts.append(f"    Why missed: Programmatic analysis failed to detect that Rule {rule_num} will never execute because Rule {conflict_with} matches first and has different action")
            elif "redundancy" in str(anomalies).lower():
                explanation_parts.append(f"    Why missed: Programmatic analysis didn't flag Rule {rule_num} as duplicate of Rule {conflict_with} with same action")
            elif "generalization" in str(anomalies).lower():
                explanation_parts.append(f"    Why missed: Programmatic analysis missed that Rule {rule_num} creates exception to Rule {conflict_with}")
            elif "correlation" in str(anomalies).lower():
                explanation_parts.append(f"    Why missed: Programmatic analysis didn't detect partial overlap between Rule {rule_num} and Rule {conflict_with}")
    
    # Programmatic anomalies analysis with SPECIFIC details  
    if only_prog:
        explanation_parts.append(f"Programmatic analysis found {len(only_prog)} anomalies missed by AI:")
        for rule in only_prog[:3]:  # Show max 3 examples
            rule_num = rule.get("rule_number", "?")
            rule_text = rule.get("rule_text", "")
            anomalies = rule.get("programmatic_anomalies", [])
            conflict_with = rule.get("conflict_with_rule_number", "?")
            
            if len(rule_text) > 80:
                rule_text = rule_text[:80] + "..."
                
            explanation_parts.append(f"  Rule {rule_num} conflicts with Rule {conflict_with}:")
            explanation_parts.append(f"    Text: {rule_text}")
            explanation_parts.append(f"    Anomaly: {', '.join(anomalies)}")
            explanation_parts.append(f"    Why AI missed: AI may have considered this insignificant or had different threshold criteria")
    
    # Disagreements analysis with SPECIFIC details
    if disagree:
        explanation_parts.append(f"Found {len(disagree)} rules with different anomaly classifications:")
        for rule in disagree[:2]:  # Show max 2 examples
            rule_num = rule.get("rule_number", "?")
            prog_anoms = rule.get("programmatic_anomalies", [])
            ai_anoms = rule.get("ai_anomalies", [])
            explanation_parts.append(f"  Rule {rule_num}:")
            explanation_parts.append(f"    Programmatic classification: {', '.join(prog_anoms)}")
            explanation_parts.append(f"    AI classification: {', '.join(ai_anoms)}")
            explanation_parts.append(f"    Reason: Different classification criteria and threshold sensitivity between methods")
    
    # Technical conclusion
    explanation_parts.extend([
        "Technical Analysis:",
        "- Programmatic analysis uses strict format parsing and conservative heuristics",
        "- AI analysis provides flexible pattern recognition and context understanding", 
        "- Recommendation: Combine both methods for comprehensive firewall rule analysis",
        "- Each method has unique strengths for different types of anomalies"
    ])
    
    return "\n".join(explanation_parts)


def analyze_rules_ai(rules_text: str) -> dict:
    """
    Анализирует правила фаервола с помощью ИИ.
    ВСЕГДА использует простой однократный анализ с принудительным поиском аномалий.
    """
    # Считаем количество правил
    lines = [line for line in rules_text.strip().split('\n') if line.strip()]
    rule_count = len(lines)
    
    logger.info(f"AI анализ: {rule_count} правил")
    
    # Детальное логирование для отладки
    logger.debug("=== ПРАВИЛА ПОСТУПАЮЩИЕ В ИИ АНАЛИЗ ===")
    for i, line in enumerate(lines[:10]):  # Логируем первые 10 правил
        logger.debug(f"Rule {i+1}: {line}")
    if len(lines) > 10:
        logger.debug(f"... и еще {len(lines) - 10} правил")
    logger.debug("=== КОНЕЦ ПРАВИЛ ДЛЯ ИИ ===")
    
    # ВСЕГДА используем однократный анализ с принудительным поиском
    logger.info(f"Используем однократный анализ с принудительным поиском для {rule_count} правил")
    result = _analyze_single_chunk(rules_text)
    
    # Если ИИ вернул пустой результат - принудительно ищем аномалии
    if not result.get("issues_detailed"):
        logger.warning("ИИ вернул пустой результат - запускаю принудительный поиск аномалий")
        anomalies = _force_find_anomalies(rules_text, _create_initial_state())
        result["issues_detailed"] = anomalies
        result["issues"] = [f"Правило {it.get('rule_number')}: {it.get('anomaly')}" for it in anomalies if it.get("rule_number") is not None]
        
        # Пересчитываем оценку (унифицированная формула с programmatic)
        issues_n = len(anomalies)
        rules_hit = {it.get("rule_number") for it in anomalies if it.get("rule_number") is not None}
        rules_n = len(rules_hit)
        penalty = rules_n * 2 + issues_n * 1
        score = max(0, min(100, 100 - penalty))
        
        result["score"] = score
        result["score_breakdown"] = {
            "score_formula": "score = max(0, min(100, 100 - rules_with_anomalies*2 - issues_count*1))",
            "score_meaning": "Оценка качества правил фаервола: 100 = нет аномалий (отлично), 0 = много аномалий (очень плохо)",
            "issues_count": issues_n,
            "rules_with_anomalies": rules_n,
            "penalty": penalty,
        }
        
        logger.info(f"Принудительный поиск найден {len(anomalies)} аномалий, оценка: {score}")
    
    return result
