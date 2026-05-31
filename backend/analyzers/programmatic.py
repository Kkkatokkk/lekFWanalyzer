def analyze_rules_programmatic(rules):
    """
    Анализирует правила фаервола и выявляет аномалии.
    Логика адаптирована из policyanalyzer.py без внешних зависимостей.
    """
    import re
    import ipaddress
    from enum import Enum

    # === Константы и перечисления ===
    ANY = "ANY"
    UniversalSet = {0}

    PORTS = {
        'HTTP': 80, 'HTTPS': 443, 'SSH': 22, 'FTP': 21,
        'DNS': 53, 'SMTP': 25, 'TELNET': 23, 'POP3': 110,
        'IMAP': 143, 'MYSQL': 3306, 'POSTGRESQL': 5432,
        'RDP': 3389, 'SMB': 445, 'LDAP': 389, 'NTP': 123
    }

    PROTOCOLS = ['IP', 'TCP', 'UDP', 'ICMP', 'AH', 'ESP', 'GRE', 'IGMP']

    class RField(Enum):
        EQUAL = "EQUAL"
        SUBSET = "SUBSET"
        STRICT_SUBSET = "STRICT_SUBSET"
        SUPERSET = "SUPERSET"
        STRICT_SUPERSET = "STRICT_SUPERSET"
        UNEQUAL = "UNEQUAL"

    class RRule(Enum):
        EM = "EM"       # Exact Match
        IMP = "IMP"     # Inclusive Match Superset
        IMB = "IMB"     # Inclusive Match Subset
        CC = "CC"       # Correlated
        PD = "PD"       # Partial Disjoint
        CD = "CD"       # Completely Disjoint
        UN = "UN"       # Unknown

    class Anomaly(Enum):
        AOK = "AOK"     # No anomaly
        GEN = "GEN"     # Generalization
        SHD = "SHD"     # Shadowing
        COR = "COR"     # Correlation
        RYD = "RYD"     # Redundancy
        RXD = "RXD"     # Exception Redundancy

    # === Вспомогательные классы ===
    class Action:
        _permit = ["PERMIT", "ALLOW", "ACCEPT", "PASS"]
        _deny = [
            "DENY",
            "REJECT",
            "DROP",
            "RESET",
            "RESET-BOTH",
            "RESET_CLIENT",
            "RESET_SERVER",
            "RESET-CLIENT",
            "RESET-SERVER",
        ]

        def __init__(self, action: bool):
            self.action = action

        def __eq__(self, other):
            if isinstance(other, Action):
                return self.action == other.action
            return False

        def __repr__(self):
            return "ACCEPT" if self.action else "DENY"

        @classmethod
        def get_action(cls, action):
            if isinstance(action, str):
                normalized = action.strip().upper().replace(" ", "-")
                if normalized in Action._permit:
                    return cls(True)
                if normalized in Action._deny:
                    return cls(False)
                # Для нестандартных действий предпочитаем безопасное поведение:
                # если строка похожа на reset/reject/drop — трактуем как DENY.
                if any(token in normalized for token in ("RESET", "REJECT", "DROP", "DENY")):
                    return cls(False)
                if any(token in normalized for token in ("ALLOW", "ACCEPT", "PERMIT", "PASS")):
                    return cls(True)
                # Неизвестное действие не должно ронять весь анализ.
                return cls(False)
            if isinstance(action, bool):
                return cls(action)
            # Fallback для неожиданных типов
            return cls(False)

    class PortSet:
        def __init__(self, ports):
            self.port_set = ports

        def __eq__(self, other):
            return self.port_set == other.port_set

        def __repr__(self):
            if self.port_set == UniversalSet:
                return ANY
            elif len(self.port_set) == 1:
                return str(next(iter(self.port_set)))
            return str(self.port_set)

        def superset_of(self, other):
            if self.port_set == UniversalSet:
                return True
            if other.port_set == UniversalSet:
                return False
            return self.port_set.issuperset(other.port_set)

        def subset_of(self, other):
            if other.port_set == UniversalSet:
                return True
            if self.port_set == UniversalSet:
                return False
            return self.port_set.issubset(other.port_set)

        @classmethod
        def get_port(cls, ports_string):
            if isinstance(ports_string, str) and ports_string.strip().upper() == ANY:
                return cls(UniversalSet)
            elif isinstance(ports_string, int):
                return cls({ports_string})
            elif isinstance(ports_string, (list, set)):
                return cls(set(ports_string))
            else:
                # Парсинг строки портов (упрощенный)
                ports = set()
                for part in str(ports_string).split(','):
                    part = part.strip()
                    if '-' in part:
                        try:
                            start, end = part.split('-')
                            ports.update(range(int(start), int(end) + 1))
                        except ValueError:
                            # Некорректный диапазон — пропускаем токен.
                            continue
                    else:
                        if part.isdigit():
                            ports.add(int(part))
                        elif part.upper() in PORTS:
                            ports.add(PORTS[part.upper()])
                return cls(ports if ports else UniversalSet)

    class Protocol:
        def __init__(self, protocol):
            self.protocol = protocol.upper()

        def __eq__(self, other):
            return self.protocol == other.protocol

        def __repr__(self):
            return self.protocol

        def superset_of(self, other):
            return self.protocol == "IP" and other.protocol in PROTOCOLS

        def subset_of(self, other):
            return self.protocol in PROTOCOLS and other.protocol == "IP"

        @classmethod
        def get_protocol(cls, protocol):
            if not isinstance(protocol, str):
                protocol = str(protocol)
            protocol = "IP" if protocol.upper() == ANY else protocol.upper()
            if protocol not in PROTOCOLS:
                protocol = "IP"  # По умолчанию
            return cls(protocol)

    class Address:
        @classmethod
        def get_address(cls, address):
            if isinstance(address, str) and address.upper() == ANY:
                address = "0.0.0.0/0"
            try:
                return ipaddress.ip_interface(address).network
            except:
                return ipaddress.ip_network("0.0.0.0/0")

    class Interface:
        def __init__(self, interface):
            self.interface = interface.upper() if isinstance(interface, str) else str(interface)

        def __eq__(self, other):
            return self.interface == other.interface

        def __repr__(self):
            return self.interface

        def superset_of(self, other):
            return self.interface == ANY

        def subset_of(self, other):
            return other.interface == ANY

        @classmethod
        def get_interface(cls, interface):
            if not isinstance(interface, str):
                interface = str(interface)
            if not re.match(r"^[A-Za-z][A-Za-z0-9_-]*$", interface):
                return cls(ANY)
            return cls(interface.upper())

    class Policy:
        def __init__(self, **policy_fields):
            self.fields = {
                "interface": Interface.get_interface(policy_fields.get("interface", ANY)),
                "protocol": Protocol.get_protocol(policy_fields.get("protocol", ANY)),
                "src": Address.get_address(policy_fields.get("src", ANY)),
                "sport": PortSet.get_port(policy_fields.get("s_port", ANY)),
                "dst": Address.get_address(policy_fields.get("dst", ANY)),
                "dport": PortSet.get_port(policy_fields.get("d_port", ANY)),
            }
            self.action = Action.get_action(policy_fields.get("action", "ACCEPT"))

        def compare_two_fields(self, a, b):
            if a == b:
                return RField.EQUAL
            if hasattr(a, 'subset_of') and a.subset_of(b):
                return RField.STRICT_SUBSET if a != b else RField.SUBSET
            if hasattr(a, 'superset_of') and a.superset_of(b):
                return RField.STRICT_SUPERSET if a != b else RField.SUPERSET
            return RField.UNEQUAL

        def compare_two_addresses(self, a, b):
            if a == b:
                return RField.EQUAL
            try:
                if a.subnet_of(b):
                    return RField.STRICT_SUBSET if a != b else RField.SUBSET
                if a.supernet_of(b):
                    return RField.STRICT_SUPERSET if a != b else RField.SUPERSET
            except:
                pass
            return RField.UNEQUAL

        def compare_fields(self, other):
            return [
                self.compare_two_fields(self.fields["interface"], other.fields["interface"]),
                self.compare_two_fields(self.fields["protocol"], other.fields["protocol"]),
                self.compare_two_addresses(self.fields["src"], other.fields["src"]),
                self.compare_two_fields(self.fields["sport"], other.fields["sport"]),
                self.compare_two_addresses(self.fields["dst"], other.fields["dst"]),
                self.compare_two_fields(self.fields["dport"], other.fields["dport"]),
            ]

        def compare_actions(self, other):
            return self.action == other.action

        def is_exact_match(self, relations):
            return all(f is RField.EQUAL for f in relations)

        def is_inclusive_match_superset(self, relations):
            condition1 = all(relation in {RField.EQUAL, RField.SUPERSET, RField.STRICT_SUPERSET} for relation in relations)
            condition2 = any(relation in {RField.STRICT_SUPERSET} for relation in relations)
            return condition1 and condition2

        def is_inclusive_match_subset(self, relations):
            condition1 = all(relation in {RField.EQUAL, RField.SUBSET, RField.STRICT_SUBSET} for relation in relations)
            condition2 = any(relation in {RField.STRICT_SUBSET} for relation in relations)
            return condition1 and condition2

        def is_correlated_relation(self, relations):
            condition1 = all(relation in {RField.EQUAL, RField.SUBSET, RField.SUPERSET, RField.STRICT_SUBSET, RField.STRICT_SUPERSET} for relation in relations)
            condition2 = any(relation in {RField.STRICT_SUBSET} for relation in relations)
            condition3 = any(relation in {RField.STRICT_SUPERSET} for relation in relations)
            return condition1 and condition2 and condition3

        def is_partial_disjoint(self, relations):
            condition1 = any(relation in {RField.EQUAL} for relation in relations)
            condition2 = any(relation not in {RField.EQUAL} for relation in relations)
            return condition1 and condition2

        def is_disjoint(self, relations):
            return all(f is RField.UNEQUAL for f in relations)

        def get_rule_relation(self, other):
            relations = self.compare_fields(other)
            relation_checks = [
                (self.is_exact_match, RRule.EM),
                (self.is_inclusive_match_superset, RRule.IMP),
                (self.is_inclusive_match_subset, RRule.IMB),
                (self.is_correlated_relation, RRule.CC),
                (self.is_partial_disjoint, RRule.PD),
                (self.is_disjoint, RRule.CD),
            ]
            for check, rule_relation in relation_checks:
                if check(relations):
                    return rule_relation
            return RRule.UN

    # === Анализатор политик ===
    class PolicyAnalyzer:
        anomaly_map = {
            (RRule.IMB, False): Anomaly.GEN,
            (RRule.IMP, False): Anomaly.SHD,
            (RRule.CC, False): Anomaly.COR,
            (RRule.IMP, True): Anomaly.RYD,
            (RRule.EM, True): Anomaly.RYD,
            # Ограничиваем список типов аномалий до 4.
            # "Исключение избыточности" (RXD) считаем частным случаем избыточности (RYD).
            (RRule.IMB, True): Anomaly.RYD,
        }

        def __init__(self, policies):
            self.policies = policies

        def _get_anomaly(self, rule_relation, same_action):
            return PolicyAnalyzer.anomaly_map.get((rule_relation, same_action), Anomaly.AOK)

        def get_relations(self):
            rule_relations = {}
            for y, y_policy in enumerate(self.policies):
                rule_relations[y] = [
                    # Отношение считаем "y относительно x" (а не x относительно y),
                    # чтобы аномалии (затенение/избыточность и т.п.) классифицировались корректнее
                    # для упорядоченных политик.
                    (x, y_policy.get_rule_relation(x_policy))
                    for x, x_policy in enumerate(self.policies[0:y])
                ]
            return rule_relations

        def get_action_relations(self):
            rule_action_relations = {}
            for y, y_policy in enumerate(self.policies):
                rule_action_relations[y] = [
                    x_policy.compare_actions(y_policy) for x_policy in self.policies[0:y]
                ]
            return rule_action_relations

        def get_anomalies(self):
            anomalies = {}
            rule_relations = self.get_relations()
            action_relations = self.get_action_relations()

            for y_rule, y_relations in rule_relations.items():
                for x_rule, relation in y_relations:
                    anomaly = self._get_anomaly(relation, action_relations[y_rule][x_rule])

                    if anomaly is Anomaly.RXD:
                        for intermediate_rule in range(x_rule + 1, y_rule):
                            if any(
                                src == x_rule
                                and not action_relations[intermediate_rule][x_rule]
                                and rel in [RRule.CC, RRule.IMB]
                                for src, rel in rule_relations[intermediate_rule]
                            ):
                                anomaly = Anomaly.AOK
                                break

                    if anomaly is not Anomaly.AOK:
                        anomalies.setdefault(y_rule, []).append((x_rule, anomaly))

            return anomalies

    # === Преобразование входных правил в объекты Policy ===
    # Важно: на вход иногда приходит "сырое" содержимое файла (строка),
    # и тогда итерация по строке превращает её в набор символов.
    if isinstance(rules, str):
        rules = [line.strip() for line in rules.splitlines() if line.strip()]

    def stringify_rule(rule_obj):
        if isinstance(rule_obj, str):
            return rule_obj.strip()
        if isinstance(rule_obj, dict):
            return (
                f"{rule_obj.get('action', 'ACCEPT')} "
                f"{rule_obj.get('protocol', 'ANY')} "
                f"src={rule_obj.get('src', 'ANY')}:{rule_obj.get('s_port', 'ANY')} "
                f"dst={rule_obj.get('dst', 'ANY')}:{rule_obj.get('d_port', 'ANY')} "
                f"iface={rule_obj.get('interface', 'ANY')}"
            )
        if hasattr(rule_obj, "__dict__"):
            d = vars(rule_obj)
            return (
                f"{d.get('action', 'ACCEPT')} "
                f"{d.get('protocol', 'ANY')} "
                f"src={d.get('src', 'ANY')}:{d.get('s_port', 'ANY')} "
                f"dst={d.get('dst', 'ANY')}:{d.get('d_port', 'ANY')} "
                f"iface={d.get('interface', 'ANY')}"
            )
        return str(rule_obj)

    def parse_rule_line(line: str):
        """
        Упрощенный парсер: пытается вытащить action/protocol/src/dst/ports
        из одной строки. Если не удалось — оставляет поля как ANY.
        """
        text = str(line).strip()
        if not text:
            return {}

        # Игнорируем служебные строки iptables-save и комментарии.
        if text.startswith("#"):
            return {}
        if text.upper() == "COMMIT":
            return {}
        if text.startswith("*"):
            return {}
        if text.startswith(":"):
            return {}

        parsed = {}

        # Попытка распарсить iptables-подобный формат:
        #   -A INPUT -p tcp -s 1.2.3.4/32 --dport 22 -j ACCEPT
        #   -A FORWARD -p udp -d 10.0.0.0/8 --dports 53,123 -j DROP
        is_iptables_rule = bool(re.search(r"(^|\s)-(A|I)\s+", text, flags=re.IGNORECASE)) and bool(
            re.search(r"(?:^|\s)-j\s+", text, flags=re.IGNORECASE)
        )
        if is_iptables_rule:
            # action из -j
            jump_m = re.search(r"(?:^|\s)-j\s+([A-Za-z0-9_-]+)", text, flags=re.IGNORECASE)
            if jump_m:
                jump = jump_m.group(1).upper()
                if jump in {"ACCEPT", "ALLOW", "PASS", "RETURN"}:
                    parsed["action"] = "ACCEPT"
                elif jump in {
                    "DROP",
                    "REJECT",
                    "DENY",
                    "RESET",
                    "RESET-BOTH",
                    "RESET_CLIENT",
                    "RESET_SERVER",
                    "RESET-CLIENT",
                    "RESET-SERVER",
                }:
                    parsed["action"] = "DENY"
                elif jump in {"LOG", "ULOG"}:
                    # LOG не является явным allow/deny; для анализа считаем ближе к ACCEPT.
                    parsed["action"] = "ACCEPT"
                else:
                    # Неизвестный jump-таргет трактуем как deny, чтобы не завышать "безопасность".
                    parsed["action"] = "DENY"

            # protocol из -p
            p_m = re.search(r"(?:^|\s)-p\s+([A-Za-z0-9_-]+)", text, flags=re.IGNORECASE)
            if p_m:
                proto = p_m.group(1).upper()
                if proto.startswith("ICMP"):
                    parsed["protocol"] = "ICMP"
                elif proto in {"TCP", "UDP"}:
                    parsed["protocol"] = proto
                else:
                    parsed["protocol"] = proto if proto in PROTOCOLS else "IP"

            # src/dst из -s/-d
            s_m = re.search(r"(?:^|\s)-s\s+(\S+)", text, flags=re.IGNORECASE)
            if s_m:
                parsed["src"] = s_m.group(1)
            d_m = re.search(r"(?:^|\s)-d\s+(\S+)", text, flags=re.IGNORECASE)
            if d_m:
                parsed["dst"] = d_m.group(1)

            # interface (optional): -i
            i_m = re.search(r"(?:^|\s)-i\s+(\S+)", text, flags=re.IGNORECASE)
            if i_m:
                parsed["interface"] = i_m.group(1)

            # dport/sport из --dport/--dports/--sport/--sports
            dport_m = re.search(r"(?:^|\s)--dports?\s+([^\s]+)", text, flags=re.IGNORECASE)
            if dport_m:
                parsed["d_port"] = dport_m.group(1).replace(":", "-")
            sport_m = re.search(r"(?:^|\s)--sports?\s+([^\s]+)", text, flags=re.IGNORECASE)
            if sport_m:
                parsed["s_port"] = sport_m.group(1).replace(":", "-")

            # Если удалось распарсить хоть что-то, возвращаем iptables-результат.
            if parsed:
                return parsed

        # action
        if re.search(r"\b(deny|reject|drop)\b", text, flags=re.IGNORECASE):
            parsed["action"] = "DENY"
        elif re.search(r"\b(permit|allow|accept|pass)\b", text, flags=re.IGNORECASE):
            parsed["action"] = "ACCEPT"

        # protocol
        if re.search(r"\btcp\b", text, flags=re.IGNORECASE):
            parsed["protocol"] = "TCP"
        elif re.search(r"\budp\b", text, flags=re.IGNORECASE):
            parsed["protocol"] = "UDP"
        elif re.search(r"\bicmp\b", text, flags=re.IGNORECASE):
            parsed["protocol"] = "ICMP"
        elif re.search(r"\b(ip)\b", text, flags=re.IGNORECASE):
            parsed["protocol"] = "IP"

        # src/dst (ищем хотя бы 1-2 IP/CIDR в строке)
        ip_pat = r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b"
        ips = re.findall(ip_pat, text)
        if len(ips) >= 1:
            parsed["src"] = ips[0]
        if len(ips) >= 2:
            parsed["dst"] = ips[1]

        # dst ports
        dport_m = re.search(
            r"\b(?:dport|dst\s*port|destination\s*port|dest\s*port)\b\s*[:=]?\s*([0-9]+(?:-[0-9]+)?|[A-Za-z]+)",
            text,
            flags=re.IGNORECASE,
        )
        if dport_m:
            parsed["d_port"] = dport_m.group(1)

        # src ports
        sport_m = re.search(
            r"\b(?:sport|src\s*port|source\s*port|src\s*port)\b\s*[:=]?\s*([0-9]+(?:-[0-9]+)?|[A-Za-z]+)",
            text,
            flags=re.IGNORECASE,
        )
        if sport_m:
            parsed["s_port"] = sport_m.group(1)

        return parsed

    policies = []
    original_rule_texts = []
    for rule in rules:
        if isinstance(rule, dict):
            original_rule_texts.append(stringify_rule(rule))
            policies.append(Policy(**rule))
        elif isinstance(rule, str):
            try:
                parsed = parse_rule_line(rule)
                if not parsed:
                    # Пропускаем строки, которые не похожи на правила:
                    # комментарии, служебные секции iptables-save и т.п.
                    continue
                original_rule_texts.append(rule.strip())
                policies.append(Policy(**parsed))
            except Exception:
                # Плохая строка не должна ронять анализ.
                original_rule_texts.append(rule.strip())
                policies.append(Policy(action="ACCEPT"))
        elif hasattr(rule, "__dict__"):
            original_rule_texts.append(stringify_rule(rule))
            policies.append(Policy(**vars(rule)))
        else:
            # Попытка распарсить строку или другой формат
            try:
                original_rule_texts.append(stringify_rule(rule))
                policies.append(Policy(
                    interface=getattr(rule, "interface", ANY),
                    protocol=getattr(rule, "protocol", ANY),
                    src=getattr(rule, "src", ANY),
                    s_port=getattr(rule, "s_port", ANY),
                    dst=getattr(rule, "dst", ANY),
                    d_port=getattr(rule, "d_port", ANY),
                    action=getattr(rule, "action", "ACCEPT"),
                ))
            except Exception:
                original_rule_texts.append(stringify_rule(rule))
                policies.append(Policy(action="ACCEPT"))

    # === Запуск анализа ===
    analyzer = PolicyAnalyzer(policies)
    anomalies = analyzer.get_anomalies()

    # === Формирование результата ===
    issues = []
    issues_detailed = []
    anomaly_names = {
        Anomaly.GEN: "Обобщение правила",
        Anomaly.SHD: "Затенение правила",
        Anomaly.COR: "Корреляция правил",
        Anomaly.RYD: "Избыточность правила",
        # RXD больше не должен появляться (маппится в RYD),
        # но оставляем маппинг на случай непредвиденного попадания.
        Anomaly.RXD: "Избыточность правила",
    }

    for rule_idx, rule_anomalies in anomalies.items():
        for prev_rule_idx, anomaly in rule_anomalies:
            issue_name = anomaly_names.get(anomaly, f"Аномалия {anomaly.value}")
            issues.append(
                f"Правило {rule_idx + 1}: {issue_name} (конфликт с правилом {prev_rule_idx + 1})"
            )
            issues_detailed.append(
                {
                    "rule_number": rule_idx + 1,
                    "rule_text": original_rule_texts[rule_idx] if rule_idx < len(original_rule_texts) else "",
                    "anomaly": issue_name,
                    "conflict_with_rule_number": prev_rule_idx + 1,
                    "conflict_with_rule_text": original_rule_texts[prev_rule_idx] if prev_rule_idx < len(original_rule_texts) else "",
                    "source": "programmatic",
                }
            )

    # Эвристики "любой порт" убраны,
    # чтобы оставались только 4 типа аномалий (как ты просила).

    # Расчет скоринга
    # Раньше штраф был слишком агрессивным (поэтому уже при ~20 аномалиях score падал в 0).
    rules_with_anomalies = len(anomalies)  # сколько правил (строк), где найдены аномалии
    issues_count = len(issues)            # сколько проблем (включая дополнительные эвристики)
    penalty = rules_with_anomalies * 2 + issues_count * 1
    score = max(0, min(100, 100 - penalty))

    return {
        "type": "programmatic",
        "issues": issues if issues else ["Аномалий не обнаружено"],
        "issues_detailed": issues_detailed,
        "score": score,
        "score_breakdown": {
            "score_formula": "score = max(0, min(100, 100 - rules_with_anomalies*2 - issues_count*1))",
            "score_meaning": "Оценка качества правил фаервола: 100 = нет аномалий (отлично), 0 = много аномалий (очень плохо)",
            "rules_with_anomalies": rules_with_anomalies,
            "issues_count": issues_count,
            "penalty": penalty,
        },
        "anomalies_count": sum(len(v) for v in anomalies.values()),
        "rules_analyzed": len(policies)
    }