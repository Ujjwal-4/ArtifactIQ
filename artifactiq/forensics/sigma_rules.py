"""Conservative subset of Sigma for local Windows event selections."""
from fnmatch import fnmatchcase
import re

CATEGORIES = {
    "process_creation": (1, 4688), "network_connection": (3, 5156),
    "dns_query": (22,), "file_event": (11,), "registry_set": (13,),
    "ps_script": (4104,), "process_termination": (5, 4689),
}
SERVICES = {"security": "security", "system": "system", "application": "application",
            "sysmon": "microsoft-windows-sysmon/operational",
            "powershell": "microsoft-windows-powershell/operational"}


def applies(source, fields):
    channel = str(fields.get("channel", "")).lower()
    sysmon = "sysmon" in str(fields.get("provider", "")).lower() or channel == SERVICES["sysmon"]
    security = channel == "security" or str(fields.get("provider", "")).lower() == "microsoft-windows-security-auditing"
    service = source.get("service")
    if service and not (channel == SERVICES[service] or (service == "sysmon" and sysmon)
                        or (service == "security" and security)):
        return False
    category = source.get("category")
    if not category:
        return True
    eid = str(fields.get("eventid", ""))
    if not eid.isdecimal() or len(eid) > 6 or int(eid) not in CATEGORIES[category]:
        return False
    if category == "ps_script":
        return "powershell" in channel or "powershell" in str(fields.get("provider", "")).lower()
    return sysmon if int(eid) < 100 else security


def selection(mapping):
    if isinstance(mapping, list) and mapping:
        options = [selection(item) for item in mapping]
        return lambda event: any(option(event) for option in options)
    if not isinstance(mapping, dict) or not mapping:
        raise ValueError("Use named, non-empty field selections.")
    tests = []
    for key, data in mapping.items():
        name, *mods = str(key).lower().split("|")
        values = data if isinstance(data, list) else [data]
        if not values or any(type(v) not in (str, int, bool) for v in values):
            raise ValueError(f"Unsupported selection values for {key}")
        operation = [x for x in mods if x != "all"]
        if len(operation) > 1 or set(operation) - {"contains", "endswith", "startswith"}:
            raise ValueError(f"Unsupported Sigma modifier in {key}")
        patterns = []
        for value in values:
            text = str(value).casefold()
            if "\\*" in text or "\\?" in text or "%" in text:
                raise ValueError("Escaped wildcards and placeholders are unsupported.")
            text = text.replace("[", "[[]")
            if operation in (["contains"], ["endswith"]):
                text = "*" + text
            if operation in (["contains"], ["startswith"]):
                text += "*"
            patterns.append(text)
        tests.append((name, all if "all" in mods else any, patterns))

    def matches(event):
        for name, combine, patterns in tests:
            if event.get(name) is None:
                return False
            val = str(event[name]).casefold()
            if not combine(fnmatchcase(val, pat) for pat in patterns):
                return False
        return True
    return matches


def condition(expr, selections):
    if not isinstance(expr, str) or len(expr) > 1024:
        raise ValueError("Expected one short Sigma condition.")
    tokens = expr.replace("(", " ( ").replace(")", " ) ").split()[::-1]

    def take():
        if not tokens:
            raise ValueError("Incomplete Sigma condition.")
        return tokens.pop()

    def atom():
        token = take()
        if token == "(":
            inner = parse("or")
            if take() != ")":
                raise ValueError("Missing closing parenthesis.")
            return inner
        if token == "not":
            inner = atom()
            return lambda e: not inner(e)
        if token in ("1", "all") and tokens and tokens[-1] == "of":
            take()
            name = take()
            if not re.fullmatch(r"\w+\*?", name):
                raise ValueError("Unsupported selection group.")
            group = [test for k, test in selections.items() if name == "them" or fnmatchcase(k, name)]
            if not group:
                raise ValueError(f"No selections for {name}")
            op = all if token == "all" else any
            return lambda e: op(test(e) for test in group)
        if token not in selections:
            raise ValueError(f"Unknown selection {token}")
        return selections[token]

    def parse(op):
        def term():
            return atom() if op == "and" else parse("and")
        parts = [term()]
        while tokens and tokens[-1] == op:
            take()
            parts.append(term())
        combine = all if op == "and" else any
        return lambda e: combine(part(e) for part in parts)

    test = parse("or")
    if tokens:
        raise ValueError("Unsupported Sigma condition.")
    return test


def compile_sigma(text):
    import yaml

    class Loader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise ValueError("YAML aliases are disabled.")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            out = super().construct_mapping(node, deep)
            if len(out) != len(node.value):
                raise ValueError("Duplicate Sigma key.")
            return out

    rules = []
    try:
        for doc in yaml.load_all(text, Loader=Loader):
            if not isinstance(doc, dict) or not isinstance(doc.get("title"), str):
                raise ValueError("Each rule needs a title.")
            if any(k in doc for k in ("correlation", "filter", "action")):
                raise ValueError("Correlation, filter and action documents are unsupported.")
            src = doc.get("logsource")
            if (not isinstance(src, dict) or src.get("product") != "windows"
                    or not (src.get("category") or src.get("service"))
                    or src.keys() - {"product", "service", "category", "definition"}
                    or ("category" in src and src["category"] not in CATEGORIES)
                    or ("service" in src and src["service"] not in SERVICES)):
                raise ValueError("Unsupported Windows logsource.")
            detection = doc.get("detection")
            if not isinstance(detection, dict) or "condition" not in detection or "timeframe" in detection:
                raise ValueError("Expected a single-event detection with a condition.")
            terms = {name: selection(v) for name, v in detection.items() if name != "condition"}
            tags = doc.get("tags", [])
            if not isinstance(doc.get("level", "unknown"), str):
                raise ValueError("Level must be text.")
            if not isinstance(tags, list):
                raise ValueError("Tags must be a list.")
            ids = sorted({str(t)[7:].upper() for t in tags if re.fullmatch(r"attack\.t[0-9]{4}(?:\.[0-9]{3})?", str(t), re.I)})
            rules.append((src, condition(detection["condition"], terms),
                          dict(rule=doc["title"], level=str(doc.get("level", "unknown")), techniques=ids)))
    except (yaml.YAMLError, TypeError, RecursionError) as exc:
        raise ValueError(f"Invalid or unsupported Sigma YAML: {exc}") from exc
    if not rules:
        raise ValueError("No Sigma rules found.")
    return rules

