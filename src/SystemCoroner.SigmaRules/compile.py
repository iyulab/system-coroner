"""Turns the Windows rules of a SigmaHQ checkout into rules.json.gz, the form that SystemCoroner.SigmaRuleSet reads.

  python compile.py <sigma checkout> <release tag> rules.json.gz        (needs PyYAML)

Everything that can be decided ahead of time is decided here, so the reader stays small: field names are mapped to those of
each event ($ marks a value that the reader derives), "1 of selection_*" is written out, and windash, base64offset and wildcards become plain comparisons.
A test is [field, operator, all, values]; a node is ["and"|"or", nodes...], ["not", node] or a test.
The file is compressed because malware scanners stop programs that hold the text of attack commands. The same checkout gives the same file.
Rules are data under the Detection Rule License 1.1: the author and the link of every rule are kept.
"""
import base64, collections, glob, gzip, json, os, re, sys, yaml

SEC, SYS, PS = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Sysmon", "Microsoft-Windows-PowerShell"
PROC = {"Image": "NewProcessName", "ParentImage": "ParentProcessName", "User": "$user", "ProcessId": "NewProcessId"}
REG = {"TargetObject": "$registry", "Details": "$details", "Image": "ProcessName"}
# category -> [(channel, provider, event numbers, field names that differ, fields that this event does not have)]
CATEGORY = {
    "process_creation": [("Microsoft-Windows-Sysmon/Operational", SYS, [1], {}, ()), ("Security", SEC, [4688], PROC, ("OriginalFileName", "Description", "Hashes", "IntegrityLevel", "Product", "Company", "ParentCommandLine", "ParentUser", "CurrentDirectory"))],
    "registry_set": [("Microsoft-Windows-Sysmon/Operational", SYS, [13], {}, ()), ("Security", SEC, [4657], REG, ())],
    "registry_event": [("Microsoft-Windows-Sysmon/Operational", SYS, [12, 13, 14], {}, ())],
    "registry_add": [("Microsoft-Windows-Sysmon/Operational", SYS, [12], {}, ())],
    "registry_delete": [("Microsoft-Windows-Sysmon/Operational", SYS, [12], {}, ())],
    "process_access": [("Microsoft-Windows-Sysmon/Operational", SYS, [10], {}, ())],
    "create_remote_thread": [("Microsoft-Windows-Sysmon/Operational", SYS, [8], {}, ())],
    "driver_load": [("Microsoft-Windows-Sysmon/Operational", SYS, [6], {}, ())],
    "create_stream_hash": [("Microsoft-Windows-Sysmon/Operational", SYS, [15], {}, ())],
    "pipe_created": [("Microsoft-Windows-Sysmon/Operational", SYS, [17, 18], {}, ())],
    "wmi_event": [("Microsoft-Windows-Sysmon/Operational", SYS, [19, 20, 21], {}, ())],
    "file_event": [("Microsoft-Windows-Sysmon/Operational", SYS, [11], {}, ())],
    "file_delete": [("Microsoft-Windows-Sysmon/Operational", SYS, [23, 26], {}, ())],
    "image_load": [("Microsoft-Windows-Sysmon/Operational", SYS, [7], {}, ())],
    "network_connection": [("Microsoft-Windows-Sysmon/Operational", SYS, [3], {}, ())],
    "dns_query": [("Microsoft-Windows-Sysmon/Operational", SYS, [22], {}, ())],
    "ps_script": [("Microsoft-Windows-PowerShell/Operational", PS, [4104], {}, ())],
    "ps_module": [("Microsoft-Windows-PowerShell/Operational", PS, [4103], {}, ())],
}
SERVICE = {
    "security": "Security", "system": "System", "application": "Application", "windefend": "Microsoft-Windows-Windows Defender/Operational",
    "taskscheduler": "Microsoft-Windows-TaskScheduler/Operational", "bits-client": "Microsoft-Windows-Bits-Client/Operational",
    "codeintegrity-operational": "Microsoft-Windows-CodeIntegrity/Operational", "terminalservices-localsessionmanager": "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    "firewall-as": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", "appxdeployment-server": "Microsoft-Windows-AppXDeploymentServer/Operational",
}
SERVICE_FIELDS = {"Provider_Name": "$provider", "EventID": "$id", "Channel": "$channel", "Level": "$level", "Data": "$any"}
DEFENDER = {"NewValue": "New Value", "OldValue": "Old Value", "ProcessName": "Process Name"}  # as Windows names them


class Skip(Exception):
    pass


def value(op, v):
    """One value -> (operator, value). Backslash escapes *, ? and itself; any other backslash is a backslash."""
    if v is None: return "null", ""
    v = str(v); parts, cur, i = [], "", 0
    while i < len(v):
        c = v[i]
        if c == "\\" and i + 1 < len(v) and v[i + 1] in "*?\\": cur += v[i + 1]; i += 2; continue
        if c in "*?": parts += [cur, c]; cur = ""
        else: cur += c
        i += 1
    parts.append(cur)
    if op in ("contains", "endswith"): parts = [""] + (["*"] if parts[0] or len(parts) == 1 or parts[1] != "*" else []) + (parts if parts[0] or len(parts) == 1 or parts[1] != "*" else parts[1:])
    if op in ("contains", "startswith") and not (len(parts) > 2 and parts[-1] == "" and parts[-2] == "*"): parts += ["*", ""]
    lit, wild = parts[::2], parts[1::2]
    if not wild: return "equals", lit[0]
    if set(wild) == {"*"}:
        if len(wild) == 1: return ("startswith", lit[0]) if not lit[1] else ("endswith", lit[1]) if not lit[0] else ("like", "\0".join(lit))
        if len(wild) == 2 and not lit[0] and not lit[2]: return "contains", lit[1]
        return "like", "\0".join(lit)
    return "re", "(?is)^" + "".join(re.escape(lit[i]) + ({"*": ".*", "?": "."}[wild[i]] if i < len(wild) else "") for i in range(len(lit))) + "$"


def tests(name, raw, fields, missing):
    field, *mods = name.split("|"); vals = raw if isinstance(raw, list) else [raw]
    if field in missing: return ["never"] if vals != [None] else ["always"]
    unknown = set(mods) - {"contains", "startswith", "endswith", "all", "re", "windash", "base64offset", "cidr", "cased"}
    if unknown: raise Skip("modifier " + ",".join(unknown))
    if "windash" in mods:
        if "all" in mods: raise Skip("windash with all")
        vals = [re.sub(r"(^|\s)[-/](?=\w)", lambda m: m[1] + d, str(v), count=1) for v in vals for d in "-/\u2013\u2014\u2015"]
    if "base64offset" in mods: vals = [base64.b64encode(b" " * o + str(v).encode())[(0, 2, 3)[o]: (None, -3, -2)[(len(str(v).encode()) + o) % 3]].decode() for v in vals for o in range(3)]
    f = fields.get(field, field); every = "all" in mods; op = next((m for m in mods if m in ("contains", "startswith", "endswith", "re", "cidr")), "equals"); by = collections.OrderedDict()
    for v in vals:
        o, x = (op, str(v)) if op in ("re", "cidr") else value(op, v)
        if o == "re":
            if re.search(r"\(\?[=!<]|\\[1-9]", x): raise Skip("look-around")
        by.setdefault(o + ("!" if "cased" in mods and o != "re" else ""), []).append(x)
    T = [[f, o, every, x] for o, x in by.items()]
    return T[0] if len(T) == 1 else ["and" if every else "or", *T]


def selection(x, fields, missing):
    if isinstance(x, dict):
        T = [tests(k, v, fields, missing) for k, v in x.items()]; return T[0] if len(T) == 1 else ["and", *T]
    if isinstance(x, list) and all(isinstance(y, dict) for y in x): return ["or", *[selection(y, fields, missing) for y in x]]
    vals = x if isinstance(x, list) else [x]; T = [tests("$any|contains", v, {}, ()) for v in vals]; return ["or", *T]


def condition(text, S):
    tok = re.findall(r"\(|\)|[^\s()]+", text); pos = 0
    def peek(): return tok[pos].lower() if pos < len(tok) else None
    def take():
        nonlocal pos; pos += 1; return tok[pos - 1]
    def many(word, low):
        n = [low()]
        while peek() == word: take(); n.append(low())
        return n[0] if len(n) == 1 else [word, *n]
    def expr(): return many("or", term)
    def term(): return many("and", factor)
    def factor():
        t = take()
        if t == "(":
            e = expr(); assert take() == ")"; return e
        if t.lower() == "not": return ["not", factor()]
        if t.lower() in ("1", "all", "any") and peek() == "of":
            take(); p = take(); names = [n for n in S if not n.startswith("_")] if p == "them" else [n for n in S if re.fullmatch(p.replace("*", ".*"), n)]
            if not names: raise Skip("no selection " + p)
            return ["and" if t.lower() == "all" else "or", *[S[n] for n in names]]
        return S[t]
    e = expr()
    if pos != len(tok): raise Skip("condition " + text)
    return e


def simplify(n):
    if n[0] in ("never", "always"): return n
    if n[0] == "not": x = simplify(n[1]); return {"never": ["always"], "always": ["never"]}.get(x[0], ["not", x])
    if n[0] in ("and", "or") and (len(n) != 4 or not isinstance(n[2], bool)):
        dead, idle = ("never", "always") if n[0] == "and" else ("always", "never"); out = []
        for c in map(simplify, n[1:]):
            if c[0] == dead: return [dead]
            if c[0] == idle: continue
            out += c[1:] if c[0] == n[0] and (len(c) != 4 or not isinstance(c[2], bool)) else [c]
        return [idle] if not out else out[0] if len(out) == 1 else [n[0], *out]
    return n


def numbers(n):
    """The event numbers a rule can match, or None when it does not say."""
    if n[0] == "$id" and n[1] == "equals": return set(map(int, n[3]))
    if n[0] == "and" and not isinstance(n[2], bool): S = [s for s in map(numbers, n[1:]) if s is not None]; return set.intersection(*S) if S else None
    if n[0] == "or" and not isinstance(n[2], bool): S = [numbers(c) for c in n[1:]]; return None if None in S else set.union(*S)
    return None


def main():
    root, tag, out = sys.argv[1:4]; R, why = [], collections.Counter()
    for f in sorted(glob.glob(os.path.join(root, "rules", "windows", "**", "*.yml"), recursive=True)):
        r = yaml.safe_load(open(f, encoding="utf8")); ls = r["logsource"]
        if r.get("level") not in ("high", "critical") or r.get("status") not in ("stable", "test"): continue
        cat, svc = ls.get("category"), ls.get("service")
        where = CATEGORY.get(cat) or ([(SERVICE[svc], None, None, {**SERVICE_FIELDS, **(DEFENDER if svc == "windefend" else {})}, ())] if not cat and svc in SERVICE else None)
        if not where: why[f"source {cat or svc}"] += 1; continue
        on = []
        try:
            for channel, provider, ids, fields, missing in where:
                S = {k: selection(v, fields, missing) for k, v in r["detection"].items() if k not in ("condition", "timeframe")}; c = r["detection"]["condition"]
                e = simplify(["or", *[condition(x, S) for x in (c if isinstance(c, list) else [c])]])
                if e[0] == "never": continue
                if e[0] == "always": raise Skip("matches everything")
                n = ids or sorted(numbers(e) or ())
                if not n: raise Skip("no event number")
                on.append({"channel": channel, **({"provider": provider} if provider else {}), "ids": n, "when": e})
        except Skip as x: why[str(x)] += 1; continue
        if on: R.append({"id": r["id"], "title": r["title"], "level": r["level"], "author": re.sub(r"\s+", " ", str(r["author"])).strip(), "link": f"https://github.com/SigmaHQ/sigma/blob/{tag}/" + os.path.relpath(f, root).replace("\\", "/"),
                         "techniques": [t[7:].upper() for t in r.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)], "on": on})
    head = {"source": "SigmaHQ", "version": tag, "license": "Detection Rule License 1.1", "licenseUrl": "https://github.com/SigmaHQ/Detection-Rule-License"}
    with open(out, "wb") as h, gzip.GzipFile("", "wb", 9, h, mtime=0) as z:
        z.write((json.dumps(head, ensure_ascii=False)[:-1] + ', "rules": [\n' + ",\n".join(json.dumps(x, ensure_ascii=False, separators=(",", ":")) for x in R) + "\n]}\n").encode())
    print(len(R), "rules;", "left out:", dict(why.most_common()))


if __name__ == "__main__": main()
