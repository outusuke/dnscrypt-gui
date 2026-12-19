def quote(v):
    if "'" not in v:
        return f"'{v}'"
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def toml_list(items):
    return "[" + ", ".join(quote(i) for i in items) + "]"


def set_key(text, key, literal):
    line = f"{key} = {literal}"
    m = re.search(r"^\[", text, re.M)
    idx = m.start() if m else len(text)
    for pattern in (rf"^{re.escape(key)}\s*=.*$", rf"^#\s*{re.escape(key)}\s*=.*$"):
        rx = re.compile(pattern, re.M)
        if rx.search(text[:idx]):
            return rx.sub(lambda m: line, text[:idx], count=1) + text[idx:]
    # top-level keys have to precede the first [section]
    if idx == len(text) and text and not text.endswith("\n"):
        text += "\n"
        idx += 1
    return text[:idx] + line + "\n" + text[idx:]


def check_problem(out):
    for line in reversed(out.splitlines()):
        m = re.search(r"\[(?:FATAL|ERROR|CRITICAL)\]\s*(.*)", line)
        if m:
            return m.group(1)
    return out.splitlines()[-1] if out else "the check failed"

def merge_logs(old, new, cap=5000):
    if not old:
        return new
    if not new:
        return old
    last = old[-1]
    for i in range(len(new) - 1, -1, -1):
        if new[i] == last and (i == 0 or len(old) < 2 or new[i - 1] == old[-2]):
            merged = old + new[i + 1:]
            return merged[-(cap // 2):] if len(merged) > cap else merged
    return new


def value_end(text, i):
    depth, q = 0, None
    while i < len(text):
        c = text[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = None
        elif c in "'\"":
            q = c
        elif c == "#":
            j = text.find("\n", i)
            i = len(text) if j < 0 else j
            continue
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def set_routes(text, routes):
    body = ",\n".join(f"    {{ server_name = {quote(r['server_name'])}, via = {toml_list(r['via'])} }}"
                      for r in routes)
    line = f"routes = [\n{body},\n]" if routes else "routes = []"
    sec = re.search(r"^\[anonymized_dns\][^\n]*(\n|$)", text, re.M)
    if not sec:
        return text.rstrip("\n") + f"\n\n[anonymized_dns]\n{line}\n"
    nxt = re.compile(r"^\[", re.M).search(text, sec.end())
    m = re.compile(r"^routes\s*=\s*", re.M).search(text, sec.end(), nxt.start() if nxt else len(text))
    if not m:
        head = sec.group(0) if sec.group(0).endswith("\n") else sec.group(0) + "\n"
        return text[:sec.start()] + head + line + "\n" + text[sec.end():]
    stop = value_end(text, m.end()) if text.startswith("[", m.end()) else text.find("\n", m.end())
    return text[:m.start()] + line + text[len(text) if stop < 0 else stop:]

def remove_sources(text, names):
    if not text.endswith("\n"):
        text += "\n"
    for name in names:
        n = re.escape(name)
        rx = re.compile(rf"^[ \t]*\[sources\.(?:{n}|'{n}'|\"{n}\")\][^\n]*\n(?:(?![ \t]*\[)[^\n]*\n)*", re.M)
        text = rx.sub("", text, count=1)
    return text


def set_section_key(text, section, key, literal):
    line = f"{key} = {literal}"
    sec = re.search(rf"^\[{re.escape(section)}\][^\n]*(\n|$)", text, re.M)
    if not sec:
        return text.rstrip("\n") + f"\n\n[{section}]\n{line}\n"
    nxt = re.compile(r"^\[", re.M).search(text, sec.end())
    end = nxt.start() if nxt else len(text)
    for pattern in (rf"^{re.escape(key)}\s*=.*$", rf"^#\s*{re.escape(key)}\s*=.*$"):
        m = re.compile(pattern, re.M).search(text, sec.end(), end)
        if m:
            return text[:m.start()] + line + text[m.end():]
    head = sec.group(0) if sec.group(0).endswith("\n") else sec.group(0) + "\n"
    return text[:sec.start()] + head + line + "\n" + text[sec.end():]
