def http_get(url, limit=10_000_000):
    req = urllib.request.Request(url, headers={"User-Agent": "dnscrypt-gui"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = resp.read(limit + 1)
    if len(data) > limit:
        raise OSError("response too large")
    return data


def save_atomic(path, data):
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def fetch_sources(sources, dest):
    ok, errors = [], []
    os.makedirs(dest, exist_ok=True)
    for name, urls, key, cache_file in sources:
        last = "no usable URL"
        for url in urls:
            try:
                data = http_get(url)
                sig = http_get(url + ".minisig").decode("utf-8")
                check_signature(data, sig, key)
            except (OSError, ValueError, VerifyError) as e:
                last = f"{url.split('/')[2]}: {e}"
                continue
            save_atomic(os.path.join(dest, cache_file), data)
            save_atomic(os.path.join(dest, cache_file + ".minisig"), sig.encode())
            ok.append(name)
            break
        else:
            errors.append(f"{name}: {last}")
    return ok, errors
