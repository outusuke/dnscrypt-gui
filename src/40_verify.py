class VerifyError(Exception):
    pass


class VerifyUnavailable(Exception):
    pass


def _b64(text):
    text = text.strip()
    return base64.b64decode(text + "=" * (-len(text) % 4), validate=True)


def parse_minisign_key(key):
    try:
        raw = _b64(key)
    except ValueError:
        raise VerifyError("the minisign_key in your config is not valid base64")
    if len(raw) != 42 or raw[:2] != b"Ed":
        raise VerifyError("the minisign_key in your config uses an unsupported format")
    return raw[2:10], raw[10:]


def parse_minisig(text):
    lines = [l.rstrip("\r") for l in text.split("\n")]
    prefix = "trusted comment: "
    try:
        sig, gsig = _b64(lines[1]), _b64(lines[3])
        trusted = lines[2]
    except (IndexError, ValueError):
        raise VerifyError("the signature file is malformed")
    if len(sig) != 74 or sig[:2] not in (b"Ed", b"ED") or len(gsig) != 64 or not trusted.startswith(prefix):
        raise VerifyError("the signature file is malformed")
    return sig[:2], sig[2:10], sig[10:], trusted[len(prefix):], gsig


def ed25519_verify(pub, sig, msg):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        pass
    else:
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except InvalidSignature:
            return False
    try:
        from nacl.exceptions import BadSignatureError
        from nacl.signing import VerifyKey
    except ImportError:
        raise VerifyUnavailable()
    try:
        VerifyKey(pub).verify(msg, sig)
        return True
    except BadSignatureError:
        return False


def cli_verify(data, sig_text, key):
    binary = shutil.which("minisign")
    if not binary:
        raise VerifyUnavailable()
    with tempfile.TemporaryDirectory() as d:
        mp, sp = os.path.join(d, "list"), os.path.join(d, "list.minisig")
        with open(mp, "wb") as f:
            f.write(data)
        with open(sp, "w") as f:
            f.write(sig_text)
        return subprocess.run([binary, "-V", "-q", "-P", key, "-m", mp, "-x", sp],
                              capture_output=True, timeout=30).returncode == 0


def check_signature(data, sig_text, key):
    key_id, pub = parse_minisign_key(key)
    algo, sig_id, sig, comment, gsig = parse_minisig(sig_text)
    if sig_id != key_id:
        raise VerifyError(f"signed with key {sig_id[::-1].hex().upper()}, "
                          f"but your config trusts {key_id[::-1].hex().upper()}")
    message = hashlib.blake2b(data, digest_size=64).digest() if algo == b"ED" else data
    try:
        ok = ed25519_verify(pub, sig, message) and ed25519_verify(pub, gsig, sig + comment.encode())
    except VerifyUnavailable:
        ok = cli_verify(data, sig_text, key)
    if not ok:
        raise VerifyError("the signature does not match, so the list may have been tampered with")


def verification_available():
    for mod in ("cryptography.hazmat.primitives.asymmetric.ed25519", "nacl.signing"):
        try:
            importlib.import_module(mod)
            return True
        except ImportError:
            pass
    return shutil.which("minisign") is not None
