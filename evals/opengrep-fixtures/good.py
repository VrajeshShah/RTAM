import httpx
import jwt
import tempfile
import yaml


def good(fn, data, url, tok, key):
    try:
        fn()
    except ValueError:
        pass
    yaml.safe_load(data)
    httpx.get(url, timeout=5)
    jwt.decode(tok, key=key, algorithms=["HS256"])
    tempfile.NamedTemporaryFile()
