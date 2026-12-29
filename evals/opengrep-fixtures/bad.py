import httpx
import jwt
import marshal
import tempfile
import yaml


def bad(fn, data, url, tok):
    try:
        fn()
    except:
        pass
    yaml.load(data)
    httpx.get(url)
    marshal.loads(data)
    jwt.decode(tok, options={"verify_signature": False})
    tempfile.mktemp()
