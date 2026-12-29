import httpx
import jwt
import tarfile
import tempfile
import yaml


def good(fn, data, url, tok, key, cur, resp, name):
    try:
        fn()
    except ValueError:
        pass
    yaml.safe_load(data)
    httpx.get(url, timeout=5)
    jwt.decode(tok, key=key, algorithms=["HS256"])
    tempfile.NamedTemporaryFile()
    cur.execute("SELECT id FROM users WHERE name = %s", (name,))
    with tarfile.open("a.tar") as tf:
        tf.extractall("/tmp/out", filter="data")
    resp.set_cookie("sid", tok, httponly=True)
