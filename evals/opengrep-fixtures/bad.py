import httpx
import jwt
import marshal
import tarfile
import tempfile
import yaml


def bad(fn, data, url, tok, cur, resp, name):
    try:
        fn()
    except:
        pass
    yaml.load(data)
    httpx.get(url)
    marshal.loads(data)
    jwt.decode(tok, options={"verify_signature": False})
    tempfile.mktemp()
    cur.execute("SELECT * FROM users WHERE name = %s" % name)
    with tarfile.open("a.tar") as tf:
        tf.extractall("/tmp/out")
    resp.set_cookie("sid", tok, httponly=False)
