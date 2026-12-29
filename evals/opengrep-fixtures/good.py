def good(fn):
    try:
        fn()
    except ValueError:
        pass
