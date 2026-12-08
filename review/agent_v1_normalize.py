from urllib.parse import unquote


def url_normalize(s):
    current = s
    try:
        for _ in range(5):
            decoded = unquote(current, errors="replace")
            if decoded == current:
                break
            current = decoded
        return current.lower()
    except Exception:
        return str(s).lower()
