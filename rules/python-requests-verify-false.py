def fetch_unsafe(requests_mod, url: str):
    # ruleid: python-requests-verify-false
    return requests_mod.get(url, verify=False)


def fetch_safe(requests_mod, url: str):
    # ok: python-requests-verify-false
    return requests_mod.get(url, verify=True)
