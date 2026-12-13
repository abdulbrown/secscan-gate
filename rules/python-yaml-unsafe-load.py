import yaml


def parse_unsafe_default(text: str):
    # ruleid: python-yaml-unsafe-load
    return yaml.load(text)


def parse_unsafe_loader(text: str):
    # ruleid: python-yaml-unsafe-load
    return yaml.load(text, Loader=yaml.UnsafeLoader)


def parse_safe(text: str):
    # ok: python-yaml-unsafe-load
    return yaml.safe_load(text)
