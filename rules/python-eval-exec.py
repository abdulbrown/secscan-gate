import ast


def evaluate_unsafe(expr: str) -> object:
    # ruleid: python-eval-exec
    return eval(expr)


def execute_unsafe(code: str) -> None:
    # ruleid: python-eval-exec
    exec(code)


def evaluate_safe(expr: str) -> object:
    # ok: python-eval-exec
    return ast.literal_eval(expr)
