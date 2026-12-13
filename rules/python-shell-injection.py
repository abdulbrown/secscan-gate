import subprocess


def run_unsafe(user_arg: str) -> None:
    cmd = f"echo {user_arg}"
    # ruleid: python-shell-injection
    subprocess.run(cmd, shell=True, check=False)


def run_safe_list(user_arg: str) -> None:
    # ok: python-shell-injection
    subprocess.run(["echo", user_arg], shell=False, check=False)


def run_constant_command() -> None:
    # ok: python-shell-injection
    subprocess.run("echo constant", shell=True, check=False)
