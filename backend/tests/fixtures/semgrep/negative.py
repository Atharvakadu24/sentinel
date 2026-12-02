import hashlib
import json
import subprocess
from pathlib import Path
import yaml


def safe_sql(cursor, user_id: str):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))


def safe_subprocess(target: str):
    subprocess.run(["echo", target], shell=False, check=True)


def safe_parse(raw: str):
    return json.loads(raw)


def safe_yaml(yml: str):
    a = yaml.load(yml, Loader=yaml.SafeLoader)
    b = yaml.load(yml, yaml.SafeLoader)
    c = yaml.load(yml, yaml.CSafeLoader)
    return a, b, c


def safe_hash(data: bytes) -> str:
    non_sec = hashlib.md5(data, usedforsecurity=False).hexdigest()
    sec = hashlib.sha256(data).hexdigest()
    return f"{non_sec}:{sec}"


def safe_path(base_dir: Path, filename: str) -> str:
    resolved = (base_dir / filename).resolve()
    if not resolved.is_relative_to(base_dir.resolve()):
        raise ValueError("Invalid path")
    return resolved.read_text(encoding="utf-8")
