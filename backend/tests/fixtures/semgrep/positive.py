import hashlib
import os
import pickle
import subprocess
import yaml


def bad_sql(cursor, user_id: str):
    cursor.execute(f"SELECT * FROM users WHERE id = '{user_id}'")


def bad_subprocess(cmd: str):
    subprocess.run(cmd, shell=True)


def bad_eval(expr: str):
    return eval(expr)


def bad_deserialization(raw: bytes, yml: str):
    obj = pickle.loads(raw)
    cfg = yaml.load(yml, Loader=yaml.FullLoader)
    return obj, cfg


def bad_hash(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def bad_path(base_dir: str, filename: str) -> str:
    with open(os.path.join(base_dir, filename), "r", encoding="utf-8") as f:
        return f.read()
