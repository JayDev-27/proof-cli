"""Intentionally vulnerable file for trying Proof out.

Try it:
    cp examples/vulnerable_app.py app.py
    git add app.py
    proof scan --mode staged --no-ai --no-deps
"""
import os

DEBUG = True


def search_users(request):
    name = request.GET["name"]
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return cursor.fetchall()


def run_backup(request):
    folder = request.GET["folder"]
    os.system(f"tar -cvf backup.tar {folder}")


def load_config(raw_yaml):
    import yaml
    return yaml.load(raw_yaml)


AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
