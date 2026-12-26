import base64
import pickle
import shlex
import subprocess

import yaml


def ping_host(host):
    command = f"ping -c 1 {host}"
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


def folder_size(folder):
    command = "du -sh -- " + shlex.quote(folder)
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


def load_session(cookie):
    raw = base64.b64decode(cookie)
    return pickle.loads(raw)


def load_settings(text):
    settings = yaml.load(text, Loader=yaml.SafeLoader)
    return settings or {}
