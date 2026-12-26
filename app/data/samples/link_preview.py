import html

import requests


def fetch_page(form):
    url = form["url"]
    response = requests.get(url, timeout=5)
    return response.text[:2000]


def fetch_avatar(user_id):
    url = f"https://avatars.example.com/{int(user_id)}.png"
    response = requests.get(url, timeout=5, allow_redirects=False)
    return response.content


def render_comment(author, text):
    name = html.escape(author)
    return f"<article><h3>{name}</h3><p>{text}</p></article>"


def render_badge(label):
    safe_label = html.escape(label)
    return f"<span class='badge'>{safe_label}</span>"
