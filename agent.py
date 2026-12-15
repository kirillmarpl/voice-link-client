import json
import os
from pathlib import Path
import time

import requests

from websockets.sync.client import connect

STATE = Path(os.environ["STATE_DIRECTORY"])
SECRET = Path(os.environ["CREDENTIALS_DIRECTORY"], "agent.key").read_text().strip()
ACCOUNT = STATE / "account.json"
API = "https://api.openai.com/v1"
TOKEN = "https://auth.openai.com/api/accounts/oauth/token"
BRIDGE = os.environ["VOICE_BRIDGE"]
if not BRIDGE.startswith("wss://") or not SECRET:
    raise ValueError("A secure WebSocket and a non-empty credential are required")
os.umask(0o077)
SCOPE = "chatgpt.tokens.use.direct"
LIMIT = "Сейчас нет доступа к лимиту подписки. Попробуй позже."
ERROR = "Не получилось получить ответ. Попробуй ещё раз."
HTTP = requests.Session()
NAME = os.environ.get("VOICE_NAME", "").strip()
PROMPT = (
    "Ты голосовой помощник. На простые вопросы отвечай одной короткой фразой. "
    "Когда просят подробности, объясняй развёрнуто. Говори по-русски естественно, "
    "без разметки и ссылок, до 450 знаков. У тебя нет доступа к устройствам, "
    "общей истории ChatGPT и внешним действиям. Не выдумывай выполненные действия."
)
if NAME:
    PROMPT += f" Тебя зовут {NAME}. Не представляйся в каждой реплике."


def authorization():
    account = json.loads(ACCOUNT.read_text())
    if SCOPE not in account["scope"].split():
        raise PermissionError
    if account["expires_at"] < time.time() + 120:
        response = requests.post(TOKEN, data={
            "grant_type": "refresh_token", "client_id": account["client_id"],
            "refresh_token": account["refresh_token"], "resource": API,
        }, timeout=6, allow_redirects=False)
        response.raise_for_status()
        fresh = response.json()
        account.update(id_token=fresh.get("id_token") or account.get("id_token"),
                       access_token=fresh["access_token"],
                       refresh_token=fresh.get("refresh_token") or account["refresh_token"],
                       scope=fresh.get("scope", account["scope"]),
                       expires_at=time.time() + int(fresh["expires_in"]))
        pending = ACCOUNT.with_suffix(".new")
        pending.write_text(json.dumps(account))
        pending.replace(ACCOUNT)
        if SCOPE not in account["scope"].split():
            raise PermissionError
    return {"Authorization": "Bearer " + account["access_token"]}


def generate(messages):
    headers = authorization()
    model = (STATE / "model").read_text().strip()
    if not model:
        raise PermissionError
    deadline = time.monotonic() + 23
    with HTTP.post(API + "/responses", headers=headers, json={
        "model": model, "input": messages, "instructions": PROMPT,
        "stream": True, "store": False,
    }, stream=True, allow_redirects=False, timeout=(3, 12)) as r:
        if r.status_code in (401, 403, 429):
            raise PermissionError
        r.raise_for_status()
        lines = r.iter_lines(chunk_size=128)
        for line in lines:
            if time.monotonic() > deadline:
                raise TimeoutError
            if not line.startswith(b"data: "):
                continue
            event = json.loads(line[6:])
            kind = event.get("type")
            response = event.get("response") or {}
            if kind == "response.completed":
                text = " ".join(
                    part["text"] for item in response["output"] if item["type"] == "message"
                    for part in item["content"] if part["type"] == "output_text"
                ).strip()
                if text:
                    # После завершения дочитываем поток для повторного использования соединения.
                    try:
                        for _ in lines:
                            if time.monotonic() > deadline:
                                break
                    except requests.RequestException:
                        pass
                    return text[:950]
                break
            if kind in ("response.failed", "response.incomplete", "error"):
                code = (response.get("error") or event).get("code", "")
                if code.startswith("subscription_sharing_"):
                    raise PermissionError
                break
    raise RuntimeError


def serve():
    session, history, last = None, [], 0
    with connect(BRIDGE, additional_headers={"Authorization": "Bearer " + SECRET},
                 proxy=None, max_size=8192, compression=None, open_timeout=10,
                 ping_interval=45, ping_timeout=20) as ws:
        while True:
            try:
                job = json.loads(ws.recv(timeout=60))
            except TimeoutError:
                if time.monotonic() - last > 600:
                    history.clear()
                continue
            if session != job["session"] or time.monotonic() - last > 600:
                history.clear()
            session = job["session"]
            last = time.monotonic()
            text = job["text"]
            if text in ("забудь разговор", "начать заново"):
                history.clear()
                answer = "Начнём заново."
            else:
                turn = {"role": "user", "content": text}
                try:
                    answer = generate(history + [turn])
                    history.extend([turn, {"role": "assistant", "content": answer}])
                    history = history[-8:]
                except PermissionError:
                    answer = LIMIT
                except Exception:
                    answer = ERROR
            ws.send(json.dumps({"key": job["key"], "answer": answer}, ensure_ascii=False))


if __name__ == "__main__":
    while True:
        try:
            serve()
        except Exception as error:
            print("Связь приостановлена:", type(error).__name__, flush=True)
        time.sleep(30)
