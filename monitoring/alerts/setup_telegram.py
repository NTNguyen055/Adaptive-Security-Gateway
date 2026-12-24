"""Interactive setup for the ASG Operations bot on the application host."""
import getpass
import http.client
import json
import os
from pathlib import Path
import re
import sys
import urllib.parse


def call(token, method, **fields):
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=10)
    try:
        conn.request("POST", "/bot" + token + "/" + method, urllib.parse.urlencode(fields),
                     {"Content-Type": "application/x-www-form-urlencoded"})
        response = conn.getresponse()
        if response.status != 200:
            raise SystemExit(f"{method} HTTP {response.status}. Check token, chat ID and /start.")
        return json.loads(response.read())["result"]
    except Exception:
        raise SystemExit(f"{method} failed. Check Telegram connectivity.") from None
    finally:
        conn.close()


def main():
    if not sys.stdin.isatty() or os.getuid() == 0 or Path.home() != Path("/home/ubuntu"):
        raise SystemExit("Run interactively as ubuntu.")
    path = Path.home() / "appointment-web" / "asg-operations.env"
    if path.exists():
        raise SystemExit("Existing file left unchanged.")
    token = getpass.getpass("Operations bot token: ").strip()
    if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]{20,}", token):
        raise SystemExit("Invalid token format.")
    bot = call(token, "getMe")
    if bot["username"].lower() != "asg_operations_alert_bot":
        raise SystemExit("Wrong bot. No changes.")
    chat = getpass.getpass("Recipient chat ID: ").strip()
    if not re.fullmatch(r"-?[1-9][0-9]*", chat) or int(chat) == bot["id"]:
        raise SystemExit("Use the recipient chat ID, not the bot ID.")
    target = call(token, "getChat", chat_id=chat)
    if target["id"] != int(chat):
        raise SystemExit("Unexpected recipient.")
    print("Recipient:", target["type"], target.get("title") or target.get("first_name"))
    if input("Save for this recipient? [yes/no] ") != "yes":
        raise SystemExit("Cancelled.")
    os.umask(0o077)
    with path.open("x", encoding="ascii") as out:
        out.write(f"ASG_TELEGRAM_TOKEN={token}\nASG_TELEGRAM_CHAT={chat}\n")
    print("ASG Operations verified and saved. No message sent.")


if __name__ == "__main__":
    main()
