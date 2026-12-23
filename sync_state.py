import json
import os
from datetime import datetime
from typing import Optional

STATE_FILE = "sync_state.json"


def _load_state() -> dict:
    if not os.path.exists(STATE_FILE):
        return {}

    with open(STATE_FILE, "r") as file:
        return json.load(file)


def _save_state(state: dict) -> None:
    with open(STATE_FILE, "w") as file:
        json.dump(state, file, indent=2)


def get_last_sync(company: str) -> Optional[datetime]:
    state = _load_state()
    timestamp = state.get(company)

    if not timestamp:
        return None

    return datetime.fromisoformat(timestamp)


def set_last_sync(company: str, timestamp: datetime) -> None:
    state = _load_state()
    state[company] = timestamp.isoformat()
    _save_state(state)
