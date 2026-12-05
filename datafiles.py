"""Load the JSON reference files in data/ once and keep them in memory."""
import json
from functools import lru_cache
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent / "data"


@lru_cache(maxsize=None)
def load(name: str) -> dict:
    with open(DATA_DIR / name, encoding="utf-8") as f:
        return json.load(f)


def annexure() -> dict:
    return load("certin_annexure1.json")


def incident_types() -> list[dict]:
    return annexure()["incident_types"]


def form_fields() -> dict:
    return load("certin_form_fields.json")


def playbooks() -> dict:
    return load("playbooks.json")


def playbook_for(type_id: str) -> dict:
    books = playbooks()["playbooks"]
    return books.get(type_id) or books["other"]
