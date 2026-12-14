"""
Product brand: name, logo, colour. One folder rebrands the whole product (UI, tab title,
sign-in page, API title, e-mail subjects, reports).

  branding/brand.example/   public edition, committed
  branding/brand.local/     in-house edition, git-ignored; wins when it has a brand.json

In the containers the folder is mounted at /app/branding.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

_ROOTS = (Path(__file__).resolve().parents[3] / "branding", Path("/app/branding"))
_DEFAULTS = {
    "name": "FarmSight",
    "name_ar": "",
    "short_name": "FarmSight",
    "slug": "farmsight",
    "tagline": "",
    "tagline_ar": "",
    "logo": "logo.svg",
    "favicon": "",     # browser-tab icon; empty = the logo
    "theme": "",       # optional CSS file overriding colour tokens; empty = built-in look
    "theme_color": "#171512",
}
_FILE_KEYS = ("logo", "favicon", "theme", "art")
_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".css": "text/css"}


def brand_dir() -> Path | None:
    for root in _ROOTS:
        for name in ("brand.local", "brand.example"):
            if (root / name / "brand.json").is_file():
                return root / name
    return None


@lru_cache(maxsize=1)
def brand() -> dict:
    folder = brand_dir()
    data = dict(_DEFAULTS)
    if folder:
        data.update(json.loads((folder / "brand.json").read_text(encoding="utf-8")))
    data["name_ar"] = data.get("name_ar") or data["name"]
    data["tagline_ar"] = data.get("tagline_ar") or data["tagline"]
    return data


def title() -> str:
    """'Name - الاسم' for browser tabs, as the sign-in page shows it."""
    b = brand()
    return f"{b['name']} - {b['name_ar']}" if b["name_ar"] != b["name"] else b["name"]


def public() -> dict:
    """What the browser needs: names, title, which optional files exist."""
    b = brand()
    return {k: b[k] for k in ("name", "name_ar", "short_name", "slug", "tagline", "tagline_ar", "theme_color")} | {
        "title": title(), "theme": file_path("theme") is not None, "art": file_path("art") is not None}


def file_path(key: str) -> Path | None:
    """The brand folder's file named by brand.json[key], kept inside the brand folder."""
    if key not in _FILE_KEYS:
        return None
    folder = brand_dir()
    name = brand().get(key) or ("" if key != "favicon" else brand().get("logo", ""))
    if not folder or not name:
        return None
    path = (folder / name).resolve()
    return path if path.is_file() and folder.resolve() in path.parents else None


def media_type(path: Path) -> str:
    return _TYPES.get(path.suffix.lower(), "application/octet-stream")
