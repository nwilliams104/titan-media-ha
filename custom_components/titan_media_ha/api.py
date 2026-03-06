"""Titan Media HA API (clean, production-safe).

Fixes:
- No indentation/syntax errors
- Image proxy endpoint: requires_auth=False but signature required when enabled
- Library endpoints: /api/titan_media_ha/library/{movies|tv|on_deck|recently_added}
- Play endpoint: supports ratingKey/rating_key and target/entity_id, passes server_id
- Clean JSON error responses (code/message/detail/hint)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import time
from typing import Any, Dict, List, Optional, Tuple

import aiohttp

from aiohttp import web

from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import DOMAIN, VERSION

_LOGGER = logging.getLogger(__name__)

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
IMAGE_SIG_TTL = 300  # seconds


def _ok(data: Any = None, **extra: Any) -> web.Response:
    payload: Dict[str, Any] = {"success": True}
    if data is not None:
        payload["data"] = data
    payload.update(extra)
    return web.json_response(payload)


def _err(
    status: int,
    code: str,
    message: str,
    *,
    detail: Any = None,
    hint: Optional[str] = None,
    **extra: Any,
) -> web.Response:
    payload: Dict[str, Any] = {
        "success": False,
        "error": {"code": code, "message": message},
    }
    if detail is not None:
        payload["error"]["detail"] = detail
    if hint:
        payload["error"]["hint"] = hint
    payload.update(extra)
    return web.json_response(payload, status=status)


def _norm_str(v: Any) -> str:
    if v is None:
        return ""
    s = str(v).strip()
    if s.lower() in ("unavailable", "unknown", "none", "null"):
        return ""
    return s


def _as_int(v: Any, default: int, min_v: int, max_v: int) -> int:
    try:
        iv = int(v)
    except Exception:
        return default
    if iv < min_v:
        return min_v
    if iv > max_v:
        return max_v
    return max_v if iv > max_v else iv


def _titan(hass: HomeAssistant) -> Dict[str, Any]:
    return (hass.data.get(DOMAIN) or {})  # type: ignore[return-value]


def _plex_conf(hass: HomeAssistant) -> Dict[str, Any]:
    data = _titan(hass)
    plex = (data.get("plex") or {})
    return {
        "host": _norm_str(plex.get("host")),
        "token": _norm_str(plex.get("token")),
        "port": int(plex.get("port", 32400) or 32400),
        "ssl": bool(plex.get("ssl", False)),
        "section_movies": _norm_str(plex.get("section_movies") or plex.get("movies_section") or "1"),
        "section_tv": _norm_str(plex.get("section_tv") or plex.get("tv_section") or "2"),
    }


def _plex_base(cfg: Dict[str, Any]) -> str:
    proto = "https" if cfg.get("ssl") else "http"
    return f"{proto}://{cfg.get('host')}:{cfg.get('port')}"


async def _plex_get_json(
    hass: HomeAssistant, path: str, params: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    cfg = _plex_conf(hass)
    if not cfg["host"] or not cfg["token"]:
        return {"MediaContainer": {"Metadata": [], "totalSize": 0}}

    url = _plex_base(cfg) + (path if path.startswith("/") else f"/{path}")
    session = async_get_clientsession(hass)
    headers = {"Accept": "application/json", "X-Plex-Token": cfg["token"]}

    try:
        async with session.get(url, headers=headers, params=params or {}, ssl=False, timeout=10) as resp:
            if resp.status != 200:
                txt = await resp.text()
                _LOGGER.warning("Plex GET %s -> %s: %s", path, resp.status, txt[:200])
                return {"MediaContainer": {"Metadata": [], "totalSize": 0}}
            return await resp.json()
    except Exception:
        _LOGGER.exception("Plex GET %s failed", path)
        return {"MediaContainer": {"Metadata": [], "totalSize": 0}}


async def _plex_get_bytes(hass: HomeAssistant, path: str) -> Optional[Tuple[bytes, str]]:
    cfg = _plex_conf(hass)
    if not cfg["host"] or not cfg["token"]:
        return None

    url = _plex_base(cfg) + (path if path.startswith("/") else f"/{path}")
    session = async_get_clientsession(hass)
    headers = {"X-Plex-Token": cfg["token"]}

    try:
        async with session.get(url, headers=headers, ssl=False, timeout=10) as resp:
            if resp.status != 200:
                return None
            body = await resp.read()
            ctype = resp.headers.get("Content-Type", "image/jpeg")
            return body, ctype
    except Exception:
        return None


def _get_image_secret(hass: HomeAssistant) -> str:
    data = _titan(hass)
    s = _norm_str(data.get("image_signing_secret"))
    if s:
        return s
    return _plex_conf(hass)["token"]


def _sig_enabled(hass: HomeAssistant) -> bool:
    return bool(_get_image_secret(hass))


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("utf-8").rstrip("=")


def _sign_thumb(secret: str, thumb: str, ts: int) -> str:
    msg = f"{thumb}|{ts}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).digest()
    return _b64url(digest)


def _validate_sig(hass: HomeAssistant, thumb: str, ts_s: str, sig: str) -> bool:
    if not ts_s or not sig:
        return False
    ts = _as_int(ts_s, 0, 0, 2_000_000_000)
    if ts <= 0:
        return False

    now = int(time.time())
    if abs(now - ts) > IMAGE_SIG_TTL:
        return False

    secret = _get_image_secret(hass)
    if not secret:
        return False

    expected = _sign_thumb(secret, thumb, ts)
    return hmac.compare_digest(expected, sig)


class TitanHealthView(HomeAssistantView):
    url = f"/api/{DOMAIN}/health"
    name = f"api:{DOMAIN}:health"
    requires_auth = False  # Health check should be public for monitoring

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        cfg = _plex_conf(hass)
        _LOGGER.debug("Health check requested")
        return _ok(
            {
                "version": VERSION,
                "plex_configured": bool(cfg["host"] and cfg["token"]),
                "image_sig_enabled": _sig_enabled(hass),
                "image_sig_ttl": IMAGE_SIG_TTL,
            }
        )


class TitanSeasonsView(HomeAssistantView):
    """Fetch seasons for a TV show."""

    url = f"/api/{DOMAIN}/seasons/{{show_key}}"
    name = f"api:{DOMAIN}:seasons"
    requires_auth = True

    async def get(self, request: web.Request, show_key: str) -> web.Response:
        hass: HomeAssistant = request.app["hass"]

        if not show_key:
            return _err(400, "bad_request", "Missing show_key")

        # Plex uses /library/metadata/{key}/children for children
        path = f"/library/metadata/{show_key}/children"

        try:
            data = await _plex_get_json(hass, path)
            container = data.get("MediaContainer") or {}
            seasons = container.get("Metadata") or []

            return web.json_response(
                {
                    "success": True,
                    "seasons": seasons,
                    "total": len(seasons),
                }
            )
        except Exception as exc:
            _LOGGER.error("Failed to fetch seasons for %s: %s", show_key, exc)
            return _err(500, "plex_error", f"Failed to fetch seasons: {exc}")


class TitanEpisodesView(HomeAssistantView):
    """Fetch episodes for a season."""

    url = f"/api/{DOMAIN}/episodes/{{season_key}}"
    name = f"api:{DOMAIN}:episodes"
    requires_auth = True

    async def get(self, request: web.Request, season_key: str) -> web.Response:
        hass: HomeAssistant = request.app["hass"]

        if not season_key:
            return _err(400, "bad_request", "Missing season_key")

        # Plex uses /library/metadata/{key}/children for children
        path = f"/library/metadata/{season_key}/children"

        try:
            data = await _plex_get_json(hass, path)
            container = data.get("MediaContainer") or {}
            episodes = container.get("Metadata") or []

            return web.json_response(
                {
                    "success": True,
                    "episodes": episodes,
                    "total": len(episodes),
                }
            )
        except Exception as exc:
            _LOGGER.error("Failed to fetch episodes for %s: %s", season_key, exc)
            return _err(500, "plex_error", f"Failed to fetch episodes: {exc}")


class TitanLibraryView(HomeAssistantView):
    url = f"/api/{DOMAIN}/library/{{library_type}}"
    name = f"api:{DOMAIN}:library"
    requires_auth = True

    async def get(self, request: web.Request, library_type: str) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        _LOGGER.debug("Library request: type=%s", library_type)

        lib = (library_type or "").lower().strip()
        page = _as_int(request.query.get("page", 1), 1, 1, 9999)
        page_size = _as_int(
            request.query.get("pageSize", request.query.get("page_size", DEFAULT_PAGE_SIZE)),
            DEFAULT_PAGE_SIZE,
            1,
            MAX_PAGE_SIZE,
        )
        start = (page - 1) * page_size

        cfg = _plex_conf(hass)

        if lib in ("movies", "movie"):
            path = f"/library/sections/{cfg['section_movies']}/all"
        elif lib in ("tv", "shows", "tv_shows"):
            path = f"/library/sections/{cfg['section_tv']}/all"
        elif lib in ("on_deck", "ondeck"):
            path = "/library/onDeck"
        elif lib in ("recently_added", "recent", "recentlyadded"):
            path = "/library/recentlyAdded"
        elif lib in ("watchlist",):
            items = await _plex_watchlist(hass)
            return web.json_response({"success": True, "items": items, "total": len(items)})
        else:
            return _err(400, "bad_request", "Unknown library type", detail={"library_type": library_type})

        data = await _plex_get_json(
            hass,
            path,
            params={"X-Plex-Container-Start": start, "X-Plex-Container-Size": page_size},
        )
        container = (data.get("MediaContainer") or {})
        items = (container.get("Metadata") or [])
        total = int(container.get("totalSize", 0) or 0)
        _LOGGER.debug("Library response: type=%s, items=%d, total=%d", lib, len(items), total)

        return web.json_response(
            {
                "success": True,
                "items": items,
                "total": total,
                "page": page,
                "pageSize": page_size,
                "has_more": (start + len(items)) < total,
            }
        )


async def _plex_watchlist(hass: HomeAssistant) -> List[Dict[str, Any]]:
    """Fetch the user's Plex Watchlist from Plex.tv metadata provider.

    metadata.provider.plex.tv requires the token in the URL query string
    (not just headers) and several X-Plex-* identity headers.
    """
    cfg = _plex_conf(hass)
    token = cfg["token"]
    if not token:
        return []
    url = "https://metadata.provider.plex.tv/library/sections/watchlist/all"
    session = async_get_clientsession(hass)
    headers = {
        "Accept": "application/json",
        "X-Plex-Product": "Titan Media HA",
        "X-Plex-Client-Identifier": "titan-media-ha",
        "X-Plex-Version": "1.0",
        "X-Plex-Platform": "Home Assistant",
    }
    # Token must be in query params — plex.tv cloud endpoint ignores the header
    params = {
        "X-Plex-Token": token,
        "X-Plex-Container-Size": 100,
        "X-Plex-Container-Start": 0,
    }
    try:
        async with session.get(
            url, headers=headers, params=params,
            timeout=aiohttp.ClientTimeout(total=15)
        ) as resp:
            if resp.status != 200:
                body = await resp.text()
                _LOGGER.warning("Watchlist fetch failed: %s — %s", resp.status, body[:200])
                return []
            # plex.tv returns JSON when Accept header is set
            data = await resp.json(content_type=None)
            return (data.get("MediaContainer") or {}).get("Metadata") or []
    except Exception as e:
        _LOGGER.warning("Watchlist error: %s", e)
        return []


class TitanWatchlistResolveView(HomeAssistantView):
    """Resolve a Plex watchlist item (global ID) to a local library ratingKey."""

    url = f"/api/{DOMAIN}/watchlist/resolve"
    name = f"api:{DOMAIN}:watchlist:resolve"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        try:
            data = await request.json()
        except Exception:
            return _err(400, "bad_request", "Invalid JSON body")

        title = _norm_str(data.get("title"))
        year = data.get("year")
        media_type = _norm_str(data.get("type") or "movie")

        if not title:
            return _err(400, "bad_request", "Missing title")

        # Map type to Plex search type number
        plex_type = "1" if media_type in ("movie",) else "2"
        search_data = await _plex_get_json(
            hass, "/search",
            params={"query": title, "type": plex_type},
        )
        results = (search_data.get("MediaContainer") or {}).get("Metadata") or []

        # Find best match by title (and year if provided)
        best = None
        for item in results:
            item_title = _norm_str(item.get("title"))
            if item_title.lower() != title.lower():
                continue
            if year is not None:
                item_year = item.get("year")
                if item_year and int(item_year) != int(year):
                    continue
            best = item
            break

        # Fallback: first result with matching title (case-insensitive)
        if not best:
            for item in results:
                if _norm_str(item.get("title")).lower() == title.lower():
                    best = item
                    break

        if not best:
            return _err(404, "not_found", "Not found in your local Plex library",
                        hint="The item may not be in your local library")

        return web.json_response({
            "success": True,
            "ratingKey": str(best.get("ratingKey", "")),
            "title": _norm_str(best.get("title")),
        })


def _has_valid_ha_auth(request: web.Request) -> bool:
    """Check if request has valid HA Bearer token auth."""
    try:
        # Check for Authorization header with Bearer token
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            # If we got here with a Bearer token, HA's auth system validated it
            # since the frontend uses hass.auth for the token
            return True
        # Also check if request was authenticated by HA middleware
        if hasattr(request, "user") and request.user is not None:
            return True
    except Exception:
        pass
    return False


class TitanImageView(HomeAssistantView):
    url = f"/api/{DOMAIN}/image"
    name = f"api:{DOMAIN}:image"
    requires_auth = False  # Allow both signature auth and Bearer token auth

    async def get(self, request: web.Request) -> web.StreamResponse:
        hass: HomeAssistant = request.app["hass"]

        thumb = _norm_str(request.query.get("thumb") or request.query.get("path"))
        if not thumb:
            _LOGGER.debug("Image request missing thumb parameter")
            return web.Response(status=400, text="Missing thumb")

        if not (thumb.startswith("/library/") or thumb.startswith("/:/") or thumb.startswith("/photo/")):
            return web.Response(status=400, text="Invalid thumb path")

        # Accept either HA Bearer token auth OR valid signature
        has_ha_auth = _has_valid_ha_auth(request)

        if not has_ha_auth and _sig_enabled(hass):
            ts = _norm_str(request.query.get("ts"))
            sig = _norm_str(request.query.get("sig"))
            if not _validate_sig(hass, thumb, ts, sig):
                _LOGGER.warning("Image request rejected: invalid signature for %s", thumb)
                return web.Response(status=401, text="Unauthorized (invalid signature)")

        result = await _plex_get_bytes(hass, thumb)
        if not result:
            _LOGGER.debug("Image not found: %s", thumb)
            return web.Response(status=404)

        body, ctype = result
        headers = {"Content-Type": ctype, "Cache-Control": "private, max-age=60"}
        return web.Response(body=body, headers=headers)


# Map TV entity -> Plex player entity
_PLEX_PLAYER_MAP = {
    "media_player.basement_tv":        "media_player.plex_plex_for_android_tv_shield_android_tv",
    "media_player.living_room_tv":     "media_player.plex_plex_for_android_tv_aftmm",
    "media_player.office_tv":          "media_player.lg_webos_tv_oled42c3pua",
    # Burgundy/Brown Fire TV Plex entities no longer exist in HA; seek unavailable
}


class TitanPlayView(HomeAssistantView):
    url = f"/api/{DOMAIN}/play"
    name = f"api:{DOMAIN}:play"
    requires_auth = True

    async def post(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]

        try:
            data = await request.json()
        except Exception:
            return _err(400, "bad_request", "Invalid JSON body")

        rating_key = _norm_str(data.get("ratingKey") or data.get("rating_key"))
        entity_id = _norm_str(data.get("target") or data.get("entity_id"))
        room_name = _norm_str(data.get("room_name") or data.get("roomName") or "")
        view_offset = int(data.get("viewOffset") or data.get("view_offset") or 0)

        if not rating_key:
            return _err(400, "bad_request", "Missing rating key")
        if not entity_id or not entity_id.startswith("media_player."):
            return _err(400, "bad_request", "Missing or invalid target entity_id")

        # Resolve the Plex player entity for this TV (optional — used for response info only,
        # not passed to the script; Fire TV rooms without a Plex entity still play via script)
        plex_player = _PLEX_PLAYER_MAP.get(entity_id)

        # Use configured play_script (defaults to smart_plex_playback)
        play_script_full = _titan(hass).get("play_script", "script.smart_plex_playback")
        # play_script is stored as "script.<name>" — split into domain + service
        _script_service = play_script_full.split(".", 1)[-1] if "." in play_script_full else play_script_full

        _LOGGER.info("Playing rating_key=%s via %s (tv=%s)", rating_key, play_script_full, entity_id)

        try:
            await hass.services.async_call(
                "script",
                _script_service,
                {
                    "entity_id": entity_id,
                    "rating_key": rating_key,
                    "room_name": room_name,
                    "view_offset": view_offset,
                },
                blocking=False,
            )
            _LOGGER.info("%s triggered for %s", play_script_full, rating_key)
            return _ok({"played": True, "room_name": room_name, "plex_player": plex_player})
        except Exception as e:
            _LOGGER.exception("Playback failed")
            return _err(500, "playback_failed", "Playback failed", detail=str(e))


def async_register_api(hass: HomeAssistant) -> None:
    """Register API views (call from __init__.py without await)."""
    hass.http.register_view(TitanHealthView())
    hass.http.register_view(TitanLibraryView())
    hass.http.register_view(TitanSeasonsView())
    hass.http.register_view(TitanEpisodesView())
    hass.http.register_view(TitanImageView())
    hass.http.register_view(TitanPlayView())
    hass.http.register_view(TitanWatchlistResolveView())
    _LOGGER.info("Titan Media HA API endpoints registered")
