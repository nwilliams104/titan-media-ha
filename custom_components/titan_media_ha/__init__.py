"""Titan Media HA - Custom component + panels for Home Assistant."""

from __future__ import annotations

import logging
import voluptuous as vol

from homeassistant.components.http import StaticPathConfig
from homeassistant.core import HomeAssistant
import homeassistant.helpers.config_validation as cv

from .const import DOMAIN, VERSION
from .api import async_register_api

_LOGGER = logging.getLogger(__name__)

CONFIG_SCHEMA = vol.Schema(
    {
        DOMAIN: vol.Schema(
            {
                vol.Required("plex"): vol.Schema(
                    {
                        vol.Required("host"): cv.string,
                        vol.Required("token"): cv.string,
                        vol.Optional("port", default=32400): cv.port,
                        vol.Optional("ssl", default=False): cv.boolean,

                        # Optional Plex section ids (if you want explicit sections).
                        vol.Optional("section_movies"): cv.string,
                        vol.Optional("section_tv"): cv.string,

                        # Optional: dedicated signing secret for signed poster URLs.
                        # If omitted, the component will fall back to plex.token.
                        vol.Optional("image_signing_secret"): cv.string,
                    },
                    extra=vol.ALLOW_EXTRA,
                ),

                # Script entity_id that performs playback, e.g. "script.plex_play_media"
                # Accepts either "script.name" or just "name".
                vol.Optional("play_script", default="script.smart_plex_playback"): cv.string,

                # Optional UI config blobs (panel_custom handles these)
                vol.Optional("targets", default=[]): list,
                vol.Optional("features", default={}): dict,
                vol.Optional("users", default=[]): list,
                vol.Optional("rooms", default=[]): list,
                vol.Optional("lights", default=[]): list,
                vol.Optional("family", default=[]): list,
                vol.Optional("weather_entity", default="weather.home"): cv.entity_id,

                # Optional tuning
                vol.Optional("image_sig_ttl", default=300): vol.Coerce(int),
            },
            extra=vol.ALLOW_EXTRA,
        )
    },
    extra=vol.ALLOW_EXTRA,
)


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    """Set up Titan Media HA."""
    _LOGGER.debug("Starting Titan Media HA setup")
    conf = config.get(DOMAIN)
    if not conf:
        _LOGGER.warning("No configuration found for %s, skipping setup", DOMAIN)
        return True

    plex_conf = conf.get("plex", {}) or {}

    # Determine signing secret (ON immediately)
    image_secret = (
        plex_conf.get("image_signing_secret")
        or conf.get("image_signing_secret")
        or plex_conf.get("token", "")
    )

    # Normalize play_script
    play_script = conf.get("play_script", "script.smart_plex_playback")
    if "." not in play_script:
        play_script = f"script.{play_script}"

    hass.data[DOMAIN] = {
        "plex": {
            "host": plex_conf.get("host"),
            "port": plex_conf.get("port", 32400),
            "token": plex_conf.get("token", ""),
            "ssl": bool(plex_conf.get("ssl", False)),
            "section_movies": plex_conf.get("section_movies"),
            "section_tv": plex_conf.get("section_tv"),
        },
        "play_script": play_script,
        "image_signing_secret": image_secret,
        "image_sig_ttl": int(conf.get("image_sig_ttl", 300)),
    }

    _LOGGER.debug(
        "Plex config: host=%s, port=%s, ssl=%s, play_script=%s",
        plex_conf.get("host"),
        plex_conf.get("port", 32400),
        bool(plex_conf.get("ssl", False)),
        play_script,
    )

    # Register API views
    _LOGGER.debug("Registering API views")
    async_register_api(hass)

    # Register static frontend path
    frontend_path = hass.config.path("custom_components/titan_media_ha/frontend")
    _LOGGER.debug("Registering static frontend path: %s", frontend_path)
    await hass.http.async_register_static_paths(
        [
            StaticPathConfig(
                "/titan_media_ha/frontend",
                frontend_path,
                cache_headers=False,
            )
        ]
    )

    # Panel registration is handled by panel_custom in configuration.yaml
    # This component only provides the API endpoints and static file serving
    _LOGGER.debug("Skipping panel registration - handled by panel_custom")

    _LOGGER.info("Titan Media HA v%s loaded (signing enabled)", VERSION)
    return True
