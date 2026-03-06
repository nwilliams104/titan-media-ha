"""Constants for Titan Media HA."""

DOMAIN = "titan_media_ha"
VERSION = "2.3.1"

# Config keys
CONF_PLEX = "plex"
CONF_PLEX_HOST = "host"
CONF_PLEX_PORT = "port"
CONF_PLEX_TOKEN = "token"
CONF_PLEX_SSL = "ssl"

CONF_TARGETS = "targets"
CONF_TARGET_NAME = "name"
CONF_TARGET_ENTITY = "entity"
CONF_TARGET_TYPE = "type"
CONF_TARGET_ICON = "icon"
CONF_TARGET_PLEX_CLIENT = "plex_client"

CONF_FEATURES = "features"
CONF_RECENTLY_ADDED = "recently_added"
CONF_ON_DECK = "on_deck"
CONF_SEARCH = "search"
CONF_REMOTE_CONTROL = "remote_control"

CONF_USERS = "users"

# Defaults
DEFAULT_PLEX_PORT = 32400
DEFAULT_PLEX_SSL = False
DEFAULT_RECENTLY_ADDED_DAYS = 14
DEFAULT_PAGE_SIZE = 50

# API paths
API_BASE = f"/api/{DOMAIN}"
API_LIBRARY = f"{API_BASE}/library"
API_IMAGE = f"{API_BASE}/image"
API_PLAY = f"{API_BASE}/play"
API_SEARCH = f"{API_BASE}/search"

# Plex library types
PLEX_LIBRARY_MOVIES = "movies"
PLEX_LIBRARY_TV = "tv"
PLEX_LIBRARY_RECENTLY_ADDED = "recently_added"
PLEX_LIBRARY_ON_DECK = "on_deck"
