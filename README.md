# Titan Media HA

A custom Home Assistant panel that turns your HA sidebar into a full-featured media center — browse Plex libraries, control every room, manage lights, and watch what's playing across the house, all from one panel.

![Version](https://img.shields.io/badge/version-2.3.1-blue)
![HACS](https://img.shields.io/badge/HACS-Custom-orange)
![License](https://img.shields.io/badge/license-MIT-green)
![HA Version](https://img.shields.io/badge/HA-2024.1%2B-brightgreen)

---

## Features

- **Home Dashboard** — Three-column layout with weather, family presence, room cards, Now Playing sidebar, and a lights overview
- **Plex Library Browser** — Movies and TV Shows tabs with virtual scrolling (handles 10,000+ items smoothly)
- **Continue Watching** — On Deck section for in-progress media
- **Recently Added** — See what's new in your library
- **Plex Watchlist** — Browse and play your Plex watchlist
- **Now Playing Controls** — Play/pause, volume, real-time seek slider with time remaining (Home tab and Room tab)
- **Room Controls** — Three-panel layout per room: lights, universal remote, and now playing with artwork
- **Lights Overview** — Quick toggle for every light in the house from the Home tab
- **Sonarr / Radarr Card** — Upcoming and queued downloads at a glance
- **Multi-Room** — Cast to any configured TV/media player
- **User Profiles** — Switch between family members for personalized On Deck
- **Token-Safe** — Plex token never exposed to the browser (all API calls proxied through HA)

---

## Prerequisites

These Home Assistant integrations must be set up before installing:

| Integration | Purpose |
|---|---|
| [Plex Media Server](https://www.home-assistant.io/integrations/plex/) | Library, On Deck, Recently Added |
| [Android TV / Fire TV](https://www.home-assistant.io/integrations/androidtv/) | TV media players |
| [Music Assistant](https://music-assistant.io/) *(optional)* | Music tab |
| [Sonarr](https://www.home-assistant.io/integrations/sonarr/) *(optional)* | Upcoming/queue card |
| [Radarr](https://www.home-assistant.io/integrations/radarr/) *(optional)* | Upcoming/queue card |

---

## Installation

### HACS (Recommended)

1. Open **HACS** in Home Assistant
2. Click the three-dot menu → **Custom repositories**
3. Add URL: `https://github.com/nwilliams104/titan-media-ha` — Category: **Integration**
4. Search for **Titan Media HA** and install
5. Restart Home Assistant
6. Add configuration (see below)

### Manual

1. Copy the `custom_components/titan_media_ha/` folder to your HA `custom_components/` directory
2. Copy `www/titan-media-ha/titan-media-panel.js` to your HA `www/titan-media-ha/` directory
3. Restart Home Assistant
4. Add configuration (see below)

---

## Configuration

### 1. `secrets.yaml`

```yaml
plex_token: YOUR_PLEX_TOKEN_HERE
```

### 2. `configuration.yaml` — Integration

```yaml
titan_media_ha:
  plex:
    host: 192.168.1.7       # Your Plex server IP
    port: 32400
    token: !secret plex_token
    ssl: false

  weather_entity: weather.home   # Optional

  users:
    - name: Alex
      avatar: "🧑"
      plex_user: "Alex"          # Must match Plex username exactly
    - name: Guest
      avatar: "👤"
      plex_user: "Guest"

  rooms:
    - id: living_room
      name: Living Room
      icon: "🛋️"
      floor: main
      tv: media_player.living_room_tv
      plex_player: media_player.plex_plex_for_android_tv_living_room
      speaker: media_player.living_room_speaker
      lights:
        - entity: light.living_room_light
          name: Living Room
          dimmable: true
        - entity: switch.lamp_outlet
          name: Lamp
          dimmable: false

    - id: basement
      name: Basement Theater
      icon: "🎬"
      floor: basement
      tv: media_player.basement_tv
      plex_player: media_player.plex_plex_for_android_tv_shield
      speaker: media_player.basement_receiver
      lights:
        - entity: light.basement_light
          name: Theater Light
          dimmable: true

    - id: bedroom
      name: Bedroom
      icon: "🛏️"
      floor: upstairs
      tv: media_player.bedroom_tv
      speaker: media_player.bedroom_speaker
      lights:
        - entity: light.bedroom_nightstand
          name: Nightstand
          dimmable: true

    - id: kitchen
      name: Kitchen
      icon: "🍳"
      floor: main
      homeHidden: true            # Hides from Home tab room grid (still in Rooms tab)
      speaker: media_player.kitchen_display
```

### 3. `configuration.yaml` — Panel

```yaml
panel_custom:
  - name: titan-media-panel
    sidebar_title: Titan Media
    sidebar_icon: mdi:television-play
    url_path: titan-media-ha
    module_url: /local/titan-media-ha/titan-media-panel.js?v=1
    require_admin: false
    config:
      image_sig:
        enabled: true
        secret: YOUR_RANDOM_SECRET_STRING   # Any random string for image URL signing
        ttl: 300
      targets:
        - name: Living Room
          entity: media_player.living_room_tv
          icon: "🛋️"
        - name: Basement Theater
          entity: media_player.basement_tv
          icon: "🎬"
        - name: Bedroom
          entity: media_player.bedroom_tv
          icon: "🛏️"
```

---

## Room Configuration Options

| Field | Required | Description |
|---|---|---|
| `id` | Yes | Unique identifier (lowercase, underscores) |
| `name` | Yes | Display name |
| `icon` | No | Emoji icon |
| `floor` | No | Floor label (`upstairs`, `main`, `basement`) |
| `tv` | No | Fire TV / Android TV entity ID |
| `plex_player` | No | Plex media player entity ID (used for seek position and artwork) |
| `speaker` | No | Speaker / receiver entity for volume control |
| `lights` | No | List of light objects with `entity`, `name`, `dimmable` |
| `homeHidden` | No | Set `true` to hide this room from the Home tab room grid |

### Light object fields

| Field | Required | Description |
|---|---|---|
| `entity` | Yes | `light.*` or `switch.*` entity ID |
| `name` | Yes | Display name |
| `dimmable` | No | Show brightness slider when `true` (default `false`) |

---

## Finding Your Plex Token

1. Open Plex Web, browse to any item
2. Click ··· → **Get Info** → **View XML**
3. Copy the `X-Plex-Token=` value from the URL

Or see the [official guide](https://support.plex.tv/articles/204059436-finding-an-authentication-token-x-plex-token/).

---

## API Endpoints

All endpoints require HA authentication. The integration registers:

| Endpoint | Method | Description |
|---|---|---|
| `/api/titan_media_ha/library/{type}` | GET | `movies`, `tv`, `recently_added`, `on_deck`, `watchlist` |
| `/api/titan_media_ha/search` | GET | Search Plex library |
| `/api/titan_media_ha/play` | POST | Start playback on a target |
| `/api/titan_media_ha/image` | GET | Signed image proxy (keeps token off frontend) |
| `/api/titan_media_ha/seasons/{key}` | GET | TV show seasons |
| `/api/titan_media_ha/episodes/{key}` | GET | Season episodes |
| `/api/titan_media_ha/watchlist/resolve` | POST | Resolve Plex watchlist ID to local ratingKey |
| `/api/titan_media_ha/health` | GET | Health check |

---

## Troubleshooting

**Blank panel / nothing loads**
- Hard refresh: `Ctrl+Shift+R`
- Check browser console (F12) for errors
- Make sure the `www/titan-media-ha/` directory exists and contains `titan-media-panel.js`

**401 errors in console**
- Restart HA after installing — the token path sometimes needs a fresh session
- Verify `plex_token` in `secrets.yaml` is correct

**"Nothing playing" even when something is playing**
- Ensure the TV entity is listed under `targets` in `panel_custom.config`
- Ensure the same TV entity is set as `tv:` in the matching room under `rooms:`

**Volume slider not working**
- Fire TV entities don't support `volume_set`. Use a receiver or speaker entity in the `speaker:` field for volume control.

**Seek slider shows no data**
- A `plex_player:` entity is required for seek position. Find the Plex integration's media player entity for that room (e.g. `media_player.plex_plex_for_android_tv_...`).

---

## File Structure

```
titan-media-ha/
├── custom_components/
│   └── titan_media_ha/
│       ├── __init__.py       # Integration setup, config schema, API registration
│       ├── api.py            # Plex API proxy + watchlist handlers
│       ├── const.py          # Constants
│       ├── manifest.json     # Integration manifest
│       ├── services.yaml     # Service definitions
│       ├── hacs.json         # HACS metadata
│       └── LICENSE
├── www/
│   └── titan-media-ha/
│       └── titan-media-panel.js   # LitElement panel (no build step needed)
└── README.md
```

---

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Test on a real HA instance
4. Submit a pull request

---

## License

MIT — see [LICENSE](LICENSE).

---

## Credits

- Built for [Home Assistant](https://www.home-assistant.io/)
- Frontend: [LitElement](https://lit.dev/)
- Media: [Plex Media Server](https://www.plex.tv/)
- Issues / features: [GitHub Issues](https://github.com/nwilliams104/titan-media-ha/issues)
