

// --- Titan Media HA: Auth image loader (401 fix) ---------------------

function _getHassAccessToken(hass) {
  return (
    hass?.auth?.data?.access_token ||
    hass?.auth?.accessToken ||
    hass?.auth?.access_token ||
    hass?.connection?.options?.access_token ||
    hass?.connection?.options?.accessToken ||
    hass?.connection?.accessToken ||
    window?.__HASS__?.auth?.data?.access_token ||
    null
  );
}

async function _fetchWithHassAuth(hass, url, options = {}) {
  const headers = new Headers(options.headers || {});
  const token = _getHassAccessToken(hass);
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return fetch(url, {
    ...options,
    headers,
    credentials: "same-origin",
  });
}

function _revokeObjectUrlIfAny(imgEl) {
  const old = imgEl?.dataset?.objectUrl;
  if (old) {
    try { URL.revokeObjectURL(old); } catch (e) {}
    delete imgEl.dataset.objectUrl;
  }
}

async function _loadImgBlobIntoTag(hass, imgEl, url) {
  if (!imgEl || !url) return;

  // Prevent duplicate loads
  if (imgEl.dataset.loadedUrl === url) return;
  imgEl.dataset.loadedUrl = url;

  try {
    const resp = await _fetchWithHassAuth(hass, url, { method: "GET" });

    if (!resp || !resp.ok) {
      // Don't fall back to setting img.src=url (it will 401 in the browser).
      imgEl.dataset.imgError = String(resp?.status ?? "fetch_failed");
      imgEl.classList.add("titan-img-error");
      return;
    }

    const blob = await resp.blob();
    const objectUrl = URL.createObjectURL(blob);

    // Revoke the previous blob URL (if any)
    const prev = imgEl.dataset.objectUrl;
    if (prev) {
      try { URL.revokeObjectURL(prev); } catch (_) {}
    }
    imgEl.dataset.objectUrl = objectUrl;

    imgEl.src = objectUrl;
    imgEl.classList.add("titan-img-loaded");
  } catch (e) {
    imgEl.dataset.imgError = "exception";
    imgEl.classList.add("titan-img-error");
    // keep placeholder src
  }
}

// ----------------------------------------------------------------------

/**
 * Titan Media HA - Custom Panel for Home Assistant
 * Version 2.3.0 - Enhanced home dashboard with original styling
 */

// 1x1 transparent gif placeholder for lazy/auth-loaded <img> tags
const TRANSPARENT_PIXEL =
  "data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw==";


// --- Titan Media signed image URL helpers (sync; no WebCrypto required) ---
const _tmTextEncoder = new TextEncoder();

function _tmBytes(str) {
  return _tmTextEncoder.encode(str);
}

function _tmBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  const b64 = btoa(bin);
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

// Minimal SHA-256 + HMAC-SHA256 implementation (pure JS)
// Based on FIPS 180-4 operations; optimized for clarity + small size.
// Produces Uint8Array(32).
function _tmSha256(msgBytes) {
  const K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  const H = new Uint32Array([
    0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
  ]);

  const ml = msgBytes.length;
  const bitLenHi = Math.floor((ml * 8) / 0x100000000);
  const bitLenLo = (ml * 8) >>> 0;

  // Pre-processing: padding
  const withOne = ml + 1;
  const padLen = (withOne % 64 <= 56) ? (56 - (withOne % 64)) : (56 + (64 - (withOne % 64)));
  const totalLen = ml + 1 + padLen + 8;
  const bytes = new Uint8Array(totalLen);
  bytes.set(msgBytes, 0);
  bytes[ml] = 0x80;

  // append length (big-endian 64-bit)
  const view = new DataView(bytes.buffer);
  view.setUint32(totalLen - 8, bitLenHi, false);
  view.setUint32(totalLen - 4, bitLenLo, false);

  const W = new Uint32Array(64);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function ch(x, y, z) { return (x & y) ^ (~x & z); }
  function maj(x, y, z) { return (x & y) ^ (x & z) ^ (y & z); }
  function s0(x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3); }
  function s1(x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >>> 10); }
  function S0(x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
  function S1(x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }

  for (let i = 0; i < bytes.length; i += 64) {
    // message schedule
    for (let t = 0; t < 16; t++) {
      W[t] = view.getUint32(i + (t * 4), false);
    }
    for (let t = 16; t < 64; t++) {
      W[t] = (s1(W[t - 2]) + W[t - 7] + s0(W[t - 15]) + W[t - 16]) >>> 0;
    }

    // working vars
    let a = H[0], b = H[1], c = H[2], d = H[3];
    let e = H[4], f = H[5], g = H[6], h = H[7];

    for (let t = 0; t < 64; t++) {
      const T1 = (h + S1(e) + ch(e, f, g) + K[t] + W[t]) >>> 0;
      const T2 = (S0(a) + maj(a, b, c)) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + T1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (T1 + T2) >>> 0;
    }

    H[0] = (H[0] + a) >>> 0;
    H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0;
    H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0;
    H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0;
    H[7] = (H[7] + h) >>> 0;
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[(i * 4) + 0] = (H[i] >>> 24) & 0xff;
    out[(i * 4) + 1] = (H[i] >>> 16) & 0xff;
    out[(i * 4) + 2] = (H[i] >>> 8) & 0xff;
    out[(i * 4) + 3] = (H[i]) & 0xff;
  }
  return out;
}

function _tmHmacSha256(keyBytes, msgBytes) {
  const blockSize = 64;
  let key = keyBytes;
  if (key.length > blockSize) key = _tmSha256(key);
  if (key.length < blockSize) {
    const k2 = new Uint8Array(blockSize);
    k2.set(key, 0);
    key = k2;
  }
  const oKeyPad = new Uint8Array(blockSize);
  const iKeyPad = new Uint8Array(blockSize);
  for (let i = 0; i < blockSize; i++) {
    oKeyPad[i] = key[i] ^ 0x5c;
    iKeyPad[i] = key[i] ^ 0x36;
  }
  const inner = new Uint8Array(iKeyPad.length + msgBytes.length);
  inner.set(iKeyPad, 0);
  inner.set(msgBytes, iKeyPad.length);
  const innerHash = _tmSha256(inner);

  const outer = new Uint8Array(oKeyPad.length + innerHash.length);
  outer.set(oKeyPad, 0);
  outer.set(innerHash, oKeyPad.length);
  return _tmSha256(outer);
}

function _tmHmacSha256Base64Url(message, secret) {
  const mac = _tmHmacSha256(_tmBytes(secret), _tmBytes(message));
  return _tmBase64Url(mac);
}
// --- end helpers ---
const LitElement = Object.getPrototypeOf(
  customElements.get("ha-panel-lovelace") ??
  customElements.get("hui-view") ??
  customElements.get("ha-card")
);
const html = LitElement.prototype.html;
const css = LitElement.prototype.css;

class TitanMediaPanel extends LitElement {
  static get properties() {
    return {
      hass: { type: Object },
      panel: { type: Object },
      _activeTab: { type: String },
      _activeUser: { type: Object },
      _showUserPicker: { type: Boolean },
      _selectedRoom: { type: Object },
      _movies: { type: Array },
      _tvShows: { type: Array },
      _recentlyAdded: { type: Array },
      _onDeck: { type: Array },
      _loadingOnDeck: { type: Boolean },
      _searchQuery: { type: String },
      _searchResults: { type: Array },
      _loading: { type: Boolean },
      _error: { type: String },
      _selectedItem: { type: Object },
      _seasons: { type: Array },
      _episodes: { type: Array },
      _selectedSeason: { type: Object },
      _toast: { type: String },
      _currentPage: { type: Number },
      _totalItems: { type: Number },
      _currentTime: { type: String },
      _currentDate: { type: String },
      // Virtual scrolling properties
      _scrollTop: { type: Number },
      _containerHeight: { type: Number },
      _containerWidth: { type: Number },
      // Weather popup
      _showWeatherPopup: { type: Boolean },
      // Rooms/Lights tabs
      _activeRoomControl: { type: String },
      // Sort/filter state
      _movieSort: { type: String },
      _movieFilter: { type: String },
      _tvSort: { type: String },
      _tvFilter: { type: String },
      // Error states
      _errorMovies: { type: String },
      _errorTvShows: { type: String },
      _errorOnDeck: { type: String },
      _isOffline: { type: Boolean },
      _resumeFromBeginning: { type: Boolean },
      _onDeckRefreshedAt: { type: String },
      _tvSeeking: { type: Boolean },
      _tvSeekValue: { type: Number },
      _tvSeekFailed: { type: Boolean },
      _spkSeeking: { type: Boolean },
      _spkSeekValue: { type: Number },
      _spkSeekFailed: { type: Boolean },
      _selectedMusicRoom: { type: Object },
      _dynamicPlaylists: { type: Array },
      _dynamicPlaylistsLoading: { type: Boolean },
      _npSeek: { type: Object },
      _watchlist: { type: Array },
      _loadingWatchlist: { type: Boolean },
      _errorWatchlist: { type: String },
    };
  }

  constructor() {
    super();
    this._activeTab = "home";
    this._activeUser = null;
    this._showUserPicker = true;
    this._selectedRoom = null;
    this._movies = [];
    this._tvShows = [];
    this._recentlyAdded = [];
    this._onDeck = [];
    this._loadingOnDeck = false;
    this._searchQuery = "";
    this._searchResults = [];
    this._loading = false;
    this._error = null;
    // Error states
    this._errorMovies = null;
    this._errorTvShows = null;
    this._errorOnDeck = null;
    this._isOffline = !navigator.onLine;
    this._selectedItem = null;
    this._seasons = [];
    this._episodes = [];
    this._selectedSeason = null;
    this._toast = null;
    this._currentPage = 1;
    this._totalItems = 0;
    this._searchTimeout = null;
    this._currentTime = "";
    this._currentDate = "";
    this._timeInterval = null;
    // Virtual scrolling state
    this._scrollTop = 0;
    this._containerHeight = 800;
    this._containerWidth = 1200;
    this._scrollHandler = null;
    this._resizeObserver = null;
    this._itemHeight = 260; // poster + info height
    this._itemWidth = 170;  // card width + gap
    this._gridGap = 20;
    this._bufferRows = 3;   // rows to render above/below viewport
    this._showWeatherPopup = false;
    this._activeRoomControl = this._loadRoomFromStorage();
    this._previousTvStates = {};
    // Sort/filter state for Movies & TV tabs
    this._movieSort = 'title';
    this._movieFilter = 'all';
    this._tvSort = 'title';
    this._tvFilter = 'all';
    this._resumeFromBeginning = false;
    this._onDeckRefreshedAt = null;
    this._onDeckInterval = null;
    this._recentlyAddedInterval = null;
    this._tvSeeking = false;
    this._tvSeekValue = 0;
    this._tvSeekFailed = false;
    this._spkSeeking = false;
    this._spkSeekValue = 0;
    this._spkSeekFailed = false;
    this._selectedMusicRoom = null;
    this._dynamicPlaylists = null;
    this._dynamicPlaylistsLoading = false;
    this._npSeek = {};
    this._watchlist = [];
    this._loadingWatchlist = false;
    this._errorWatchlist = null;
  }

  // Room definitions for Rooms/Lights tabs
  get roomDefinitions() {
    // Ensure every room has a stable id derived from its name
    const ensureId = rooms => rooms.map(r => r.id ? r : {
      ...r,
      id: r.name.toLowerCase().replace(/\s+/g, '_').replace(/[^a-z0-9_]/g, ''),
    });
    // Return configured rooms or fallback to default structure
    if (this.rooms.length > 0) {
      return ensureId(this.rooms);
    }
    // Default room definitions based on Home Assistant groups.yaml
    return ensureId([
      {
        name: "Burgundy Bedroom",
        icon: "🛏️",
        floor: "upstairs",
        lights: [
          { entity: "light.burgundy_nightstand_left", name: "Left Nightstand", dimmable: true },
          { entity: "light.burgundy_nightstand_right", name: "Right Nightstand", dimmable: true },
          { entity: "switch.burgundy_bedroom_light_outlet", name: "Ceiling Light", dimmable: false },
        ],
        tv: "media_player.burgundy_bedroom_tv",
        // plex_player removed — entity no longer exists in HA; seek unavailable
        speaker: "media_player.burgundy_bedroom_speaker",
      },
      {
        name: "Brown Bedroom",
        icon: "🛏️",
        floor: "upstairs",
        lights: [
          { entity: "light.brown_bedroom_light", name: "Bedroom Light", dimmable: true },
        ],
        tv: "media_player.brown_bedroom_tv",
        // plex_player removed — entity no longer exists in HA; seek unavailable
        speaker: "media_player.bathroom_speaker",
      },
      {
        name: "Office",
        icon: "💼",
        floor: "upstairs",
        lights: [
          { entity: "switch.office_light", name: "Office Light", dimmable: false },
        ],
        tv: "media_player.office_tv",
        plex_player: "media_player.lg_webos_tv_oled42c3pua",
        speaker: "media_player.office_speaker",
      },
      {
        name: "Bathroom",
        icon: "🚿",
        floor: "upstairs",
        homeHidden: true,
        lights: [],
        speaker: "media_player.bathroom_speaker",
      },
      {
        name: "Living Room",
        icon: "🛋️",
        floor: "main",
        lights: [
          { entity: "light.living_room_light", name: "Living Room", dimmable: true },
          { entity: "light.vestibule_light", name: "Vestibule", dimmable: true },
        ],
        tv: "media_player.living_room_tv",
        plex_player: "media_player.plex_plex_for_android_tv_aftmm",
        speaker: "media_player.living_room_speaker",
      },
      {
        name: "Dining Room",
        icon: "🍽️",
        floor: "main",
        homeHidden: true,
        lights: [
          { entity: "light.dining_room_sconce_left", name: "Left Sconce", dimmable: true },
          { entity: "light.dining_room_sconce_right", name: "Right Sconce", dimmable: true },
        ],
      },
      {
        name: "Kitchen",
        icon: "🍳",
        floor: "main",
        homeHidden: true,
        lights: [],
        speaker: "media_player.kitchen_display",
      },
      {
        name: "Basement Theater",
        icon: "🎬",
        floor: "basement",
        lights: [
          { entity: "light.basement_light", name: "Theater Light", dimmable: true },
          { entity: "switch.basement_hallway", name: "Basement Hallway", dimmable: false },
        ],
        tv: "media_player.basement_tv",
        plex_player: "media_player.plex_plex_for_android_tv_shield_android_tv",
        speaker: "media_player.basement_receiver",
      },
    ]);
  }

  // Get all lights across all rooms
  get allLights() {
    const lights = [];
    for (const room of this.roomDefinitions) {
      for (const light of (room.lights || [])) {
        const state = this.hass?.states[light.entity];
        lights.push({
          ...light,
          room: room.name,
          state: state?.state || "unavailable",
          brightness: state?.attributes?.brightness,
        });
      }
    }
    return lights;
  }

  // Count lights that are on
  get lightsOnCount() {
    return this.allLights.filter(l => l.state === "on").length;
  }

  // Config from panel
  get cfg() {
    return this.panel?.config || {};
  }

  get version() {
    return this.cfg.version || "2.1.0";
  }

  get features() {
    return this.cfg.features || {};
  }

  get targets() {
    return this.cfg.targets || [];
  }

  get users() {
    return this.cfg.users || [];
  }

  get rooms() {
    return this.cfg.rooms || [];
  }

  get api() {
    return this.cfg.api || {};
  }

  // Get lights from config or auto-detect
  get lights() {
    return this.cfg.lights || [];
  }

  // Get weather entity (priority: Open-Meteo > OpenWeatherMap > configured > default)
  get weatherEntity() {
    // Check for Open-Meteo first (most accurate free weather API)
    if (this.hass?.states["weather.open_meteo"]) {
      return "weather.open_meteo";
    }
    // Check for OpenWeatherMap
    if (this.hass?.states["weather.openweathermap"]) {
      return "weather.openweathermap";
    }
    // Fall back to configured or default
    return this.cfg.weather_entity || "weather.forecast_home" || "weather.home";
  }

  // Get family members from config
  get familyMembers() {
    const config = this.cfg.family || [];
    return config.map(member => {
      const tracker = this.hass?.states[member.tracker];
      const isHome = tracker?.state === 'home';
      let battery = null;
      if (member.battery_sensor) {
        const batterySensor = this.hass?.states[member.battery_sensor];
        battery = batterySensor?.state ? parseInt(batterySensor.state) : null;
      }
      return { ...member, isHome, battery };
    });
  }

  // Get time as formatted string
  get timeString() {
    const now = new Date();
    return now.toLocaleTimeString('en-US', {
      hour: '2-digit',
      minute: '2-digit',
      hour12: true
    });
  }

  // Get date as formatted string
  get dateString() {
    const now = new Date();
    return now.toLocaleDateString('en-US', {
      weekday: 'long',
      day: 'numeric',
      month: 'long'
    });
  }

  // Get weather data
  get weatherData() {
    const entity = this.hass?.states[this.weatherEntity];
    if (!entity) return null;

    const temperature = entity.attributes?.temperature ? Math.round(entity.attributes.temperature) : '--';
    const humidity = entity.attributes?.humidity || '--';
    const windSpeed = entity.attributes?.wind_speed ? Math.round(entity.attributes.wind_speed) : '--';
    const pressure = entity.attributes?.pressure || '--';
    const visibility = entity.attributes?.visibility ? Math.round(entity.attributes.visibility / 1000) : '--';
    const condition = entity.state || 'unknown';
    const forecast = entity.attributes?.forecast || [];
    const icon = this._getWeatherIcon(condition);

    // Additional weather data if available (Open-Meteo and OpenWeatherMap both provide these)
    const feelsLike = entity.attributes?.apparent_temperature
      ? Math.round(entity.attributes.apparent_temperature)
      : null;
    const uvIndex = entity.attributes?.uv_index || null;
    const cloudCoverage = entity.attributes?.cloud_coverage || null;
    const dewPoint = entity.attributes?.dew_point ? Math.round(entity.attributes.dew_point) : null;

    // Determine provider from attribution or entity_id
    let provider = 'Default';
    const entityId = this.weatherEntity || '';
    const attribution = entity.attributes?.attribution || '';
    if (attribution.toLowerCase().includes('open-meteo') || entityId.includes('open_meteo')) {
      provider = 'Open-Meteo';
    } else if (attribution.toLowerCase().includes('openweathermap') || entityId.includes('openweathermap')) {
      provider = 'OpenWeatherMap';
    }

    return {
      temperature, humidity, windSpeed, pressure, visibility,
      condition, icon, forecast,
      feelsLike, uvIndex, cloudCoverage, dewPoint,
      provider
    };
  }

  // Get rooms with enriched state (excludes homeHidden rooms — shown in Rooms tab only)
  get enrichedRooms() {
    return this.roomDefinitions.filter(room => !room.homeHidden).map(room => {
      const tvEntity = room.tv ? this.hass?.states[room.tv] : null;
      const tvState = tvEntity?.state || 'off';
      const isActive = tvState === 'playing' || tvState === 'paused';
      const isOn = tvState !== 'off' && tvState !== 'unavailable';

      // Count lights that are on
      // room.lights entries are objects { entity, name, dimmable }, not bare strings
      let lightsOn = 0;
      let totalLights = 0;
      for (const light of (room.lights || [])) {
        const entityId = light.entity ?? light;
        totalLights++;
        const lightState = this.hass?.states[entityId];
        if (lightState?.state === 'on') lightsOn++;
      }

      // Build a concise "now playing" label for the room card.
      // Android TV / Fire TV entities rarely expose media metadata — read from
      // the Plex entity instead (same source used by the position slider).
      let mediaTitle = null;
      if (isActive) {
        const plexId = this._findPlexEntity(room);
        const plexState = plexId ? this.hass?.states[plexId] : null;
        // Only use Plex entity attrs when it is actively playing — an idle Plex
        // entity may retain a stale media_title (episode name) but clear
        // media_series_name, which causes the wrong label to appear.
        const plexIsLive = plexState && ['playing', 'paused'].includes(plexState.state);
        const srcAttrs = plexIsLive ? (plexState.attributes || {}) : (tvEntity?.attributes || {});
        if (srcAttrs.media_series_name) {
          const s = srcAttrs.media_season ? `S${srcAttrs.media_season}` : '';
          const e = srcAttrs.media_episode ? `E${srcAttrs.media_episode}` : '';
          mediaTitle = `${srcAttrs.media_series_name}${s || e ? ` ${s}${e}` : ''}`;
        } else if (srcAttrs.media_title) {
          mediaTitle = srcAttrs.media_title;
        } else if (tvEntity?.attributes?.app_name) {
          mediaTitle = tvEntity.attributes.app_name;
        }
      }

      return {
        ...room,
        tvState,
        isActive,
        isOn,
        lightsOn,
        totalLights,
        mediaTitle,
      };
    });
  }

  // Get now playing media
  get nowPlayingMedia() {
    const playing = [];
    for (const target of this.targets) {
      const state = this.hass?.states[target.entity];
      if (state && ['playing', 'paused', 'buffering'].includes(state.state)) {
        const attrs = state.attributes || {};

        // Build subtitle based on content type
        let subtitle = "";
        if (attrs.media_series_title) {
          const season = attrs.media_season ? `S${String(attrs.media_season).padStart(2, '0')}` : "";
          const episode = attrs.media_episode ? `E${String(attrs.media_episode).padStart(2, '0')}` : "";
          subtitle = `${attrs.media_series_title} ${season}${episode}`.trim();
        } else if (attrs.media_artist) {
          subtitle = attrs.media_artist;
        } else if (attrs.media_album_name) {
          subtitle = attrs.media_album_name;
        } else if (attrs.app_name) {
          subtitle = attrs.app_name;
        }

        playing.push({
          ...target,
          state: state.state,
          title: attrs.media_title || attrs.app_name || 'Playing',
          subtitle: subtitle,
          artist: attrs.media_artist || attrs.media_series_title || '',
          thumb: attrs.entity_picture,
          volume: attrs.volume_level || 0,
          position: attrs.media_position || 0,
          duration: attrs.media_duration || 0,
        });
      }
    }
    return playing;
  }

  // Sonarr + Radarr data from existing HA REST sensors
  get _arrData() {
    const sonarrUp    = this.hass?.states['sensor.sonarr_upcoming'];
    const radarrUp    = this.hass?.states['sensor.radarr_upcoming'];
    const sonarrQueue = this.hass?.states['sensor.sonarr_queue'];
    const radarrQueue = this.hass?.states['sensor.radarr_queue'];

    const sonarrRecords = (sonarrQueue?.attributes?.records || []).slice(0, 5);
    const radarrRecords = (radarrQueue?.attributes?.records || []).slice(0, 3);

    return {
      sonarrUpcoming: parseInt(sonarrUp?.state || '0') || 0,
      radarrUpcoming: parseInt(radarrUp?.state || '0') || 0,
      sonarrQueue: parseInt(sonarrQueue?.state || '0') || 0,
      radarrQueue: parseInt(radarrQueue?.state || '0') || 0,
      downloads: [
        ...sonarrRecords.map(r => ({
          icon: '📺',
          title: r.series?.title || r.title || 'Unknown',
          sub: r.episode
            ? `S${String(r.episode.seasonNumber || 0).padStart(2,'0')}E${String(r.episode.episodeNumber || 0).padStart(2,'0')}`
            : '',
          pct: r.size > 0 ? Math.round(((r.size - (r.sizeleft || 0)) / r.size) * 100) : 0,
        })),
        ...radarrRecords.map(r => ({
          icon: '🎬',
          title: r.movie?.title || r.title || 'Unknown',
          sub: r.movie?.year ? String(r.movie.year) : '',
          pct: r.size > 0 ? Math.round(((r.size - (r.sizeleft || 0)) / r.size) * 100) : 0,
        })),
      ],
    };
  }

  _formatDuration(seconds) {
    if (!seconds || seconds <= 0) return "0:00";
    const hrs = Math.floor(seconds / 3600);
    const mins = Math.floor((seconds % 3600) / 60);
    const secs = Math.floor(seconds % 60);
    if (hrs > 0) {
      return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
    }
    return `${mins}:${String(secs).padStart(2, '0')}`;
  }

  // Maps Fire TV / Android TV entity → Plex integration entity for position + seek.
  // Plex HA integration entities support media_seek; androidtv entities do not.
  get _tvToPlexPlayerMap() {
    return {
      'media_player.basement_tv':     'media_player.plex_plex_for_android_tv_shield_android_tv',
      'media_player.living_room_tv':  'media_player.plex_plex_for_android_tv_aftmm',
      'media_player.office_tv':       'media_player.lg_webos_tv_oled42c3pua',
      // Burgundy/Brown: Plex entities no longer exist in HA; seek handled via dynamic discovery
    };
  }

  // Entities that are NOT Plex clients — exclude from dynamic discovery.
  get _nonPlexEntities() {
    return new Set([
      'media_player.music',
      'media_player.shield',
      'media_player.shield_3',
      'media_player.basement_tv',
      'media_player.burgundy_bedroom_tv',
      'media_player.brown_bedroom_tv',
      'media_player.living_room_tv',
      'media_player.office_tv',
      'media_player.home_group_2',
      'media_player.burgundy_bedroom_speaker',
      'media_player.bathroom_speaker',
      'media_player.office_speaker',
      'media_player.kitchen_display',
      'media_player.living_room_speaker',
      'media_player.basement_receiver',
    ]);
  }

  // Dynamically find the best Plex client entity for position/seek data.
  // Strategy:
  //  1. Explicit plex_player on room config
  //  2. Hardcoded map entry — only if active with duration right now
  //  3. Any non-excluded media_player that is playing with duration and whose
  //     media_title matches the TV entity (same content = same session)
  //  4. Any non-excluded media_player that is playing with duration
  _findPlexEntity(room) {
    const states = this.hass?.states || {};
    const excluded = this._nonPlexEntities;

    const hasDuration = id => (states[id]?.attributes?.media_duration || 0) > 0;
    const isActive = id => {
      const s = states[id]?.state;
      return s === 'playing' || s === 'paused';
    };

    // 1. Explicit override in room config — always trust; if the Plex entity is idle
    // (e.g. server not reporting session), the render code falls back to tvState.
    if (room.plex_player) return room.plex_player;

    // 2. Hardcoded map — only trust if entity is active with duration
    const mapped = this._tvToPlexPlayerMap[room.tv];
    if (mapped && isActive(mapped) && hasDuration(mapped)) return mapped;

    // 3 & 4. Scan all media_player entities not in the exclusion list
    const tvTitle = states[room.tv]?.attributes?.media_title;
    const candidates = Object.keys(states).filter(id =>
      id.startsWith('media_player.') &&
      !excluded.has(id) &&
      isActive(id) &&
      hasDuration(id)
    );

    if (candidates.length === 0) return null;

    // Prefer title match (same content = same room's session)
    if (tvTitle) {
      const match = candidates.find(id =>
        states[id].attributes?.media_title === tvTitle
      );
      if (match) return match;
    }

    // Last resort: any candidate with active playback and duration
    return candidates[0] || null;
  }

  // Toggle weather popup
  _toggleWeatherPopup() {
    this._showWeatherPopup = !this._showWeatherPopup;
  }

  // Toggle room lights
  async _toggleRoomLights(room) {
    const anyOn = room.lightsOn > 0;
    const action = anyOn ? 'turn_off' : 'turn_on';
    for (const light of (room.lights || [])) {
      const entityId = light.entity ?? light;
      const domain = entityId.split('.')[0];
      try {
        await this.hass.callService(domain, action, { entity_id: entityId });
      } catch (e) {
        console.error(`Failed to toggle ${entityId}:`, e);
      }
    }
  }

  // Media control actions
  async _mediaPlayPause(entityId) {
    await this.hass.callService('media_player', 'media_play_pause', { entity_id: entityId });
  }

  async _mediaStop(entityId) {
    await this.hass.callService('media_player', 'media_stop', { entity_id: entityId });
  }

  connectedCallback() {
    super.connectedCallback();
    // Start time update
    this._updateTime();
    this._timeInterval = setInterval(() => this._updateTime(), 1000);

    // Auto-refresh Continue Watching every 5 minutes (silently)
    this._onDeckInterval = setInterval(() => this._loadOnDeck(true), 5 * 60 * 1000);
    // Auto-refresh Recently Added every 5 minutes
    this._recentlyAddedInterval = setInterval(() => this._loadRecentlyAdded(), 5 * 60 * 1000);

    // Check if we have users configured
    if (this.users.length === 0) {
      this._showUserPicker = false;
      this._loadInitialData();
    }

    // Setup resize observer for virtual scrolling
    this._resizeObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.target.classList.contains('virtual-scroll-container')) {
          this._containerHeight = entry.contentRect.height;
          this._containerWidth = entry.contentRect.width;
          this.requestUpdate();
        }
      }
    });

    // Network status listeners
    this._onOnline = () => {
      this._isOffline = false;
      this._showToast("Connection restored");
      // Retry failed requests
      if (this._errorMovies || this._errorTvShows || this._errorOnDeck) {
        this._loadInitialData();
      }
      this.requestUpdate();
    };
    this._onOffline = () => {
      this._isOffline = true;
      this.requestUpdate();
    };
    window.addEventListener('online', this._onOnline);
    window.addEventListener('offline', this._onOffline);
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    if (this._timeInterval) {
      clearInterval(this._timeInterval);
    }
    if (this._onDeckInterval) {
      clearInterval(this._onDeckInterval);
    }
    if (this._recentlyAddedInterval) {
      clearInterval(this._recentlyAddedInterval);
    }
    if (this._resizeObserver) {
      this._resizeObserver.disconnect();
    }
    // Remove network listeners
    if (this._onOnline) window.removeEventListener('online', this._onOnline);
    if (this._onOffline) window.removeEventListener('offline', this._onOffline);
    if (this._imgObserver) {
      try {
        this._imgObserver.disconnect();
      } catch (e) {
        // ignore
      }
      this._imgObserver = null;
    }
  }

  firstUpdated() {
    // Observe the virtual scroll container once it's rendered
    this._setupVirtualScrollObserver();
    // Wire up auth-backed image loading for anything already rendered
    this._wireAuthImages();
  }

  updated(changedProperties) {
    super.updated(changedProperties);
    // Re-setup observer when tab changes
    if (changedProperties.has('_activeTab')) {
      this._scrollTop = 0;
      setTimeout(() => this._setupVirtualScrollObserver(), 0);
    }
    // If hass just became available and initial load didn't fire (race on connect),
    // kick off the data load now so Continue Watching isn't stuck empty.
    if (changedProperties.has('hass') && this.hass && !changedProperties.get('hass') &&
        this._onDeck.length === 0 && !this._loadingOnDeck && !this._errorOnDeck) {
      this._loadInitialData();
    }
    // Pass updated hass to embedded mediocre cards and detect playback changes.
    // This must run on every hass change regardless of which tab is active so
    // that the Now Playing cards on the Home tab stay live.
    if (changedProperties.has('hass')) {
      const mediocreCards = this.shadowRoot?.querySelectorAll('mediocre-media-player-card');
      mediocreCards?.forEach(card => { card.hass = this.hass; });
      this._detectPlaybackAndSwitchRoom();
      // Firemote card only exists when room controls are open
      if (this._activeRoomControl) {
        const room = this.roomDefinitions.find(r => r.name === this._activeRoomControl);
        if (room) {
          const firemoteCard = this.shadowRoot?.querySelector(`#firemote-${room.id} firemote-card`);
          if (firemoteCard) firemoteCard.hass = this.hass;
        }
      }
    }
    // Ensure any newly-rendered images are wired for authenticated loading
    // Use setTimeout to ensure DOM is fully rendered
    this._wireAuthImages();
    setTimeout(() => this._wireAuthImages(), 100);
  }

  _setupVirtualScrollObserver() {
    const container = this.shadowRoot?.querySelector('.virtual-scroll-container');
    if (container && this._resizeObserver) {
      this._resizeObserver.disconnect();
      this._resizeObserver.observe(container);
      this._containerHeight = container.clientHeight || 800;
      this._containerWidth = container.clientWidth || 1200;
    }
  }

  /**
   * Automatically lazy-loads images via authenticated fetch for any
   * <img data-thumb-url="..."> elements.
   */
  _wireAuthImages() {
    if (!this.hass || !this.shadowRoot) return;

    if (!this._imgObserver) {
      this._imgObserver = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (!entry.isIntersecting) continue;
            const img = entry.target;
            this._imgObserver.unobserve(img);
            const url = img?.dataset?.thumbUrl;
            if (!url || img.dataset.authLoaded === "1") continue;
            img.dataset.authLoaded = "1";
            _loadImgBlobIntoTag(this.hass, img, url);
          }
        },
        // Large margins to catch images in horizontal scroll containers
        { root: null, rootMargin: "500px 500px", threshold: 0.01 }
      );
    }

    const imgs = this.shadowRoot.querySelectorAll(
      'img[data-thumb-url]:not([data-auth-wired])'
    );
    imgs.forEach((img) => {
      img.dataset.authWired = "1";
      if (!img.getAttribute('src')) img.setAttribute('src', TRANSPARENT_PIXEL);
      try {
        this._imgObserver.observe(img);
      } catch (e) {
        const url = img?.dataset?.thumbUrl;
        if (url) _loadImgBlobIntoTag(this.hass, img, url);
      }
    });

    // Also eagerly load visible images in horizontal scroll containers
    const horizontalScrollImgs = this.shadowRoot.querySelectorAll(
      '.horizontal-scroll img[data-thumb-url]:not([data-auth-loaded])'
    );
    horizontalScrollImgs.forEach((img) => {
      const url = img?.dataset?.thumbUrl;
      if (url && img.dataset.authLoaded !== "1") {
        img.dataset.authLoaded = "1";
        _loadImgBlobIntoTag(this.hass, img, url);
      }
    });
  }

  _onVirtualScroll(e) {
    const scrollTop = e.target.scrollTop;
    // Throttle updates - only update if scrolled more than half a row
    if (Math.abs(scrollTop - this._scrollTop) > this._itemHeight / 2) {
      this._scrollTop = scrollTop;
    }
  }

  // Calculate virtual scroll parameters
  _getVirtualScrollParams(totalItems) {
    const itemsPerRow = Math.max(1, Math.floor((this._containerWidth + this._gridGap) / this._itemWidth));
    const totalRows = Math.ceil(totalItems / itemsPerRow);
    const totalHeight = totalRows * this._itemHeight;

    const startRow = Math.max(0, Math.floor(this._scrollTop / this._itemHeight) - this._bufferRows);
    const visibleRows = Math.ceil(this._containerHeight / this._itemHeight) + (this._bufferRows * 2);
    const endRow = Math.min(totalRows, startRow + visibleRows);

    const startIndex = startRow * itemsPerRow;
    const endIndex = Math.min(totalItems, endRow * itemsPerRow);

    return {
      itemsPerRow,
      totalHeight,
      startIndex,
      endIndex,
      startRow,
      offsetY: startRow * this._itemHeight,
    };
  }

  _updateTime() {
    const now = new Date();
    this._currentTime = now.toLocaleTimeString("en-US", {
      hour: "numeric",
      minute: "2-digit",
      hour12: true,
    });
    this._currentDate = now.toLocaleDateString("en-US", {
      weekday: "long",
      month: "long",
      day: "numeric",
    });
  }

  // User selection
  _selectUser(user) {
    this._activeUser = user;
    this._showUserPicker = false;
    this._loadInitialData();
  }

  _loadInitialData() {
    // Load on deck for home view
    this._loadOnDeck();
    this._loadRecentlyAdded();
  }

  // API calls - uses Home Assistant authentication
  async _fetchApi(endpoint, options = {}) {
    try {
      const url = new URL(endpoint, window.location.origin);
      if (options.params) {
        Object.entries(options.params).forEach(([key, value]) => {
          if (value !== undefined && value !== null) {
            url.searchParams.append(key, value);
          }
        });
      }

      // Get auth token — use the shared helper which covers all known HA token paths
      const token = _getHassAccessToken(this.hass) || "";

      const headers = {
        "Content-Type": "application/json",
        ...options.headers,
      };

      // Add Authorization header if we have a token
      if (token) {
        headers["Authorization"] = `Bearer ${token}`;
      }

      const response = await fetch(url.toString(), {
        method: options.method || "GET",
        headers,
        credentials: "same-origin",
        ...(options.body && { body: JSON.stringify(options.body) }),
      });

      if (!response.ok) {
        console.error(`Titan API Error: ${response.status} for ${endpoint}`);
        throw new Error(`API error: ${response.status}`);
      }

      return await response.json();
    } catch (error) {
      console.error("Titan Media API error:", error);
      throw error;
    }
  }

  async _loadOnDeck(silent = false) {
    this._errorOnDeck = null;
    this._loadingOnDeck = true;
    try {
      const data = await this._fetchApi("/api/titan_media_ha/library/on_deck", {
        params: { page: 1, pageSize: 50 },
      });
      // Only keep items that are actually in-progress (have a saved position)
      const all = data.items || [];
      this._onDeck = all.filter(i => i.viewOffset && i.viewOffset > 0);
      const now = new Date();
      this._onDeckRefreshedAt = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
      if (!silent) {
        this._showToast(`Continue Watching refreshed — ${this._onDeck.length} item${this._onDeck.length !== 1 ? 's' : ''}`);
      }
    } catch (e) {
      console.error("Failed to load on_deck:", e);
      this._errorOnDeck = e.message || "Failed to load Continue Watching";
      this._onDeck = [];
    } finally {
      this._loadingOnDeck = false;
    }
  }

  async _loadRecentlyAdded() {
    try {
      const data = await this._fetchApi("/api/titan_media_ha/library/recently_added", {
        params: { page: 1, pageSize: 20 },
      });
      this._recentlyAdded = data.items || [];
    } catch (e) {
      console.error("Failed to load recently_added:", e);
      this._recentlyAdded = [];
    }
  }

  async _loadWatchlist() {
    this._loadingWatchlist = true;
    this._errorWatchlist = null;
    try {
      const data = await this._fetchApi('/api/titan_media_ha/library/watchlist');
      this._watchlist = data.items || [];
    } catch (e) {
      this._errorWatchlist = e.message || 'Failed to load watchlist';
      this._watchlist = [];
    } finally {
      this._loadingWatchlist = false;
    }
  }

  async _loadMovies(page = 1) {
    this._loading = true;
    this._errorMovies = null;
    try {
      const data = await this._fetchApi("/api/titan_media_ha/library/movies", {
        params: { page, pageSize: 50 },
      });
      this._movies = data.items || [];
      this._totalItems = data.total || 0;
      this._currentPage = page;
    } catch (e) {
      this._errorMovies = e.message || "Failed to load movies";
      this._showToast("Failed to load movies");
      this._movies = [];
    } finally {
      this._loading = false;
    }
  }

  async _loadTvShows(page = 1) {
    this._loading = true;
    this._errorTvShows = null;
    try {
      const data = await this._fetchApi("/api/titan_media_ha/library/tv", {
        params: { page, pageSize: 50 },
      });
      this._tvShows = data.items || [];
      this._totalItems = data.total || 0;
      this._currentPage = page;
    } catch (e) {
      this._errorTvShows = e.message || "Failed to load TV shows";
      this._showToast("Failed to load TV shows");
      this._tvShows = [];
    } finally {
      this._loading = false;
    }
  }

  async _loadSeasons(showKey) {
    this._loading = true;
    try {
      const data = await this._fetchApi(`/api/titan_media_ha/seasons/${showKey}`);
      this._seasons = data.seasons || [];
    } catch (e) {
      this._showToast("Failed to load seasons");
      this._seasons = [];
    } finally {
      this._loading = false;
    }
  }

  async _loadEpisodes(seasonKey) {
    this._loading = true;
    try {
      const data = await this._fetchApi(`/api/titan_media_ha/episodes/${seasonKey}`);
      this._episodes = data.episodes || [];
    } catch (e) {
      this._showToast("Failed to load episodes");
      this._episodes = [];
    } finally {
      this._loading = false;
    }
  }

  async _search(query) {
    if (!query || query.length < 2) {
      this._searchResults = [];
      return;
    }
    try {
      const data = await this._fetchApi("/api/titan_media_ha/search", {
        params: { q: query },
      });
      this._searchResults = data.results || [];
    } catch (e) {
      this._searchResults = [];
    }
  }

  // Image URL
  _getImageUrl(thumb) {
    if (!thumb) return null;
    return this._signedImageUrl(thumb);
  }

  _signedImageUrl(thumb) {
    const base = `/api/titan_media_ha/image?thumb=${encodeURIComponent(thumb)}`;

    const sigCfg = this.cfg?.image_sig || this.cfg?.imageSig || {};
    const enabled = sigCfg.enabled !== false; // default ON if configured
    const secret = sigCfg.secret || sigCfg.key || "";
    const ttl = Number(sigCfg.ttl || sigCfg.expires || 300);

    // If no secret configured, fall back to unsigned (may 401 if backend enforces signing)
    if (!enabled || !secret) return base;

    const ts = Math.floor(Date.now() / 1000);
    const payload = `${thumb}|${ts}`;
    const sig = _tmHmacSha256Base64Url(payload, secret);

    // keep ttl on client as info only; backend enforces via ts+ttl
    return `${base}&ts=${ts}&sig=${sig}`;
  }

  // Device state
  _getDeviceState(entityId) {
    const state = this.hass?.states[entityId];
    if (!state || ["unavailable", "unknown"].includes(state.state)) {
      return "unavailable";
    }
    return state.state;
  }

  // Get weather info
  _getWeather() {
    const state = this.hass?.states[this.weatherEntity];
    if (!state) return null;
    return {
      condition: state.state,
      temperature: state.attributes?.temperature,
      unit: state.attributes?.temperature_unit || "°F",
    };
  }

  // Get now playing media players
  _getNowPlaying() {
    const playing = [];
    for (const target of this.targets) {
      const state = this.hass?.states[target.entity];
      if (state && state.state === "playing") {
        playing.push({
          ...target,
          title: state.attributes?.media_title || "Playing",
          artist: state.attributes?.media_artist || state.attributes?.media_series_title || "",
          thumb: state.attributes?.entity_picture,
        });
      }
    }
    return playing;
  }

  // Get controllable lights
  _getControllableLights() {
    // If lights are configured, use those
    if (this.lights.length > 0) {
      return this.lights.map(light => {
        const state = this.hass?.states[light.entity];
        return {
          ...light,
          state: state?.state || "unavailable",
          brightness: state?.attributes?.brightness,
        };
      });
    }

    // Otherwise, try to find lights in current room
    const lightsFound = [];
    if (this._selectedRoom?.lights) {
      for (const light of this._selectedRoom.lights) {
        const entityId = light.entity ?? light;
        const state = this.hass?.states[entityId];
        if (state) {
          lightsFound.push({
            entity: entityId,
            name: light.name || state.attributes?.friendly_name || entityId,
            state: state.state,
            brightness: state.attributes?.brightness,
          });
        }
      }
    }
    return lightsFound;
  }

  // Toggle light
  async _toggleLight(entityId) {
    try {
      await this.hass.callService("light", "toggle", { entity_id: entityId });
    } catch (e) {
      this._showToast("Failed to toggle light");
    }
  }

  // Format a millisecond offset as m:ss or h:mm:ss
  _formatPosition(ms) {
    const totalSecs = Math.floor(ms / 1000);
    const hrs = Math.floor(totalSecs / 3600);
    const mins = Math.floor((totalSecs % 3600) / 60);
    const secs = totalSecs % 60;
    if (hrs > 0) return `${hrs}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
    return `${mins}:${String(secs).padStart(2, '0')}`;
  }

  // Play media
  async _playMedia(item, target, navigateToRoom = true) {
    const viewOffset = this._resumeFromBeginning ? 0 : (item.viewOffset || 0);
    const posLabel = viewOffset > 0 ? ` from ${this._formatPosition(viewOffset)}` : '';
    this._showToast(`Playing "${item.title}"${posLabel} on ${target.name}...`);

    try {
      const response = await this._fetchApi("/api/titan_media_ha/play", {
        method: "POST",
        body: {
          ratingKey: String(item.ratingKey),
          target: target.entity,
          room_name: target.name,
          viewOffset,
        },
      });
      this._showToast(`Started "${item.title}"${posLabel} on ${target.name}`);
      this._selectedItem = null;

      // Navigate to room control after playback starts
      if (navigateToRoom && target.name) {
        this._navigateToRoom(target.name);
      }
    } catch (e) {
      this._showToast(`Playback failed: ${e.message}`);
    }
  }

  // Navigate to room control tab
  _navigateToRoom(roomName) {
    // Switch to rooms tab and select the room
    this._activeTab = "rooms";
    this._setActiveRoom(roomName);
    this.requestUpdate();
  }

  // Play on specific target (room quick action) - always resumes from saved position
  _playOnTarget(item, target, event) {
    event.stopPropagation();
    this._resumeFromBeginning = false;
    this._playMedia(item, target, true);
  }

  // Per-player seek state for Now Playing sidebar
  _npSeekState(entityId) {
    return this._npSeek[entityId] || { seeking: false, value: 0, failed: false };
  }

  async _playNextEpisode(item, target, event) {
    event.stopPropagation();
    this._showToast('Finding next episode…');
    try {
      const data = await this._fetchApi(`/api/titan_media_ha/episodes/${item.parentRatingKey}`);
      const episodes = data.episodes || [];
      const currentIndex = episodes.findIndex(ep => String(ep.ratingKey) === String(item.ratingKey));
      if (currentIndex < 0 || currentIndex >= episodes.length - 1) {
        this._showToast("No next episode — you're all caught up!");
        return;
      }
      const nextEp = { ...episodes[currentIndex + 1], viewOffset: 0 };
      await this._playMedia(nextEp, target, true);
    } catch (e) {
      this._showToast(`Failed to find next episode: ${e.message}`);
    }
  }

  // Resolve a watchlist item's global Plex ID to a local ratingKey, then play/browse
  async _playWatchlistItem(item, target, event) {
    event.stopPropagation();
    this._showToast(`Finding "${item.title}" in your library…`);
    try {
      const resolved = await this._fetchApi('/api/titan_media_ha/watchlist/resolve', {
        method: 'POST',
        body: { title: item.title, year: item.year || null, type: item.type || 'movie' },
      });
      if (!resolved.success || !resolved.ratingKey) {
        this._showToast(`"${item.title}" not found in local library`);
        return;
      }
      if (item.type === 'show') {
        // Open season/episode browser with the local ratingKey
        this._onItemClick({ ...item, ratingKey: resolved.ratingKey, type: 'show' });
      } else {
        await this._playMedia({ ...item, ratingKey: resolved.ratingKey, viewOffset: 0 }, target, true);
      }
    } catch (e) {
      this._showToast(`Not found in local library: ${item.title}`);
    }
  }

  // Format remaining time for Continue Watching (e.g., "45 min left")
  _formatTimeRemaining(viewOffset, duration) {
    if (!viewOffset || !duration || duration <= viewOffset) return '';

    const remainingMs = duration - viewOffset;
    const remainingMins = Math.floor(remainingMs / 60000);

    if (remainingMins < 1) return 'Less than 1 min left';
    if (remainingMins < 60) return `${remainingMins} min left`;

    const hours = Math.floor(remainingMins / 60);
    const mins = remainingMins % 60;

    if (mins === 0) return `${hours} hr left`;
    return `${hours} hr ${mins} min left`;
  }

  // Find the on-deck (in-progress) episode for a given TV show.
  // Matches by grandparentRatingKey (most reliable) or grandparentTitle fallback.
  _findOnDeckEpisode(showItem) {
    if (!showItem || !this._onDeck?.length) return null;
    return this._onDeck.find(ep =>
      ep.type === 'episode' && (
        String(ep.grandparentRatingKey) === String(showItem.ratingKey) ||
        ep.grandparentTitle === showItem.title
      )
    ) || null;
  }

  // Toast
  _showToast(message) {
    this._toast = message;
    setTimeout(() => {
      this._toast = null;
      this.requestUpdate();
    }, 3000);
  }

  // Tab change
  _onTabChange(tab) {
    this._activeTab = tab;
    this._selectedItem = null;
    this._seasons = [];
    this._episodes = [];
    this._searchQuery = "";
    this._searchResults = [];
    this._resumeFromBeginning = false;

    switch (tab) {
      case "movies":
        if (this._movies.length === 0) this._loadMovies();
        break;
      case "tv":
        if (this._tvShows.length === 0) this._loadTvShows();
        break;
      case "recently_added":
        this._loadRecentlyAdded();
        break;
      case "on_deck":
        this._loadOnDeck();
        break;
      case "home":
        // Refresh Continue Watching + Recently Added whenever user returns to Home
        this._loadOnDeck(true);
        this._loadRecentlyAdded();
        break;
      case "rooms":
        // Auto-select a playing room when navigating to the Rooms tab
        this._autoSelectPlayingRoom();
        break;
      case "watchlist":
        this._loadWatchlist();
        break;
    }
  }

  // Room change
  _onRoomChange(e) {
    const roomName = e.target.value;
    if (roomName === "") {
      this._selectedRoom = null;
    } else {
      this._selectedRoom = this.rooms.find(r => r.name === roomName) || null;
    }
  }

  // Search input
  _onSearchInput(e) {
    this._searchQuery = e.target.value;
    clearTimeout(this._searchTimeout);
    this._searchTimeout = setTimeout(() => {
      this._search(this._searchQuery);
    }, 300);
  }

  // Item click
  _onItemClick(item) {
    this._resumeFromBeginning = false;
    if (item.type === "show") {
      this._selectedItem = item;
      this._loadSeasons(item.ratingKey);
    } else {
      this._selectedItem = item;
    }
  }

  // Season click
  _onSeasonClick(season) {
    this._selectedSeason = season;
    this._loadEpisodes(season.ratingKey);
  }

  // Episode click
  _onEpisodeClick(episode) {
    this._selectedItem = episode;
  }

  // Close modal
  _closeModal() {
    this._selectedItem = null;
    this._seasons = [];
    this._episodes = [];
    this._selectedSeason = null;
    this._resumeFromBeginning = false;
  }

  // Weather condition icon
  _getWeatherIcon(condition) {
    const icons = {
      "clear-night": "🌙",
      "cloudy": "☁️",
      "fog": "🌫️",
      "hail": "🌨️",
      "lightning": "⚡",
      "lightning-rainy": "⛈️",
      "partlycloudy": "⛅",
      "pouring": "🌧️",
      "rainy": "🌧️",
      "snowy": "❄️",
      "snowy-rainy": "🌨️",
      "sunny": "☀️",
      "windy": "💨",
      "windy-variant": "💨",
      "exceptional": "⚠️",
    };
    return icons[condition] || "🌡️";
  }


  // --- Auth image helpers (wrappers around module-level functions) ---
  _fetchWithHassAuth(url, options = {}) {
    return _fetchWithHassAuth(this.hass, url, options);
  }

  _authFetchImage(url) {
    return _authFetchImage(this.hass, url);
  }

  _loadImgBlobIntoTag(imgEl, url) {
    return _loadImgBlobIntoTag(this.hass, imgEl, url);
  }

  // Render avatar - supports both emoji and image URLs
  _renderAvatar(avatar, name) {
    if (!avatar) {
      return html`<div class="avatar">👤</div>`;
    }
    // Check if avatar is a URL (starts with / or http)
    if (avatar.startsWith('/') || avatar.startsWith('http')) {
      return html`<img class="avatar avatar-img" src="${avatar}" alt="${name || 'User'}" />`;
    }
    // Otherwise treat as emoji
    return html`<div class="avatar">${avatar}</div>`;
  }

  // Render
  render() {
    if (!this.hass) {
      return html`<div class="loading">Loading...</div>`;
    }

    // Show user picker if configured
    if (this._showUserPicker && this.users.length > 0) {
      return this._renderUserPicker();
    }

    return html`
      <div class="root">
        ${this._isOffline ? html`
          <div class="offline-banner">
            <span class="offline-icon">📡</span>
            <span>You're offline. Some features may not work.</span>
          </div>
        ` : ''}
        <header class="header">
          <div class="header-left">
            <h1 class="logo">Titan Media</h1>
            <span class="version">v${this.version}</span>
          </div>
          ${this._renderTabs()}
          <div class="header-right">
            ${this._activeUser ? html`
              <button class="user-btn" @click=${() => this._showUserPicker = true}>
                <span class="user-avatar">${this._activeUser.avatar || "👤"}</span>
                <span class="user-name">${this._activeUser.name}</span>
              </button>
            ` : ""}
          </div>
        </header>

        <main class="main">
          ${this._renderContent()}
        </main>

        ${this._selectedItem ? this._renderModal() : ""}
        ${this._toast ? html`<div class="toast">${this._toast}</div>` : ""}
        ${this._loading ? this._renderLoading() : ""}
      </div>
    `;
  }

  _renderUserPicker() {
    return html`
      <div class="user-picker-overlay">
        <div class="user-picker">
          <h2 class="picker-title">Who's Watching?</h2>
          <div class="picker-users">
            ${this.users.map(user => html`
              <button class="picker-user" @click=${() => this._selectUser(user)}>
                <span class="picker-avatar">${user.avatar || "👤"}</span>
                <span class="picker-name">${user.name}</span>
              </button>
            `)}
          </div>
        </div>
      </div>
    `;
  }

  _renderTabs() {
    const tabs = [
      { id: "home", label: "Home", icon: "🏠" },
      { id: "rooms", label: "Rooms", icon: "🚪" },
      { id: "lights", label: "Lights", icon: "💡" },
      { id: "movies", label: "Movies", icon: "🎬" },
      { id: "tv", label: "TV Shows", icon: "📺" },
    ];

    if (this.features.music !== false) {
      tabs.push({ id: "music", label: "Music", icon: "🎵" });
    }
    tabs.push({ id: "watchlist", label: "Watchlist", icon: "🔖" });

    return html`
      <nav class="tabs">
        ${tabs.map(tab => html`
          <button
            class="tab ${this._activeTab === tab.id ? "active" : ""}"
            @click=${() => this._onTabChange(tab.id)}
          >
            <span class="tab-icon">${tab.icon}</span>
            <span class="tab-label">${tab.label}</span>
          </button>
        `)}
      </nav>
    `;
  }

  _renderContent() {
    switch (this._activeTab) {
      case "home":
        return this._renderHome();
      case "rooms":
        return this._renderRoomsTab();
      case "lights":
        return this._renderLightsTab();
      case "movies":
        return this._renderMediaGrid(this._movies, "movie");
      case "tv":
        return this._renderMediaGrid(this._tvShows, "show");
      case "recently_added":
        return this._renderMediaGrid(this._recentlyAdded, "mixed");
      case "on_deck":
        return this._renderMediaGrid(this._onDeck, "mixed");
      case "music":
        return this._renderMusic();
      case "watchlist":
        return this._renderWatchlistTab();
      default:
        return html`<div>Unknown tab</div>`;
    }
  }

  _renderHome() {
    const weather = this.weatherData;
    const nowPlaying = this.nowPlayingMedia;
    const rooms = this.enrichedRooms;
    const family = this.familyMembers;

    return html`
      <div class="home-grid">
        <!-- Left Sidebar -->
        <div class="home-sidebar-left">
          <!-- Family Card -->
          ${family.length > 0 ? html`
            <div class="home-card">
              <div class="family-grid">
                ${family.map(member => html`
                  <div class="family-member">
                    <div class="avatar-container">
                      ${this._renderAvatar(member.avatar, member.name)}
                      <span class="status-badge ${member.isHome ? 'home' : 'away'}">
                        ${member.isHome ? 'Home' : 'Away'}
                      </span>
                    </div>
                    <div class="member-name">${member.name}</div>
                    ${member.device ? html`<div class="member-device">📱 ${member.device}</div>` : ''}
                    ${member.battery !== null ? html`
                      <div class="battery ${member.battery < 20 ? 'low' : ''}">🔋 ${member.battery}%</div>
                    ` : ''}
                  </div>
                `)}
              </div>
            </div>
          ` : ''}

          <!-- Time & Weather Card -->
          <div class="home-card weather-card" @click=${() => this._toggleWeatherPopup()}>
            <div class="time-display">${this.timeString}</div>
            <div class="date-display">${this.dateString}</div>
            ${weather ? html`
              <div class="weather-row">
                <span class="weather-icon">${weather.icon}</span>
                <div class="weather-info">
                  <div class="temp">${weather.temperature}°F</div>
                  ${weather.feelsLike ? html`
                    <div class="feels-like">Feels like ${weather.feelsLike}°F</div>
                  ` : ''}
                  <div class="condition">${weather.condition}</div>
                </div>
              </div>
              <div class="weather-details">
                <span>💧 ${weather.humidity}%</span>
                <span>💨 ${weather.windSpeed} mph</span>
                ${weather.uvIndex !== null ? html`<span>☀️ UV ${weather.uvIndex}</span>` : ''}
              </div>
              ${weather.visibility !== '--' ? html`
                <div class="weather-details">
                  <span>👁️ ${weather.visibility} km</span>
                  ${weather.pressure !== '--' ? html`<span>🔽 ${weather.pressure} hPa</span>` : ''}
                </div>
              ` : ''}
              <div class="tap-hint">Tap for forecast</div>
            ` : html`
              <div class="weather-row">
                <span class="weather-icon">🌡️</span>
                <div class="weather-info">
                  <div class="temp">--°F</div>
                  <div class="condition">Weather unavailable</div>
                </div>
              </div>
              <div class="weather-details">
                <span class="weather-hint">Check weather_entity in config</span>
              </div>
            `}
          </div>

          <!-- Profile Card -->
          ${this._activeUser ? html`
            <div class="home-card">
              <div class="profile-compact">
                <span class="profile-avatar-sm">${this._activeUser.avatar || "👤"}</span>
                <span class="profile-name-sm">${this._activeUser.name}</span>
                <button class="profile-switch-sm" @click=${() => this._showUserPicker = true}>Switch</button>
              </div>
            </div>
          ` : ''}

          <!-- Lights Overview Card -->
          ${this._renderLightsOverviewCard()}
        </div>

        <!-- Center Content -->
        <div class="home-center">
          <!-- Rooms Grid -->
          ${rooms.length > 0 ? html`
            <div class="section">
              <div class="rooms-grid">
                ${rooms.map(room => html`
                  <div
                    class="room-card ${room.isActive ? 'active' : ''}"
                    @click=${() => this._navigateToRoom(room.name)}
                  >
                    <div class="room-header">
                      <div>
                        <div class="room-name">${room.name}</div>
                        ${room.totalLights > 0 ? html`
                          <div class="room-lights">
                            ${room.lightsOn > 0 ? `${room.lightsOn} light${room.lightsOn > 1 ? 's' : ''} on` : 'Lights off'}
                          </div>
                        ` : ''}
                        ${room.mediaTitle ? html`
                          <div class="room-media-title">▶ ${room.mediaTitle}</div>
                        ` : ''}
                      </div>
                      <div class="room-icon">${room.icon || "🏠"}</div>
                    </div>
                    <div class="room-controls">
                      ${room.totalLights > 0 ? html`
                        <button
                          class="control-btn ${room.lightsOn > 0 ? 'on' : ''}"
                          @click=${(e) => { e.stopPropagation(); this._toggleRoomLights(room); }}
                          title="${room.lightsOn > 0 ? 'Turn lights off' : 'Turn lights on'}"
                        >💡${room.lightsOn > 0 ? room.lightsOn : ''}</button>
                      ` : ''}
                      <button
                        class="control-btn ${room.isOn ? 'media-on' : ''}"
                        title="Open room controls"
                        @click=${(e) => { e.stopPropagation(); this._navigateToRoom(room.name); }}
                      >📺</button>
                    </div>
                  </div>
                `)}
              </div>
            </div>
          ` : ''}

          <!-- Continue Watching -->
          ${this._errorOnDeck ? html`
            <div class="section">
              <h2 class="section-title">Continue Watching</h2>
              <div class="error-state">
                <span class="error-icon">⚠️</span>
                <span class="error-message">${this._errorOnDeck}</span>
                <button class="retry-btn" @click=${() => this._loadOnDeck()}>
                  <span class="retry-icon">↻</span> Retry
                </button>
              </div>
            </div>
          ` : this._onDeck.length > 0 ? html`
            <div class="section">
              <h2 class="section-title">Continue Watching</h2>
              <div class="horizontal-scroll">
                ${this._onDeck.slice(0, 20).map(item => this._renderPosterCard(item))}
              </div>
            </div>
          ` : ''}

          <!-- Recently Added -->
          ${this._recentlyAdded.length > 0 ? html`
            <div class="section">
              <h2 class="section-title">Recently Added</h2>
              <div class="horizontal-scroll">
                ${this._recentlyAdded.slice(0, 20).map(item => this._renderPosterCard(item))}
              </div>
            </div>
          ` : ''}
        </div>

        <!-- Right Sidebar -->
        <div class="home-sidebar-right">
          <!-- Now Playing Card -->
          <div class="home-card now-playing-card">
            <div class="now-playing-header">
              <span class="now-playing-icon">🎬</span>
              <h3 class="card-title">Now Playing</h3>
              ${nowPlaying.length > 0 ? html`
                <span class="now-playing-count">${nowPlaying.length}</span>
              ` : ''}
            </div>
            ${nowPlaying.length === 0 ? html`
              <div class="no-media">
                <div class="no-media-icon">📺</div>
                <div class="no-media-text">Nothing playing</div>
              </div>
            ` : html`
              <div class="home-np-list">
                ${nowPlaying.map(player => {
                  const containerId = `mediocre-home-${player.entity.replace(/[._]/g, '-')}`;
                  setTimeout(() => this._createMediocreCard(player.entity, containerId), 0);
                  const room = rooms.find(r => r.tv === player.entity);
                  const mediaTitle = room?.mediaTitle;

                  // Seek state for this player
                  const npSeek = this._npSeekState(player.entity);
                  const roomDef = this.roomDefinitions.find(r => r.tv === player.entity);
                  const plexEntityId = roomDef ? this._findPlexEntity(roomDef) : null;
                  const plexState = plexEntityId ? this.hass?.states[plexEntityId] : null;
                  const plexIsLive = plexState && (plexState.state === 'playing' || plexState.state === 'paused');
                  const hasDuration = (plexState?.attributes?.media_duration || 0) > 0;
                  const srcState = (plexIsLive && hasDuration) ? plexState : (this.hass?.states[player.entity] || null);
                  const seekEntity = (plexIsLive && hasDuration) ? plexEntityId : player.entity;
                  const pos = srcState?.attributes?.media_position || 0;
                  const dur = srcState?.attributes?.media_duration || 0;
                  const hasDur = dur > 0;
                  // Auto-advance position in real time using media_position_updated_at.
                  // HA polls Plex every ~30s; this interpolates between polls so the
                  // slider ticks forward every second (driven by _timeInterval).
                  const posUpdatedAt = srcState?.attributes?.media_position_updated_at;
                  const isPlaying = srcState?.state === 'playing';
                  const elapsed = posUpdatedAt
                    ? Math.max(0, (Date.now() - new Date(posUpdatedAt).getTime()) / 1000)
                    : 0;
                  const livePos = hasDur ? Math.min(pos + (isPlaying ? elapsed : 0), dur) : pos;
                  const displayPos = npSeek.seeking ? npSeek.value : Math.round(livePos);

                  // Volume: prefer room.speaker (receiver/speaker knows actual volume),
                  // fall back to the TV entity only if no speaker is configured.
                  const volEntity = roomDef?.speaker || player.entity;
                  const volState  = this.hass?.states[volEntity];
                  const volFeatures = volState?.attributes?.supported_features || 0;
                  const supportsVolSet  = (volFeatures & 4) !== 0;
                  const supportsVolMute = (volFeatures & 8) !== 0;
                  const vol    = volState?.attributes?.volume_level || 0;
                  const volPct = Math.round(vol * 100);
                  const isMuted = volState?.attributes?.is_volume_muted ?? false;

                  // Artwork: only use the Plex entity picture (HA-proxied, reliable).
                  // TV entity pictures (Fire TV / AndroidTV) 401 frequently because the
                  // device's media proxy has no accessible image — skip that fallback.
                  const artUrl = (plexIsLive && plexState?.attributes?.entity_picture)
                    ? plexState.attributes.entity_picture
                    : null;

                  return html`
                    <div class="home-np-entry">
                      <div class="np-entry-header">
                        ${artUrl ? html`<img class="np-art-thumb" src="${artUrl}" alt=""
                            onerror="this.style.display='none';this.nextElementSibling.style.display='flex'" /><div class="np-art-thumb np-art-placeholder" style="display:none">${player.icon || '📺'}</div>` : html`<div class="np-art-thumb np-art-placeholder">${player.icon || '📺'}</div>`}
                        <div class="np-entry-title-area">
                          <div class="np-section-header">
                            <span>${player.name}</span>
                            <span class="np-state ${player.state}">${player.state}</span>
                          </div>
                          ${mediaTitle ? html`<div class="np-media-title">▶ ${mediaTitle}</div>` : ''}
                        </div>
                      </div>
                      <!-- Controls row: play/pause + volume -->
                      <div class="np-controls-row">
                        <button class="np-play-btn"
                          @click=${() => this.hass.callService('media_player',
                            player.state === 'playing' ? 'media_pause' : 'media_play',
                            { entity_id: player.entity })}
                          title="${player.state === 'playing' ? 'Pause' : 'Play'}">
                          ${player.state === 'playing' ? '⏸' : '▶'}
                        </button>
                        ${(supportsVolSet || supportsVolMute) ? html`
                        <div class="np-vol-row">
                          ${supportsVolMute ? html`
                          <button class="np-mute-btn ${isMuted ? 'muted' : ''}"
                            @click=${() => this.hass.callService('media_player', 'volume_mute',
                              { entity_id: volEntity, is_volume_muted: !isMuted })}>
                            ${isMuted ? '🔇' : '🔊'}
                          </button>` : ''}
                          ${supportsVolSet ? html`
                          <input type="range" class="np-vol-slider" min="0" max="100"
                            .value=${String(volPct)}
                            @input=${(e) => this.hass.callService('media_player', 'volume_set',
                              { entity_id: volEntity, volume_level: parseFloat(e.target.value) / 100 })} />
                          <span class="np-vol-pct">${volPct}%</span>` : ''}
                        </div>` : html`<span class="np-vol-na">Vol: device remote</span>`}
                      </div>
                      <!-- Seek slider -->
                      ${hasDur ? html`
                        <div class="np-seek-row">
                          <div class="np-seek-times">
                            <span class="np-seek-pos">${this._formatDuration(displayPos)}</span>
                            <span class="np-seek-sep"> / </span>
                            <span class="np-seek-dur">-${this._formatDuration(Math.max(0, dur - displayPos))}</span>
                          </div>
                          ${npSeek.failed ? html`
                            <div class="media-seek-bar-track">
                              <div class="media-seek-bar-fill" style="width:${dur > 0 ? Math.round((displayPos / dur) * 100) : 0}%"></div>
                            </div>
                          ` : html`
                            <input type="range" class="np-seek-slider"
                              min="0" max=${Math.round(dur)}
                              .value=${displayPos}
                              @mousedown=${() => { this._npSeek = { ...this._npSeek, [player.entity]: { ...npSeek, seeking: true, value: Math.round(pos) } }; }}
                              @touchstart=${() => { this._npSeek = { ...this._npSeek, [player.entity]: { ...npSeek, seeking: true, value: Math.round(pos) } }; }}
                              @input=${(e) => { this._npSeek = { ...this._npSeek, [player.entity]: { ...this._npSeekState(player.entity), value: parseFloat(e.target.value) } }; }}
                              @change=${async (e) => {
                                const newPos = parseFloat(e.target.value);
                                this._npSeek = { ...this._npSeek, [player.entity]: { seeking: true, value: newPos, failed: false } };
                                try {
                                  await this.hass.callService('media_player', 'media_seek', { entity_id: seekEntity, seek_position: newPos });
                                  setTimeout(() => { this._npSeek = { ...this._npSeek, [player.entity]: { seeking: false, value: newPos, failed: false } }; }, 3000);
                                } catch (_) {
                                  this._npSeek = { ...this._npSeek, [player.entity]: { seeking: false, value: 0, failed: true } };
                                }
                              }} />
                          `}
                        </div>
                      ` : ''}
                      <div id="${containerId}" class="mediocre-container">
                        <div class="mediocre-loading">Loading...</div>
                      </div>
                    </div>
                  `;
                })}
              </div>
            `}
          </div>

          <!-- Refresh Continue Watching -->
          <button
            class="refresh-ondeck-btn ${this._loadingOnDeck ? 'loading' : ''}"
            @click=${() => this._loadOnDeck()}
            title="Refresh Continue Watching"
            ?disabled=${this._loadingOnDeck}
          >
            <span class="refresh-ondeck-icon">↻</span>
            <div class="refresh-ondeck-text">
              <span class="refresh-ondeck-title">${this._loadingOnDeck ? 'Refreshing…' : 'Refresh'}</span>
              <span class="refresh-ondeck-subtitle">${this._onDeckRefreshedAt ? `Updated ${this._onDeckRefreshedAt}` : 'Continue Watching'}</span>
            </div>
          </button>

          <!-- Coming Soon / Downloads card -->
          ${this._renderArrCard()}
        </div>
      </div>

      <!-- Weather Popup -->
      ${this._showWeatherPopup && weather ? html`
        <div class="modal-overlay" @click=${() => this._showWeatherPopup = false}>
          <div class="weather-popup" @click=${(e) => e.stopPropagation()}>
            <button class="modal-close" @click=${() => this._showWeatherPopup = false}>✕</button>
            <div class="weather-current">
              <span class="current-icon">${weather.icon}</span>
              <div class="current-details">
                <div class="current-temp">${weather.temperature}°F</div>
                <div class="current-condition">${weather.condition}</div>
                <div class="current-meta">
                  <span>💧 ${weather.humidity}%</span>
                  <span>💨 ${weather.windSpeed} mph</span>
                </div>
              </div>
            </div>
            ${weather.forecast?.length > 0 ? html`
              <h3 class="forecast-header">5-Day Forecast</h3>
              <div class="forecast-grid">
                ${weather.forecast.slice(0, 5).map(day => html`
                  <div class="forecast-day">
                    <div class="forecast-date">${new Date(day.datetime).toLocaleDateString('en-US', { weekday: 'short' })}</div>
                    <div class="forecast-icon">${this._getWeatherIcon(day.condition)}</div>
                    <div class="forecast-temps">
                      <span class="temp-high">${Math.round(day.temperature)}°</span>
                      ${day.templow ? html`<span class="temp-low">${Math.round(day.templow)}°</span>` : ''}
                    </div>
                    <div class="forecast-condition">${day.condition}</div>
                  </div>
                `)}
              </div>
            ` : html`
              <div class="no-forecast">No forecast available</div>
            `}
          </div>
        </div>
      ` : ''}
    `;
  }

  _renderRoomCard(room) {
    // This method is now integrated into _renderHome
    return '';
  }

  _renderTargetCard(target) {
    const state = this._getDeviceState(target.entity);
    const isActive = state === "playing" || state === "on" || state === "idle";

    return html`
      <div class="target-card ${isActive ? "active" : ""}">
        <span class="target-icon">${target.icon || "📺"}</span>
        <span class="target-name">${target.name}</span>
        <span class="target-state ${state}">${state}</span>
      </div>
    `;
  }

  // ── Sort / filter helpers ─────────────────────────────────────────────────
  _getSortFilter() {
    const isMovies = this._activeTab === 'movies';
    return {
      sort:   isMovies ? this._movieSort   : this._tvSort,
      filter: isMovies ? this._movieFilter : this._tvFilter,
    };
  }

  _applyLibrarySortFilter(items) {
    const { sort, filter } = this._getSortFilter();

    // Filter
    let out = items;
    if (filter === 'unwatched') {
      out = out.filter(i => !i.viewCount || i.viewCount === 0);
    } else if (filter === 'watched') {
      out = out.filter(i => i.viewCount && i.viewCount > 0);
    } else if (filter === 'in_progress') {
      out = out.filter(i => i.viewOffset && i.viewOffset > 0);
    }

    // Sort
    out = [...out].sort((a, b) => {
      switch (sort) {
        case 'year_desc': return (b.year || 0) - (a.year || 0);
        case 'year_asc':  return (a.year || 0) - (b.year || 0);
        case 'rating':    return (parseFloat(b.rating) || 0) - (parseFloat(a.rating) || 0);
        case 'added':     return (b.addedAt || 0) - (a.addedAt || 0);
        case 'title':
        default:
          return (a.title || '').localeCompare(b.title || '');
      }
    });

    return out;
  }

  _renderSortFilter() {
    const isMovies = this._activeTab === 'movies' || this._activeTab === 'tv';
    if (!isMovies) return '';

    const { sort, filter } = this._getSortFilter();
    const setSort = (v) => {
      if (this._activeTab === 'movies') this._movieSort = v;
      else this._tvSort = v;
    };
    const setFilter = (v) => {
      if (this._activeTab === 'movies') this._movieFilter = v;
      else this._tvFilter = v;
    };

    return html`
      <div class="sort-filter-row">
        <div class="sort-filter-group">
          <span class="sort-filter-label">Sort</span>
          <div class="sort-filter-pills">
            ${[
              { v: 'title',     label: 'A–Z' },
              { v: 'year_desc', label: 'Newest' },
              { v: 'year_asc',  label: 'Oldest' },
              { v: 'rating',    label: 'Rating' },
              { v: 'added',     label: 'Added' },
            ].map(opt => html`
              <button
                class="sort-pill ${sort === opt.v ? 'active' : ''}"
                @click=${() => setSort(opt.v)}
              >${opt.label}</button>
            `)}
          </div>
        </div>
        <div class="sort-filter-group">
          <span class="sort-filter-label">Filter</span>
          <div class="sort-filter-pills">
            ${[
              { v: 'all',         label: 'All' },
              { v: 'unwatched',   label: 'Unwatched' },
              { v: 'watched',     label: 'Watched' },
              { v: 'in_progress', label: 'In Progress' },
            ].map(opt => html`
              <button
                class="sort-pill ${filter === opt.v ? 'active' : ''}"
                @click=${() => setFilter(opt.v)}
              >${opt.label}</button>
            `)}
          </div>
        </div>
      </div>
    `;
  }

  _renderMediaGrid(items, type) {
    // Apply sort/filter for movies & tv tabs
    const displayItems = (this._activeTab === 'movies' || this._activeTab === 'tv')
      ? this._applyLibrarySortFilter(items)
      : items;

    if (displayItems.length === 0 && !this._loading) {
      return html`
        <div class="media-section">
          <div class="media-header">
            ${this._renderSearch()}
            ${this._renderSortFilter()}
            ${this.rooms.length > 0 ? this._renderRoomSelector() : ""}
          </div>
          <div class="empty-state">
            <div class="empty-icon">${type === "movie" ? "🎬" : "📺"}</div>
            <div class="empty-text">No items found</div>
          </div>
        </div>
      `;
    }

    // Use virtual scrolling for large lists (>50 items)
    const useVirtualScroll = displayItems.length > 50;

    if (!useVirtualScroll) {
      // Standard rendering for small lists
      return html`
        <div class="media-section">
          <div class="media-header">
            ${this._renderSearch()}
            ${this._renderSortFilter()}
            ${this.rooms.length > 0 ? this._renderRoomSelector() : ""}
          </div>
          <div class="media-grid">
            ${displayItems.map(item => this._renderPosterCard(item, type))}
          </div>
        </div>
      `;
    }

    // Virtual scrolling for large lists
    const params = this._getVirtualScrollParams(displayItems.length);
    const visibleItems = displayItems.slice(params.startIndex, params.endIndex);

    return html`
      <div class="media-section">
        <div class="media-header">
          ${this._renderSearch()}
          ${this._renderSortFilter()}
          ${this.rooms.length > 0 ? this._renderRoomSelector() : ""}
          <div class="virtual-scroll-info">
            Showing ${params.startIndex + 1}–${Math.min(params.endIndex, displayItems.length)} of ${displayItems.length}
          </div>
        </div>
        <div
          class="virtual-scroll-container"
          @scroll=${this._onVirtualScroll}
        >
          <div
            class="virtual-scroll-spacer"
            style="height: ${params.totalHeight}px;"
          >
            <div
              class="media-grid virtual-grid"
              style="transform: translateY(${params.offsetY}px);"
            >
              ${visibleItems.map(item => this._renderPosterCard(item, type))}
            </div>
          </div>
        </div>
        ${this._renderLoadMoreButton(items.length)}
      </div>
    `;
  }

  _renderLoadMoreButton(currentCount) {
    // Show load more if we have pagination and might have more items
    if (this._totalItems > currentCount) {
      return html`
        <div class="load-more-container">
          <button
            class="load-more-btn"
            @click=${() => this._loadNextPage()}
            ?disabled=${this._loading}
          >
            ${this._loading ? 'Loading...' : `Load More (${currentCount} of ${this._totalItems})`}
          </button>
        </div>
      `;
    }
    return "";
  }

  async _loadNextPage() {
    const nextPage = this._currentPage + 1;
    if (this._activeTab === 'movies') {
      await this._loadMoreMovies(nextPage);
    } else if (this._activeTab === 'tv') {
      await this._loadMoreTvShows(nextPage);
    }
  }

  async _loadMoreMovies(page) {
    this._loading = true;
    try {
      const data = await this._fetchApi("/api/titan_media_ha/library/movies", {
        params: { page, pageSize: 50 },
      });
      this._movies = [...this._movies, ...(data.items || [])];
      this._totalItems = data.total || this._movies.length;
      this._currentPage = page;
    } catch (e) {
      this._showToast("Failed to load more movies");
    } finally {
      this._loading = false;
    }
  }

  async _loadMoreTvShows(page) {
    this._loading = true;
    try {
      const data = await this._fetchApi("/api/titan_media_ha/library/tv", {
        params: { page, pageSize: 50 },
      });
      this._tvShows = [...this._tvShows, ...(data.items || [])];
      this._totalItems = data.total || this._tvShows.length;
      this._currentPage = page;
    } catch (e) {
      this._showToast("Failed to load more TV shows");
    } finally {
      this._loading = false;
    }
  }

  _renderRoomSelector() {
    return html`
      <div class="room-selector">
        <label class="room-selector-label">Play to:</label>
        <select class="room-select" @change=${this._onRoomChange}>
          <option value="">All Rooms</option>
          ${this.rooms.map(room => html`
            <option value="${room.name}" ?selected=${this._selectedRoom?.name === room.name}>
              ${room.icon || ""} ${room.name}
            </option>
          `)}
        </select>
      </div>
    `;
  }

  _renderSearch() {
    if (this._activeTab === "music" || this._activeTab === "home") return "";

    return html`
      <div class="search-container">
        <input
          type="text"
          class="search-input"
          placeholder="Search..."
          .value=${this._searchQuery}
          @input=${this._onSearchInput}
        />
        ${this._searchQuery ? html`
          <button class="search-clear" @click=${() => { this._searchQuery = ""; this._searchResults = []; }}>✕</button>
        ` : ""}
        ${this._searchResults.length > 0 ? html`
          <div class="search-results">
            ${this._searchResults.map(item => html`
              <div class="search-result" @click=${() => this._onItemClick(item)}>
                <img class="search-thumb" data-thumb-url="${this._getImageUrl(item.thumb)}" src="${TRANSPARENT_PIXEL}" alt="" onerror="this.style.display='none'" />
                <div class="search-info">
                  <div class="search-title">${item.title}</div>
                  <div class="search-meta">${item.year} · ${item.type}</div>
                </div>
              </div>
            `)}
          </div>
        ` : ""}
      </div>
    `;
  }

  _renderPosterCard(item, type = "movie", isWatchlist = false) {
    const title = item.title || item.grandparentTitle || "Unknown";
    const year = item.year || "";
    const thumb = item.thumb || item.grandparentThumb;
    const itemType = item.type || type;
    const hasProgress = item.viewOffset && item.duration;
    const progress = hasProgress ? (item.viewOffset / item.duration) * 100 : 0;
    const timeRemaining = this._formatTimeRemaining(item.viewOffset, item.duration);
    const isShow = itemType === "show";

    return html`
      <div class="media-card" @click=${() => this._onItemClick({ ...item, type: itemType })}>
        <div class="media-poster">
          ${thumb ? html`
            <img
              data-thumb-url="${this._getImageUrl(thumb)}"
              src="${TRANSPARENT_PIXEL}"
              alt="${title}"
              loading="lazy"
              onerror="this.style.display='none'"
            />
          ` : ""}
          <div class="poster-fallback">${isShow ? "📺" : "🎬"}</div>
          ${hasProgress ? html`
            <div class="progress-bar">
              <div class="progress-fill" style="width: ${progress}%"></div>
            </div>
          ` : ""}
          ${timeRemaining ? html`
            <div class="time-remaining">${timeRemaining}</div>
          ` : ""}
          ${isWatchlist ? html`
            ${isShow ? html`
              <!-- Watchlist show: single Browse button resolves then opens episode picker -->
              <div class="room-quick-actions watchlist-show-actions">
                <button class="room-action-btn watchlist-browse-btn"
                  @click=${(e) => { e.stopPropagation(); this._playWatchlistItem(item, null, e); }}
                  title="Browse episodes in library">
                  📚
                </button>
              </div>
            ` : this.targets.length > 0 ? html`
              <!-- Watchlist movie: per-target play buttons using resolve flow -->
              <div class="room-quick-actions">
                ${this.targets.slice(0, 4).map(target => html`
                  <button class="room-action-btn"
                    @click=${(e) => this._playWatchlistItem(item, target, e)}
                    title="Watch in ${target.name}">
                    ${target.icon || "📺"}
                  </button>
                `)}
              </div>
            ` : ""}
          ` : html`
            ${(!isShow && this.targets.length > 0) ? html`
              <div class="room-quick-actions">
                ${this.targets.slice(0, 4).map(target => html`
                  <button
                    class="room-action-btn"
                    @click=${(e) => this._playOnTarget(item, target, e)}
                    title="Watch in ${target.name}"
                  >
                    ${target.icon || "📺"}
                  </button>
                `)}
              </div>
            ` : ""}
            ${(itemType === "episode" && this.targets.length > 0) ? html`
              <div class="room-quick-actions next-ep-actions">
                ${this.targets.slice(0, 4).map(target => html`
                  <button
                    class="room-action-btn next-ep-btn"
                    @click=${(e) => this._playNextEpisode(item, target, e)}
                    title="Play next episode in ${target.name}"
                  >
                    ⏭
                  </button>
                `)}
              </div>
            ` : ""}
          `}
        </div>
        <div class="media-info">
          <div class="media-title">${title}</div>
          <div class="media-year">${year}</div>
        </div>
      </div>
    `;
  }

  get _musicSpeakers() {
    return [
      { id: 'media_player.home_group_2',              name: 'All Rooms', icon: '🏠', color: '#14b8a6' },
      { id: 'media_player.burgundy_bedroom_speaker',  name: 'Bedroom',   icon: '🛏️', color: '#3b82f6' },
      { id: 'media_player.bathroom_speaker',          name: 'Bathroom',  icon: '🚿', color: '#a855f7' },
      { id: 'media_player.office_speaker',            name: 'Office',    icon: '💻', color: '#eab308' },
      { id: 'media_player.living_room_speaker',       name: 'Living',    icon: '🛋️', color: '#ef4444' },
      { id: 'media_player.kitchen_display',           name: 'Kitchen',   icon: '🍳', color: '#f97316' },
      { id: 'media_player.basement_receiver',         name: 'Basement',  icon: '🎬', color: '#22c55e' },
    ];
  }

  // Fallback playlist list used when MA browse is unavailable
  get _musicPlaylistsFallback() {
    return [
      { name: "Today's Hits",    uri: "spotify:playlist:37i9dQZF1DXcBWIGoYBM5M", image: "https://i.scdn.co/image/ab67706f000000027aa2c93734cba7f0a9a2155f", icon: "🔥" },
      { name: "Discover Weekly", uri: "spotify:playlist:37i9dQZEVXcQ9COmYvLnZO", image: "https://newjams-images.scdn.co/image/ab676477000033ad/dt/v3/discover-weekly/aAbca4VNfzWuUCQ_FGiEFA==/bmVuZW5lbmVuZW5lbmVuZQ==", icon: "✨" },
      { name: "Chill Hits",      uri: "spotify:playlist:37i9dQZF1DX4WYpdgoIcn6", image: "https://i.scdn.co/image/ab67706f00000002b60db5d1bcdd9c4547265dd7", icon: "😌" },
      { name: "Rap Caviar",      uri: "spotify:playlist:37i9dQZF1DX0XUsuxWHRQd", image: "https://i.scdn.co/image/ab67706f000000025f3e4497d6e71c6291c78862", icon: "🎤" },
      { name: "Rock Classics",   uri: "spotify:playlist:37i9dQZF1DWXRqgorJj26U", image: "https://i.scdn.co/image/ab67706f00000002fe6d8d1019d5b302213e3730", icon: "🎸" },
      { name: "All Out 2000s",   uri: "spotify:playlist:37i9dQZF1DX4o1oenSJRJd", image: "https://i.scdn.co/image/ab67706f00000002b0fe40a6e1692822f5a9d8f1", icon: "📀" },
    ];
  }

  // Browse Music Assistant library for playlists via HA's browse_media WebSocket.
  // media_player.music is a Google Home group and doesn't support browse_media.
  // Instead we find the first individual MA speaker that reports the BROWSE_MEDIA
  // feature flag (bit 131072), then navigate root → Playlists section.
  //
  // Sentinel values for _dynamicPlaylists:
  //   null  = not yet attempted (triggers a load on next render)
  //   false = attempted, nothing usable found (use hardcoded fallback, no retry)
  //   Array = successfully loaded
  async _loadDynamicPlaylists() {
    this._dynamicPlaylistsLoading = true;

    // Wrap callWS with a hard timeout so a hung WS never freezes the spinner.
    const browseWS = (msg) => Promise.race([
      this.hass.callWS(msg),
      new Promise((_, reject) =>
        setTimeout(() => reject(new Error('browse_media timed out')), 8000)
      ),
    ]);

    try {
      // MediaPlayerEntityFeature.BROWSE_MEDIA = 131072
      const BROWSE_MEDIA = 131072;
      const browseEntity = this._musicSpeakers
        .filter(s => s.id !== 'media_player.home_group_2')
        .find(s => {
          const features = this.hass?.states[s.id]?.attributes?.supported_features ?? 0;
          return (features & BROWSE_MEDIA) !== 0;
        })?.id;

      if (!browseEntity) {
        console.warn('[Music] No speaker supports browse_media — using defaults');
        this._dynamicPlaylists = false;
        return;
      }

      // Browse MA root — log children so we can see the tree structure
      const root = await browseWS({
        type: 'media_player/browse_media',
        entity_id: browseEntity,
        media_content_type: '',
        media_content_id: '',
      });
      const rootChildren = root?.children || [];
      console.debug(
        '[Music] MA browse root via', browseEntity, '→',
        rootChildren.map(c => `"${c.title}" [${c.media_content_type}|${c.media_content_id}]`).join(', ')
      );

      const playlistSection = rootChildren.find(c =>
        c.title?.toLowerCase().includes('playlist') ||
        c.media_content_type === 'playlist'
      );
      if (playlistSection) {
        const result = await browseWS({
          type: 'media_player/browse_media',
          entity_id: browseEntity,
          media_content_type: playlistSection.media_content_type,
          media_content_id: playlistSection.media_content_id,
        });
        const items = (result?.children || []).slice(0, 12);
        if (items.length > 0) {
          this._dynamicPlaylists = items.map(item => ({
            name: item.title,
            uri: item.media_content_id,
            image: item.thumbnail,
            icon: '🎵',
          }));
          return;
        }
      }
      // Browse succeeded but no playlist section found — use hardcoded fallback
      this._dynamicPlaylists = false;
    } catch (e) {
      console.warn('[Music] Dynamic playlist browse failed, using defaults:', e);
      this._dynamicPlaylists = false;
    } finally {
      this._dynamicPlaylistsLoading = false;
    }
  }

  async _setMusicVolume(entityId, volume) {
    await this.hass.callService('media_player', 'volume_set', {
      entity_id: entityId,
      volume_level: volume / 100,
    });
  }

  async _playMusicInRoom(speakerId) {
    // Selecting a room also makes it the target for playlist taps
    const speaker = this._musicSpeakers.find(s => s.id === speakerId);
    if (speaker) this._selectedMusicRoom = speaker;

    const entity = this.hass?.states[speakerId];
    if (entity?.state === 'playing') {
      await this.hass.callService('media_player', 'media_pause', { entity_id: speakerId });
    } else if (entity?.state === 'paused') {
      await this.hass.callService('media_player', 'media_play', { entity_id: speakerId });
    } else {
      await this.hass.callService('script', 'play_favorite_playlist', {
        entity: speakerId,
        playlist: this.hass?.states['input_text.music_playlist']?.state || '',
      });
    }
  }

  async _playPlaylist(uri) {
    // Use the selected room chip, or fall back to the group's active_child
    const targetEntity = this._selectedMusicRoom?.id
      || this.hass?.states['media_player.music']?.attributes?.active_child
      || 'media_player.living_room_speaker';
    const targetName = this._selectedMusicRoom?.name
      || this._musicSpeakers.find(s => s.id === (this.hass?.states['media_player.music']?.attributes?.active_child))?.name
      || 'active room';
    await this.hass.callService('script', 'play_favorite_playlist', {
      entity: targetEntity,
      playlist: uri,
    });
    this._showToast(`Starting playlist in ${targetName}…`);
  }

  _renderMusic() {
    // Lazy-load dynamic playlists the first time the Music tab is rendered.
    // null = not tried yet; false = tried but failed (use fallback, no retry).
    if (this._dynamicPlaylists === null && !this._dynamicPlaylistsLoading) {
      this._loadDynamicPlaylists();
    }

    const musicPlayer = this.hass?.states['media_player.music'];
    const isPlaying = musicPlayer?.state === 'playing' || musicPlayer?.state === 'paused';
    const isActuallyPlaying = musicPlayer?.state === 'playing';
    const attrs = musicPlayer?.attributes || {};
    const art = (() => {
      const raw = attrs.entity_picture;
      if (!raw) return null;
      if (!raw.startsWith('http')) return (this.hass.hassUrl || '') + raw;
      // Downgrade HTTPS→HTTP for local private IPs with self-signed certs
      return raw.replace(/^https:\/\/(?=(?:192\.168|10\.|172\.(?:1[6-9]|2\d|3[01]))\.)/, 'http://');
    })();

    const displayPlaylists = this._dynamicPlaylists || this._musicPlaylistsFallback;

    // Selected room volume
    const selRoom = this._selectedMusicRoom;
    const selEntity = selRoom ? this.hass?.states[selRoom.id] : null;
    const selVolume = Math.round((selEntity?.attributes?.volume_level ?? 0) * 100);

    return html`
      <div class="music-view">

        <!-- Left panel: Music Assistant iframe (hidden on mobile) -->
        <div class="music-left-panel">
          <iframe
            src="/d5369777_music_assistant/ingress"
            class="music-iframe-embedded"
            title="Music Assistant"
          ></iframe>
        </div>

        <!-- Right panel: Controls -->
        <div class="music-right-panel">

          <!-- Mobile: open MA in new tab instead of showing the iframe -->
          <a class="music-mobile-ma-link" href="/d5369777_music_assistant/ingress" target="_blank">
            <span>🎵 Open Music Assistant</span>
            <span class="music-mobile-ma-arrow">↗</span>
          </a>

          <!-- Section heading -->
          <h2 class="music-section-heading">Music</h2>

          ${isPlaying ? html`
            <!-- Now Playing -->
            <div class="music-now-playing-section">
              <div class="music-now-playing">
                <div class="music-np-art">
                  ${art ? html`<img src="${art}" alt="album art" />` : html`<div class="music-np-placeholder">🎵</div>`}
                </div>
                <div class="music-np-info">
                  <div class="music-np-title">${attrs.media_title || 'Unknown'}</div>
                  ${attrs.media_artist ? html`<div class="music-np-artist">${attrs.media_artist}</div>` : ''}
                  ${attrs.media_album_name ? html`<div class="music-np-album">${attrs.media_album_name}</div>` : ''}
                </div>
                <div class="music-np-controls">
                  <button class="music-ctrl-btn" @click=${() => this.hass.callService('media_player', 'media_previous_track', { entity_id: 'media_player.music' })}>⏮</button>
                  <button class="music-ctrl-btn main" @click=${() => this.hass.callService('media_player', isActuallyPlaying ? 'media_pause' : 'media_play', { entity_id: 'media_player.music' })}>
                    ${isActuallyPlaying ? '⏸' : '▶'}
                  </button>
                  <button class="music-ctrl-btn" @click=${() => this.hass.callService('media_player', 'media_next_track', { entity_id: 'media_player.music' })}>⏭</button>
                </div>
              </div>
            </div>
          ` : html`
            <!-- Action buttons when idle -->
            <div class="music-action-btns-row">
              <button class="music-action-pill" @click=${() => {
                const first = this._musicSpeakers.find(s => s.id !== 'media_player.home_group_2');
                if (first) this._selectedMusicRoom = this._selectedMusicRoom ? null : first;
              }}>
                🎵 Choose Room
              </button>
              <button class="music-action-pill primary" @click=${() => this.hass.callService('script', 'music_play_everywhere', {})}>
                ▶ Play in all Rooms
              </button>
            </div>
          `}

          <!-- Room icon grid: small colored square buttons, one per speaker -->
          <div class="music-room-icons-grid">
            ${this._musicSpeakers.map(speaker => {
              const entity = this.hass?.states[speaker.id];
              const state = entity?.state || 'unavailable';
              const isActive = state === 'playing' || state === 'paused';
              const isSelected = this._selectedMusicRoom?.id === speaker.id;
              return html`
                <button
                  class="music-room-icon-btn ${isActive ? 'playing' : ''} ${isSelected ? 'selected' : ''}"
                  style="--room-color: ${speaker.color}"
                  @click=${() => { this._selectedMusicRoom = isSelected ? null : speaker; }}
                  title="${speaker.name}"
                >
                  ${isActive && state === 'playing' ? '⏸' : isActive ? '▶' : speaker.icon}
                </button>
              `;
            })}
          </div>

          <!-- Volume row for selected room -->
          ${selRoom ? html`
            <div class="music-selected-room-volume">
              <span class="music-vol-room-name" style="color: ${selRoom.color}">${selRoom.name}</span>
              <input type="range" class="music-volume-slider"
                min="0" max="100" .value=${selVolume}
                @change=${(e) => this._setMusicVolume(selRoom.id, parseInt(e.target.value))}
              />
              <span class="music-room-vol-pct">${selVolume}%</span>
            </div>
          ` : ''}

          <!-- Playlists -->
          <div class="music-playlists-section">
            <div class="music-playlists-header">
              <h3 class="music-rooms-title">Playlists</h3>
              <div class="music-playlists-header-right">
                <span class="music-playlist-play-in">
                  Play in: <strong>${selRoom ? selRoom.name : 'auto'}</strong>
                </span>
                <button
                  class="music-playlists-refresh ${this._dynamicPlaylistsLoading ? 'loading' : ''}"
                  @click=${() => this._loadDynamicPlaylists()}
                  ?disabled=${this._dynamicPlaylistsLoading}
                  title="Refresh playlists from Music Assistant"
                >↻</button>
              </div>
            </div>

            ${this._dynamicPlaylistsLoading ? html`
              <div class="music-playlists-loading">Loading playlists…</div>
            ` : html`
              <div class="music-playlists-grid">
                ${displayPlaylists.map(playlist => html`
                  <button
                    class="music-playlist-card"
                    @click=${() => this._playPlaylist(playlist.uri)}
                    title="${playlist.name}"
                  >
                    <div class="playlist-art">
                      ${playlist.image
                        ? html`<img src="${playlist.image}" alt="${playlist.name}" />`
                        : html`<div class="playlist-placeholder">${playlist.icon || '🎵'}</div>`}
                    </div>
                  </button>
                `)}
              </div>
            `}
          </div>

          <!-- Stop All -->
          <button class="music-stop-all-btn" @click=${() => this.hass.callService('script', 'music_stop_everywhere', {})}>
            ⏹ Stop All
          </button>

        </div>
      </div>
    `;
  }

  // =====================
  // ARR (Sonarr/Radarr) CARD
  // =====================

  _renderArrCard() {
    const arr = this._arrData;
    const hasAnything = arr.sonarrUpcoming > 0 || arr.radarrUpcoming > 0 ||
                        arr.sonarrQueue > 0 || arr.radarrQueue > 0;
    if (!hasAnything) return '';

    const totalDl = arr.sonarrQueue + arr.radarrQueue;

    return html`
      <div class="home-card arr-card">
        <div class="arr-header">
          <span class="arr-icon">📥</span>
          <h3 class="card-title">Coming Soon</h3>
          ${totalDl > 0 ? html`<span class="arr-dl-badge">${totalDl}</span>` : ''}
        </div>
        <div class="arr-stats">
          ${arr.sonarrUpcoming > 0 ? html`
            <div class="arr-stat">
              <span class="arr-stat-label">📺 TV</span>
              <span class="arr-stat-value">${arr.sonarrUpcoming} ep${arr.sonarrUpcoming !== 1 ? 's' : ''} this week</span>
            </div>` : ''}
          ${arr.radarrUpcoming > 0 ? html`
            <div class="arr-stat">
              <span class="arr-stat-label">🎬 Movies</span>
              <span class="arr-stat-value">${arr.radarrUpcoming} upcoming</span>
            </div>` : ''}
        </div>
        ${arr.downloads.length > 0 ? html`
          <div class="arr-section-label">Downloading (${totalDl})</div>
          <div class="arr-downloads">
            ${arr.downloads.map(dl => html`
              <div class="arr-download-item">
                <div class="arr-download-info">
                  <span class="arr-download-title">${dl.icon} ${dl.title}</span>
                  ${dl.sub ? html`<span class="arr-download-sub">${dl.sub}</span>` : ''}
                </div>
                <div class="arr-download-progress">
                  <div class="arr-progress-bar">
                    <div class="arr-progress-fill" style="width:${dl.pct}%"></div>
                  </div>
                  <span class="arr-pct">${dl.pct}%</span>
                </div>
              </div>
            `)}
          </div>
        ` : ''}
      </div>`;
  }

  // =====================
  // WATCHLIST TAB
  // =====================

  _renderWatchlistTab() {
    if (this._loadingWatchlist) {
      return html`<div class="loading-spinner"><div class="spinner"></div><p>Loading Watchlist…</p></div>`;
    }
    if (this._errorWatchlist) {
      return html`
        <div class="error-state">
          <div class="error-icon">⚠️</div>
          <span class="error-message">${this._errorWatchlist}</span>
          <button class="retry-btn" @click=${() => this._loadWatchlist()}>
            <span class="retry-icon">↻</span> Retry
          </button>
        </div>`;
    }
    if (this._watchlist.length === 0) {
      return html`
        <div class="empty-state">
          <div class="empty-icon">🔖</div>
          <p class="empty-text">Your Plex Watchlist is empty.</p>
        </div>`;
    }
    return html`
      <div class="watchlist-tab">
        <div class="section-header-row">
          <h2 class="section-title">🔖 Watchlist</h2>
          <button class="retry-btn" @click=${() => this._loadWatchlist()} title="Refresh watchlist">↻</button>
        </div>
        <p class="watchlist-note">Movies: tap a room icon to play. Shows: tap 📚 to browse episodes.</p>
        <div class="media-grid">
          ${this._watchlist.map(item => this._renderPosterCard(item, item.type || 'movie', true))}
        </div>
      </div>`;
  }

  // =====================
  // ROOMS TAB
  // =====================

  _renderRoomsTab() {
    const rooms = this.roomDefinitions;
    const activeRoom = this._activeRoomControl
      ? rooms.find(r => r.name === this._activeRoomControl)
      : null;

    return html`
      <div class="rooms-tab">
        <!-- Room Selector -->
        <div class="room-selector-bar">
          ${rooms.map(room => {
            const tvState = room.tv ? this.hass?.states[room.tv]?.state : null;
            const isPlaying = tvState === 'playing' || tvState === 'paused';
            const lightsOn = this._getRoomLightsOnCount(room);

            return html`
              <button
                class="room-select-btn ${this._activeRoomControl === room.name ? 'active' : ''} ${isPlaying ? 'playing' : ''}"
                @click=${() => this._setActiveRoom(room.name)}
              >
                <span class="room-select-icon">${room.icon || "🏠"}</span>
                <span class="room-select-name">${room.name}</span>
                <div class="room-select-status">
                  ${lightsOn > 0 ? html`<span class="light-indicator">💡${lightsOn}</span>` : ''}
                  ${isPlaying ? html`<span class="play-indicator">▶</span>` : ''}
                </div>
              </button>
            `;
          })}
        </div>

        <!-- Active Room Controls -->
        ${activeRoom ? this._renderRoomControls(activeRoom) : html`
          <div class="select-room-prompt">
            <div class="prompt-icon">🏠</div>
            <div class="prompt-text">Select a room to control</div>
          </div>
        `}
      </div>
    `;
  }

  _getRoomLightsOnCount(room) {
    let count = 0;
    for (const light of (room.lights || [])) {
      const state = this.hass?.states[light.entity];
      if (state?.state === 'on') count++;
    }
    return count;
  }

  _renderLightsOverviewCard() {
    // Gather all rooms that have lights (from all rooms, including homeHidden)
    const roomsWithLights = this.roomDefinitions.filter(r => r.lights && r.lights.length > 0);
    if (roomsWithLights.length === 0) return '';
    const totalOn = this.lightsOnCount;
    const totalLights = this.allLights.length;

    return html`
      <div class="home-card lights-overview-card">
        <div class="lights-ov-header">
          <span class="lights-ov-title">💡 Lights</span>
          <span class="lights-ov-count">${totalOn}/${totalLights}</span>
          ${totalOn > 0 ? html`
            <button class="lights-ov-alloff" @click=${() => this._toggleAllLights()}>All Off</button>
          ` : ''}
        </div>
        ${roomsWithLights.map(room => {
          const lightsOn = this._getRoomLightsOnCount(room);
          return html`
            <div class="lights-ov-room">
              <div class="lights-ov-room-name">
                ${room.icon || '🏠'} ${room.name}
                ${lightsOn > 0 ? html`<span class="lights-ov-room-count">${lightsOn} on</span>` : ''}
              </div>
              <div class="lights-ov-list">
                ${room.lights.map(light => {
                  const state = this.hass?.states[light.entity];
                  const isOn = state?.state === 'on';
                  const brightness = isOn && state?.attributes?.brightness != null
                    ? Math.round((state.attributes.brightness / 255) * 100)
                    : null;
                  return html`
                    <div class="lights-ov-row ${isOn ? 'on' : ''}"
                      @click=${() => this._toggleEntity(light.entity)}>
                      <span class="lights-ov-name">${light.name}</span>
                      <span class="lights-ov-status">${isOn ? (brightness !== null ? `${brightness}%` : 'On') : 'Off'}</span>
                    </div>
                  `;
                })}
              </div>
            </div>
          `;
        })}
      </div>
    `;
  }

  _renderRoomControls(room) {
    const tvState = room.tv ? this.hass?.states[room.tv] : null;
    const speakerState = room.speaker ? this.hass?.states[room.speaker] : null;
    const lightsOn = this._getRoomLightsOnCount(room);
    const tvIsOn = tvState?.state !== 'off' && tvState?.state !== 'unavailable';

    return html`
      <div class="room-controls-panel three-panel">
        <!-- ========== LEFT PANEL - Room Info ========== -->
        <div class="panel panel-left">
          <!-- Individual Light Controls -->
          ${room.lights && room.lights.length > 0 ? html`
            <div class="lights-section">
              <div class="lights-section-header">
                <span class="lights-section-title">💡 Lights</span>
                <button class="lights-all-btn ${lightsOn > 0 ? 'on' : ''}"
                  @click=${() => this._turnAllRoomLights(room, lightsOn === 0)}>
                  ${lightsOn > 0 ? 'All Off' : 'All On'}
                </button>
              </div>
              ${room.lights.map(light => {
                const state = this.hass?.states[light.entity];
                const isOn = state?.state === 'on';
                const brightnessPct = isOn
                  ? Math.round(((state?.attributes?.brightness ?? 255) / 255) * 100)
                  : 0;
                return html`
                  <div class="light-row ${isOn ? 'on' : ''}">
                    <div class="light-row-top">
                      <span class="light-row-name">${light.name}</span>
                      <button class="light-toggle-btn ${isOn ? 'on' : ''}"
                        @click=${() => this._toggleEntity(light.entity)}>
                        ${isOn ? 'On' : 'Off'}
                      </button>
                    </div>
                    ${light.dimmable && isOn ? html`
                      <input type="range" class="light-slider" min="1" max="100"
                        .value=${String(brightnessPct)}
                        @change=${(e) => this._setLightBrightness(light.entity, e.target.value)} />
                    ` : ''}
                  </div>
                `;
              })}
            </div>
          ` : ''}

          <!-- Quick Action Tiles Grid -->
          <div class="panel-tiles-grid">
            <button class="panel-tile" @click=${() => { this._activeTab = 'movies'; this._loadMovies(); }}>
              <span class="panel-tile-icon">🎬</span>
              <span class="panel-tile-name">Movies</span>
            </button>
            <button class="panel-tile" @click=${() => { this._activeTab = 'tv'; this._loadTvShows(); }}>
              <span class="panel-tile-icon">📺</span>
              <span class="panel-tile-name">TV Shows</span>
            </button>
            <button class="panel-tile" @click=${() => this._roomOff(room)}>
              <span class="panel-tile-icon">⏻</span>
              <span class="panel-tile-name">Room Off</span>
            </button>
            <button class="panel-tile" @click=${() => this._activeTab = 'music'}>
              <span class="panel-tile-icon">🎵</span>
              <span class="panel-tile-name">Music</span>
            </button>
          </div>
        </div>

        <!-- ========== CENTER PANEL - Universal Remote ========== -->
        <div class="panel panel-center">
          ${room.tv && this._tvDeviceConfigs[room.tv] ? html`
            <div class="firemote-container" id="firemote-${room.id}">
              ${this._renderFiremote(room)}
            </div>
          ` : room.tv ? html`
            <div class="firemote-container">
              ${this._renderFallbackRemote(room)}
            </div>
          ` : html`
            <div class="no-tv-message">
              <span class="no-tv-icon">📺</span>
              <span>No TV configured for this room</span>
            </div>
          `}
        </div>

        <!-- ========== RIGHT PANEL - Now Playing ========== -->
        <div class="panel panel-right">
          <!-- TV Now Playing (mediocre-media-player-card) -->
          ${room.tv && (tvState?.state === 'playing' || tvState?.state === 'paused') ? (() => {
            const tvContainerId = `mediocre-room-tv-${room.id}`;
            setTimeout(() => this._createMediocreCard(room.tv, tvContainerId), 0);
            // Artwork: use Plex entity picture (same reliable source as Home NP)
            const plexEntityId = this._findPlexEntity(room);
            const plexState = plexEntityId ? this.hass?.states[plexEntityId] : null;
            const plexIsLive = plexState && (plexState.state === 'playing' || plexState.state === 'paused');
            const artUrl = (plexIsLive && plexState?.attributes?.entity_picture)
              ? plexState.attributes.entity_picture : null;
            // Title for gradient overlay
            let artTitle = null;
            if (plexIsLive) {
              const a = plexState.attributes;
              if (a.media_series_name) {
                const s = a.media_season ? `S${a.media_season}` : '';
                const e = a.media_episode ? `E${a.media_episode}` : '';
                artTitle = `${a.media_series_name}${s || e ? ` ${s}${e}` : ''}`;
              } else {
                artTitle = a.media_title || null;
              }
            } else {
              artTitle = tvState?.attributes?.media_title || tvState?.attributes?.app_name || null;
            }
            return html`
              ${artUrl ? html`
                <div class="room-np-art-banner">
                  <img class="room-np-art-img" src="${artUrl}" alt=""
                    onerror="this.parentElement.style.display='none'" />
                  ${artTitle ? html`<div class="room-np-art-overlay">${artTitle}</div>` : ''}
                </div>
              ` : ''}
              <div class="np-section-header">
                <span>📺 TV</span>
                <span class="np-state ${tvState.state}">${tvState.state}</span>
              </div>
              <div id="${tvContainerId}" class="mediocre-container">
                <div class="mediocre-loading">Loading...</div>
              </div>
            `;
          })() : ''}

          <!-- Speaker Now Playing (mediocre-media-player-card) -->
          ${room.speaker && (speakerState?.state === 'playing' || speakerState?.state === 'paused') ? (() => {
            const speakerContainerId = `mediocre-room-speaker-${room.id}`;
            setTimeout(() => this._createMediocreCard(room.speaker, speakerContainerId), 0);
            // Speaker artwork: entity_picture from Music Assistant / Spotify (HA-proxied, reliable)
            const speakerArtUrl = speakerState?.attributes?.entity_picture || null;
            const speakerTitle = speakerState?.attributes?.media_title || null;
            const speakerArtist = speakerState?.attributes?.media_artist || null;
            const speakerOverlay = [speakerTitle, speakerArtist].filter(Boolean).join(' — ');
            return html`
              ${speakerArtUrl ? html`
                <div class="room-np-art-banner">
                  <img class="room-np-art-img" src="${speakerArtUrl}" alt=""
                    onerror="this.parentElement.style.display='none'" />
                  ${speakerOverlay ? html`<div class="room-np-art-overlay">${speakerOverlay}</div>` : ''}
                </div>
              ` : ''}
              <div class="np-section-header">
                <span>🔊 Speaker</span>
                <span class="np-state ${speakerState.state}">${speakerState.state}</span>
              </div>
              <div id="${speakerContainerId}" class="mediocre-container">
                <div class="mediocre-loading">Loading...</div>
              </div>
            `;
          })() : ''}

          <!-- Nothing playing -->
          ${(tvState?.state !== 'playing' && tvState?.state !== 'paused') &&
            (speakerState?.state !== 'playing' && speakerState?.state !== 'paused') ? html`
            <div class="nothing-playing">
              <span class="nothing-icon">🔇</span>
              <p>Nothing playing in this room</p>
            </div>
          ` : ''}

          <!-- Speaker Volume (when idle/off, not playing) -->
          ${room.speaker && speakerState &&
            speakerState.state !== 'playing' &&
            speakerState.state !== 'paused' &&
            speakerState.state !== 'unavailable' ? (() => {
            const vol = speakerState.attributes?.volume_level ?? 0;
            const isMuted = speakerState.attributes?.is_volume_muted ?? false;
            const volPct = Math.round(vol * 100);
            return html`
              <div class="speaker-volume-row">
                <div class="speaker-volume-header">
                  <span class="speaker-volume-label">🔊 ${speakerState.attributes?.friendly_name || 'Speaker'}</span>
                  <button class="speaker-mute-btn ${isMuted ? 'muted' : ''}"
                    @click=${() => this.hass.callService('media_player', 'volume_mute', { entity_id: room.speaker, is_volume_muted: !isMuted })}>
                    ${isMuted ? '🔇' : '🔊'}
                  </button>
                </div>
                <div class="speaker-volume-ctrl">
                  <input type="range" class="light-slider" min="0" max="100" .value=${String(volPct)}
                    @change=${(e) => this.hass.callService('media_player', 'volume_set', { entity_id: room.speaker, volume_level: parseFloat(e.target.value) / 100 })} />
                  <span class="speaker-volume-pct">${volPct}%</span>
                </div>
              </div>
            `;
          })() : ''}

          <!-- TV Media Position Slider -->
          ${room.tv && (tvState?.state === 'playing' || tvState?.state === 'paused') ? (() => {
            // Dynamically find the best Plex entity for position data
            const plexEntityId = this._findPlexEntity(room);
            const plexState = plexEntityId ? this.hass?.states[plexEntityId] : null;
            const hasDuration = (plexState?.attributes?.media_duration || 0) > 0;
            const srcState = hasDuration ? plexState : tvState;
            const seekEntity = hasDuration ? plexEntityId : room.tv;
            const pos = srcState?.attributes?.media_position || 0;
            const dur = srcState?.attributes?.media_duration || 0;
            const hasDur = dur > 0;
            const posUpdatedAt = srcState?.attributes?.media_position_updated_at;
            const isPlaying = srcState?.state === 'playing';
            const elapsed = posUpdatedAt
              ? Math.max(0, (Date.now() - new Date(posUpdatedAt).getTime()) / 1000)
              : 0;
            const livePos = hasDur ? Math.min(pos + (isPlaying ? elapsed : 0), dur) : pos;
            const displayPos = this._tvSeeking ? this._tvSeekValue : Math.round(livePos);
            return html`
              <div class="media-seek-row">
                <div class="media-seek-header">
                  <span class="media-seek-label">📺 Position</span>
                  <div class="media-seek-times">
                    <span class="media-seek-pos">${this._formatDuration(displayPos)}</span>
                    <span class="media-seek-sep"> / </span>
                    <span class="media-seek-dur">${hasDur ? `-${this._formatDuration(Math.max(0, dur - displayPos))}` : '--:--'}</span>
                  </div>
                </div>
                ${hasDur ? html`
                  ${this._tvSeekFailed ? html`
                    <div class="media-seek-readonly">
                      <div class="media-seek-bar-track">
                        <div class="media-seek-bar-fill" style="width:${dur > 0 ? Math.round((displayPos / dur) * 100) : 0}%"></div>
                      </div>
                      <div class="media-seek-noseek">Seek unavailable for this device</div>
                    </div>
                  ` : html`
                    <input type="range" class="media-seek-slider"
                      min="0" max=${Math.round(dur)}
                      .value=${displayPos}
                      @mousedown=${() => { this._tvSeeking = true; this._tvSeekValue = Math.round(pos); }}
                      @touchstart=${() => { this._tvSeeking = true; this._tvSeekValue = Math.round(pos); }}
                      @input=${(e) => { this._tvSeekValue = parseFloat(e.target.value); }}
                      @change=${async (e) => {
                        const newPos = parseFloat(e.target.value);
                        this._tvSeekValue = newPos;
                        try {
                          await this.hass.callService('media_player', 'media_seek', {
                            entity_id: seekEntity,
                            seek_position: newPos,
                          });
                          setTimeout(() => { this._tvSeeking = false; }, 3000);
                        } catch (_) {
                          this._tvSeeking = false;
                          this._tvSeekFailed = true;
                        }
                      }} />
                  `}
                ` : html`<div class="media-seek-unavailable">${plexEntityId ? `Waiting for Plex data…` : 'No active Plex session found'}</div>`}
              </div>
            `;
          })() : ''}

          <!-- Speaker Media Position Slider -->
          ${room.speaker && (speakerState?.state === 'playing' || speakerState?.state === 'paused') ? (() => {
            const pos = speakerState?.attributes?.media_position || 0;
            const dur = speakerState?.attributes?.media_duration || 0;
            const hasDur = dur > 0;
            const posUpdatedAt = speakerState?.attributes?.media_position_updated_at;
            const isPlaying = speakerState?.state === 'playing';
            const elapsed = posUpdatedAt
              ? Math.max(0, (Date.now() - new Date(posUpdatedAt).getTime()) / 1000)
              : 0;
            const livePos = hasDur ? Math.min(pos + (isPlaying ? elapsed : 0), dur) : pos;
            const displayPos = this._spkSeeking ? this._spkSeekValue : Math.round(livePos);
            return html`
              <div class="media-seek-row">
                <div class="media-seek-header">
                  <span class="media-seek-label">🔊 Position</span>
                  <div class="media-seek-times">
                    <span class="media-seek-pos">${this._formatDuration(displayPos)}</span>
                    <span class="media-seek-sep"> / </span>
                    <span class="media-seek-dur">${hasDur ? `-${this._formatDuration(Math.max(0, dur - displayPos))}` : '--:--'}</span>
                  </div>
                </div>
                ${hasDur ? html`
                  ${this._spkSeekFailed ? html`
                    <div class="media-seek-readonly">
                      <div class="media-seek-bar-track">
                        <div class="media-seek-bar-fill" style="width:${dur > 0 ? Math.round((displayPos / dur) * 100) : 0}%"></div>
                      </div>
                      <div class="media-seek-noseek">Seek not supported by this speaker</div>
                    </div>
                  ` : html`
                    <input type="range" class="media-seek-slider"
                      min="0" max=${Math.round(dur)}
                      .value=${displayPos}
                      @mousedown=${() => { this._spkSeeking = true; this._spkSeekValue = Math.round(pos); }}
                      @touchstart=${() => { this._spkSeeking = true; this._spkSeekValue = Math.round(pos); }}
                      @input=${(e) => { this._spkSeekValue = parseFloat(e.target.value); }}
                      @change=${async (e) => {
                        const newPos = parseFloat(e.target.value);
                        this._spkSeekValue = newPos;
                        try {
                          await this.hass.callService('media_player', 'media_seek', {
                            entity_id: room.speaker,
                            seek_position: newPos,
                          });
                          setTimeout(() => { this._spkSeeking = false; }, 3000);
                        } catch (_) {
                          this._spkSeeking = false;
                          this._spkSeekFailed = true;
                        }
                      }} />
                  `}
                ` : html`<div class="media-seek-unavailable">No position data from device</div>`}
              </div>
            `;
          })() : ''}

          <!-- TV Power Button -->
          ${room.tv ? html`
            <button
              class="tv-power-btn ${tvIsOn ? 'tv-on' : 'tv-off'}"
              @click=${() => this._callService('media_player', tvIsOn ? 'turn_off' : 'turn_on', room.tv)}
            >
              <span class="tv-power-icon">${tvIsOn ? '⏻' : '⏼'}</span>
              <span class="tv-power-label">${tvIsOn ? 'Turn TV Off' : 'Turn TV On'}</span>
            </button>
          ` : ''}
        </div>
      </div>
    `;
  }

  // Send remote key command (for Fire TV / Android TV)
  get _tvDeviceConfigs() {
    return {
      'media_player.burgundy_bedroom_tv': { device_family: 'amazon-fire', device_type: 'fire_tv_4_series' },
      'media_player.brown_bedroom_tv':    { device_family: 'amazon-fire', device_type: 'fire_tv_4_series' },
      'media_player.living_room_tv':      { device_family: 'amazon-fire', device_type: 'fire_tv_4_series' },
      'media_player.basement_tv':         { device_family: 'nvidia-shield', device_type: 'shield-tv-pro-2019' },
    };
  }

  // Match Classic panel's proven firemote approach: return loading div via lit-html,
  // schedule synchronous card creation via setTimeout after render cycle completes.
  _renderFiremote(room) {
    setTimeout(() => this._createFiremoteCard(room), 0);
    return html`<div class="firemote-loading">Loading remote...</div>`;
  }

  _createFiremoteCard(room) {
    const container = this.shadowRoot?.querySelector(`#firemote-${room.id}`);
    if (!container) return;
    if (container.querySelector('firemote-card')) return;

    if (!customElements.get('firemote-card')) {
      container.innerHTML = `
        <div class="firemote-unavailable">
          <p>Firemote card not installed</p>
          <p class="firemote-hint">Install via HACS: Firemote Card</p>
        </div>`;
      return;
    }

    const tvConfig = this._tvDeviceConfigs[room.tv];
    const firemoteCard = document.createElement('firemote-card');
    firemoteCard.setConfig({
      type: 'custom:firemote-card',
      entity: room.tv,
      device_family: tvConfig.device_family,
      device_type: tvConfig.device_type,
      show_power: true,
      show_volume: true,
      show_keyboard: true,
      app_launcher_relative_size: '18',
      scale: '56',
      defaultRemoteStyle_override: 'AL2',
      compatibility_mode: 'default',
      app_launch_1: 'youtubeTV',
      app_launch_2: 'youtube',
      app_launch_3: 'jellyfin',
      app_launch_4: 'netflix',
      app_launch_5: 'plex',
      app_launch_6: 'hdhomerun',
    });
    firemoteCard.hass = this.hass;
    container.innerHTML = '';
    container.appendChild(firemoteCard);
  }

  // Fallback remote as a lit-html template (for LG/unconfigured TVs)
  _renderFallbackRemote(room) {
    const tvEntity = this.hass?.states[room.tv];
    const tvState = tvEntity?.state || 'off';
    const tvIsOn = tvState !== 'off' && tvState !== 'unavailable';
    const vol = tvEntity?.attributes?.volume_level ?? 0;
    const muted = tvEntity?.attributes?.is_volume_muted ?? false;
    return html`
    <div class="tv-remote">
      <div class="remote-row">
        <button class="remote-btn power ${tvIsOn ? 'on' : ''}"
          @click=${() => this.hass.callService('media_player', 'toggle', { entity_id: room.tv })}>⏻</button>
      </div>
      <div class="remote-dpad">
        <button class="remote-btn dpad-up"     @click=${() => this._sendRemoteKey(room.tv, 'UP')}>▲</button>
        <button class="remote-btn dpad-left"   @click=${() => this._sendRemoteKey(room.tv, 'LEFT')}>◀</button>
        <button class="remote-btn dpad-center" @click=${() => this._sendRemoteKey(room.tv, 'CENTER')}>OK</button>
        <button class="remote-btn dpad-right"  @click=${() => this._sendRemoteKey(room.tv, 'RIGHT')}>▶</button>
        <button class="remote-btn dpad-down"   @click=${() => this._sendRemoteKey(room.tv, 'DOWN')}>▼</button>
      </div>
      <div class="remote-row remote-nav">
        <button class="remote-btn nav" @click=${() => this._sendRemoteKey(room.tv, 'BACK')}>← Back</button>
        <button class="remote-btn nav" @click=${() => this._sendRemoteKey(room.tv, 'HOME')}>⌂ Home</button>
      </div>
      <div class="remote-row remote-playback">
        <button class="remote-btn" @click=${() => this.hass.callService('media_player', 'media_previous_track', { entity_id: room.tv })}>⏮</button>
        <button class="remote-btn play" @click=${() => this.hass.callService('media_player', 'media_play_pause', { entity_id: room.tv })}>${tvState === 'playing' ? '⏸' : '▶'}</button>
        <button class="remote-btn" @click=${() => this.hass.callService('media_player', 'media_next_track', { entity_id: room.tv })}>⏭</button>
      </div>
      <div class="remote-volume">
        <button class="remote-btn vol" @click=${() => {
          const cur = this.hass?.states[room.tv]?.attributes?.volume_level ?? 0.5;
          this.hass.callService('media_player', 'volume_set', { entity_id: room.tv, volume_level: Math.max(0, cur - 0.05) });
        }}>🔉</button>
        <div class="volume-bar">
          <input type="range" min="0" max="1" step="0.02" .value=${String(vol)}
            @input=${(e) => this.hass.callService('media_player', 'volume_set', { entity_id: room.tv, volume_level: parseFloat(e.target.value) })} />
        </div>
        <button class="remote-btn vol" @click=${() => {
          const cur = this.hass?.states[room.tv]?.attributes?.volume_level ?? 0.5;
          this.hass.callService('media_player', 'volume_set', { entity_id: room.tv, volume_level: Math.min(1, cur + 0.05) });
        }}>🔊</button>
      </div>
      <div class="remote-row">
        <button class="remote-btn mute" @click=${() => this.hass.callService('media_player', 'volume_mute', { entity_id: room.tv, is_volume_muted: !muted })}>
          ${muted ? '🔇 Unmute' : '🔈 Mute'}
        </button>
      </div>
    </div>`;
  }

  _createMediocreCard(entityId, containerId) {
    const container = this.shadowRoot?.querySelector(`#${containerId}`);
    if (!container) return;
    if (container.querySelector('mediocre-media-player-card')) return;

    container.innerHTML = '';

    if (!customElements.get('mediocre-media-player-card')) {
      container.innerHTML = `<div class="mediocre-unavailable"><p>Media player card not available</p><p style="font-size:11px;margin-top:4px">Install via HACS: Mediocre Media Player Card</p></div>`;
      return;
    }

    const mediocreCard = document.createElement('mediocre-media-player-card');
    mediocreCard.setConfig({
      type: 'custom:mediocre-media-player-card',
      entity_id: entityId,
      search: { enabled: true, show_favorites: false },
      options: { always_show_power_button: true, always_show_custom_buttons: true },
    });
    mediocreCard.hass = this.hass;
    container.appendChild(mediocreCard);
  }

  async _sendRemoteKey(entityId, key) {
    const keyMap = {
      'UP': 'UP',
      'DOWN': 'DOWN',
      'LEFT': 'LEFT',
      'RIGHT': 'RIGHT',
      'CENTER': 'CENTER',
      'HOME': 'HOME',
      'BACK': 'BACK',
      'MENU': 'MENU',
      'SETTINGS': 'SETTINGS',
    };

    try {
      // Try Android TV remote first
      await this.hass.callService('remote', 'send_command', {
        entity_id: entityId.replace('media_player.', 'remote.'),
        command: keyMap[key] || key,
      });
    } catch (e) {
      // Fallback to androidtv command if remote fails
      try {
        await this.hass.callService('androidtv', 'adb_command', {
          entity_id: entityId,
          command: `input keyevent KEYCODE_DPAD_${key}`,
        });
      } catch (e2) {
        console.error('Remote command failed:', e2);
        this._showToast(`Remote command failed`);
      }
    }
  }

  // Set volume
  async _setVolume(entityId, volume) {
    try {
      await this.hass.callService('media_player', 'volume_set', {
        entity_id: entityId,
        volume_level: parseInt(volume) / 100,
      });
    } catch (e) {
      this._showToast('Failed to set volume');
    }
  }

  _renderLightControl(light) {
    const state = this.hass?.states[light.entity];
    const isOn = state?.state === 'on';
    const brightness = state?.attributes?.brightness || 0;
    const brightnessPercent = Math.round((brightness / 255) * 100);

    return html`
      <div class="light-control ${isOn ? 'on' : ''}">
        <div class="light-control-header">
          <button
            class="light-toggle ${isOn ? 'on' : ''}"
            @click=${() => this._toggleEntity(light.entity)}
          >
            ${isOn ? '💡' : '🔅'}
          </button>
          <span class="light-control-name">${light.name}</span>
          <span class="light-control-state">${isOn ? `${brightnessPercent}%` : 'Off'}</span>
        </div>
        ${light.dimmable && isOn ? html`
          <div class="light-slider-container">
            <input
              type="range"
              class="light-slider"
              min="0"
              max="100"
              .value=${brightnessPercent}
              @input=${(e) => this._setLightBrightness(light.entity, e.target.value)}
            />
          </div>
        ` : ''}
      </div>
    `;
  }

  // =====================
  // LIGHTS TAB
  // =====================

  _renderLightsTab() {
    const rooms = this.roomDefinitions.filter(r => r.lights?.length > 0);
    const allLightsOn = this.lightsOnCount;
    const totalLights = this.allLights.length;

    return html`
      <div class="lights-tab bubble-style">
        <!-- Header Stats + Scene Shortcuts (single row) -->
        <div class="lights-top-row">
          <div class="bubble-stat-card main-stat">
            <div class="bubble-stat-icon">💡</div>
            <div class="bubble-stat-info">
              <span class="bubble-stat-value">${allLightsOn}/${totalLights}</span>
              <span class="bubble-stat-label">Lights On</span>
            </div>
            <button class="bubble-toggle-all ${allLightsOn > 0 ? 'on' : ''}"
              @click=${() => this._toggleAllLights()}>
              ${allLightsOn > 0 ? 'All Off' : 'All On'}
            </button>
          </div>
          <div class="bubble-scenes-grid">
            <button class="bubble-scene-card" @click=${() => this._callScript('goodnight_routine')}>
              <div class="scene-glow night"></div>
              <span class="scene-icon">🌙</span>
              <span class="scene-name">Goodnight</span>
            </button>
            <button class="bubble-scene-card" @click=${() => this._callScript('movie_mode')}>
              <div class="scene-glow movie"></div>
              <span class="scene-icon">🎬</span>
              <span class="scene-name">Movie Mode</span>
            </button>
            <button class="bubble-scene-card" @click=${() => this._callScript('party_mode')}>
              <div class="scene-glow party"></div>
              <span class="scene-icon">🎉</span>
              <span class="scene-name">Party Mode</span>
            </button>
            <button class="bubble-scene-card" @click=${() => this._setAllBrightness(100)}>
              <div class="scene-glow bright"></div>
              <span class="scene-icon">☀️</span>
              <span class="scene-name">Full Bright</span>
            </button>
          </div>
        </div>

        <!-- Room Cards (flat grid) -->
        <div class="bubble-rooms-grid">
          ${rooms.map(room => this._renderBubbleRoomCard(room))}
          ${this._renderKitchenCard()}
        </div>
      </div>
    `;
  }

  _renderBubbleRoomCard(room) {
    const lightsOn = this._getRoomLightsOnCount(room);
    const totalLights = room.lights?.length || 0;
    const avgBrightness = this._getRoomAvgBrightness(room);
    const isAnyOn = lightsOn > 0;

    return html`
      <div class="bubble-room-card ${isAnyOn ? 'active' : ''}">
        <div class="bubble-room-header">
          <div class="bubble-room-icon-wrap ${isAnyOn ? 'on' : ''}">
            <span class="bubble-room-icon">${room.icon || '💡'}</span>
          </div>
          <div class="bubble-room-info">
            <span class="bubble-room-name">${room.name}</span>
            <span class="bubble-room-status">${lightsOn}/${totalLights} on${isAnyOn && avgBrightness > 0 ? ` · ${avgBrightness}%` : ''}</span>
          </div>
          <div class="bubble-room-toggle">
            <button class="bubble-power-btn ${isAnyOn ? 'on' : ''}"
              @click=${() => this._turnAllRoomLights(room, !isAnyOn)}>
              <svg viewBox="0 0 24 24" width="20" height="20">
                <path fill="currentColor" d="M13,3H11V13H13V3M17.83,5.17L16.41,6.59C18.05,7.91 19,9.9 19,12A7,7 0 0,1 12,19C8.14,19 5,15.88 5,12C5,9.91 5.95,7.91 7.58,6.58L6.17,5.17C4.23,6.82 3,9.26 3,12A9,9 0 0,0 12,21A9,9 0 0,0 21,12C21,9.26 19.77,6.82 17.83,5.17Z"/>
              </svg>
            </button>
          </div>
        </div>

        <!-- Room Brightness Slider - Bubble Style -->
        ${totalLights > 0 ? html`
          <div class="bubble-brightness-section">
            <div class="bubble-brightness-track">
              <div class="bubble-brightness-fill" style="width: ${avgBrightness}%"></div>
              <input type="range" class="bubble-brightness-slider" min="0" max="100"
                .value=${avgBrightness}
                @change=${(e) => this._setRoomBrightness(room, e.target.value)}
              />
            </div>
          </div>
        ` : ''}

        <!-- Individual Light Controls -->
        <div class="bubble-lights-list">
          ${room.lights.map(light => this._renderBubbleLightRow(light))}
        </div>
      </div>
    `;
  }

  _renderBubbleLightRow(light) {
    const state = this.hass?.states[light.entity];
    const isOn = state?.state === 'on';
    const brightness = state?.attributes?.brightness || 0;
    const brightnessPercent = Math.round((brightness / 255) * 100);
    const colorTemp = state?.attributes?.color_temp;
    const rgbColor = state?.attributes?.rgb_color;

    // Determine light color for visual indicator
    let lightColor = isOn ? '#f59e0b' : '#333';
    if (isOn && rgbColor) {
      lightColor = `rgb(${rgbColor[0]}, ${rgbColor[1]}, ${rgbColor[2]})`;
    } else if (isOn && colorTemp) {
      // Approximate warm/cool color based on color temp
      const warmth = Math.max(0, Math.min(1, (colorTemp - 153) / (500 - 153)));
      lightColor = warmth > 0.5 ? '#ff9500' : '#fff5e0';
    }

    return html`
      <div class="bubble-light-row ${isOn ? 'on' : ''}">
        <button class="bubble-light-toggle ${isOn ? 'on' : ''}"
          style="${isOn ? `background: ${lightColor}; box-shadow: 0 0 20px ${lightColor}40;` : ''}"
          @click=${() => this._toggleEntity(light.entity)}>
          <svg viewBox="0 0 24 24" width="18" height="18">
            <path fill="currentColor" d="M12,2A7,7 0 0,0 5,9C5,11.38 6.19,13.47 8,14.74V17A1,1 0 0,0 9,18H15A1,1 0 0,0 16,17V14.74C17.81,13.47 19,11.38 19,9A7,7 0 0,0 12,2M9,21A1,1 0 0,0 10,22H14A1,1 0 0,0 15,21V20H9V21Z"/>
          </svg>
        </button>
        <div class="bubble-light-info">
          <span class="bubble-light-name">${light.name}</span>
          ${light.dimmable && isOn ? html`
            <div class="bubble-mini-slider-wrap">
              <div class="bubble-mini-track">
                <div class="bubble-mini-fill" style="width: ${brightnessPercent}%; background: ${lightColor};"></div>
                <input type="range" class="bubble-mini-slider" min="1" max="100"
                  .value=${brightnessPercent}
                  @input=${(e) => this._setLightBrightness(light.entity, e.target.value)}
                />
              </div>
            </div>
          ` : ''}
        </div>
        <span class="bubble-light-value">${isOn ? (light.dimmable ? `${brightnessPercent}%` : 'On') : 'Off'}</span>
      </div>
    `;
  }

  _renderKitchenCard() {
    const zones = [
      { name: 'Kitchen A', on: 'google_kitchen_a_on', off: 'google_kitchen_a_off', brightness: 'google_kitchen_a_brightness' },
      { name: 'Kitchen B', on: 'google_kitchen_b_on', off: 'google_kitchen_b_off', brightness: 'google_kitchen_b_brightness' },
    ];

    return html`
      <div class="bubble-room-card kitchen-card">
        <div class="bubble-room-header">
          <div class="bubble-room-icon-wrap">
            <span class="bubble-room-icon">🍳</span>
          </div>
          <div class="bubble-room-info">
            <span class="bubble-room-name">Kitchen</span>
            <span class="bubble-room-status">Google Home lights</span>
          </div>
          <div class="bubble-room-toggle">
            <button class="bubble-power-btn" title="All Kitchen Off"
              @click=${() => Promise.all(zones.map(z => this._callScript(z.off)))}>
              <svg viewBox="0 0 24 24" width="20" height="20">
                <path fill="currentColor" d="M13,3H11V13H13V3M17.83,5.17L16.41,6.59C18.05,7.91 19,9.9 19,12A7,7 0 0,1 12,19C8.14,19 5,15.88 5,12C5,9.91 5.95,7.91 7.58,6.58L6.17,5.17C4.23,6.82 3,9.26 3,12A9,9 0 0,0 12,21A9,9 0 0,0 21,12C21,9.26 19.77,6.82 17.83,5.17Z"/>
              </svg>
            </button>
          </div>
        </div>

        <div class="bubble-lights-list">
          ${zones.map(zone => html`
            <div class="bubble-light-row kitchen-light-row">
              <div class="kitchen-zone-header">
                <span class="bubble-light-name">${zone.name}</span>
                <div class="kitchen-onoff-btns">
                  <button class="kitchen-btn on-btn" @click=${() => this._callScript(zone.on)}>On</button>
                  <button class="kitchen-btn off-btn" @click=${() => this._callScript(zone.off)}>Off</button>
                </div>
              </div>
              <div class="kitchen-presets">
                ${[25, 50, 100].map(pct => html`
                  <button class="kitchen-preset-btn"
                    @click=${() => this.hass.callService('script', 'turn_on', {
                      entity_id: `script.${zone.brightness}`,
                      variables: { brightness: pct },
                    })}>
                    ${pct}%
                  </button>
                `)}
              </div>
            </div>
          `)}
        </div>
      </div>
    `;
  }

  // Helper methods for Bubble lights
  async _toggleFloorLights(floorRooms, turnOn) {
    const action = turnOn ? 'turn_on' : 'turn_off';
    for (const room of floorRooms) {
      for (const light of (room.lights || [])) {
        const domain = light.entity.split('.')[0];
        try {
          await this.hass.callService(domain, action, { entity_id: light.entity });
        } catch (e) {
          console.error(`Failed to control ${light.entity}:`, e);
        }
      }
    }
  }

  _getFloorLightsOn(floorRooms) {
    let count = 0;
    for (const room of floorRooms) {
      count += this._getRoomLightsOnCount(room);
    }
    return count;
  }

  _getFloorLightsTotal(floorRooms) {
    let count = 0;
    for (const room of floorRooms) {
      count += room.lights?.length || 0;
    }
    return count;
  }

  _getRoomAvgBrightness(room) {
    const lights = room.lights || [];
    if (lights.length === 0) return 0;

    let totalBrightness = 0;
    let onCount = 0;
    for (const light of lights) {
      const state = this.hass?.states[light.entity];
      if (state?.state === 'on') {
        const brightness = state.attributes?.brightness || 255;
        totalBrightness += Math.round((brightness / 255) * 100);
        onCount++;
      }
    }
    return onCount > 0 ? Math.round(totalBrightness / onCount) : 0;
  }

  async _setRoomBrightness(room, percent) {
    const brightness = Math.round((parseInt(percent) / 100) * 255);
    for (const light of (room.lights || [])) {
      if (light.dimmable !== false) {
        try {
          if (brightness === 0) {
            await this.hass.callService('light', 'turn_off', { entity_id: light.entity });
          } else {
            await this.hass.callService('light', 'turn_on', {
              entity_id: light.entity,
              brightness: brightness,
            });
          }
        } catch (e) {
          console.error(`Failed to set brightness for ${light.entity}:`, e);
        }
      }
    }
  }

  async _setAllBrightness(percent) {
    const brightness = Math.round((parseInt(percent) / 100) * 255);
    for (const light of this.allLights) {
      const domain = light.entity.split('.')[0];
      try {
        if (domain === 'light' && light.dimmable !== false) {
          await this.hass.callService('light', 'turn_on', { entity_id: light.entity, brightness });
        } else {
          await this.hass.callService(domain, 'turn_on', { entity_id: light.entity });
        }
      } catch (e) {
        console.error(`Failed to set brightness for ${light.entity}:`, e);
      }
    }
    this._showToast(`Set all lights to ${percent}%`);
  }

  _renderLightSlider(light, roomName) {
    const state = this.hass?.states[light.entity];
    const isOn = state?.state === 'on';
    const brightness = state?.attributes?.brightness || 0;
    const brightnessPercent = Math.round((brightness / 255) * 100);

    return html`
      <div class="light-slider-row ${isOn ? 'on' : ''}">
        <button
          class="light-slider-toggle ${isOn ? 'on' : ''}"
          @click=${() => this._toggleEntity(light.entity)}
        >
          ${isOn ? '💡' : '🔅'}
        </button>
        <div class="light-slider-info">
          <span class="light-slider-name">${light.name}</span>
          ${light.dimmable ? html`
            <div class="slider-wrapper">
              <input
                type="range"
                class="brightness-slider ${isOn ? 'on' : ''}"
                min="0"
                max="100"
                .value=${brightnessPercent}
                @change=${(e) => this._setLightBrightness(light.entity, e.target.value)}
              />
            </div>
          ` : ''}
        </div>
        <span class="light-slider-value">${isOn ? (light.dimmable ? `${brightnessPercent}%` : 'On') : 'Off'}</span>
      </div>
    `;
  }

  // =====================
  // CONTROL METHODS
  // =====================

  async _toggleEntity(entityId) {
    const domain = entityId.split('.')[0];
    try {
      await this.hass.callService(domain, 'toggle', { entity_id: entityId });
    } catch (e) {
      this._showToast(`Failed to toggle ${entityId}`);
    }
  }

  async _setLightBrightness(entityId, percent) {
    const brightness = Math.round((parseInt(percent) / 100) * 255);
    try {
      if (brightness === 0) {
        await this.hass.callService('light', 'turn_off', { entity_id: entityId });
      } else {
        await this.hass.callService('light', 'turn_on', {
          entity_id: entityId,
          brightness: brightness,
        });
      }
    } catch (e) {
      this._showToast(`Failed to set brightness`);
    }
  }

  // ── localStorage helpers ──────────────────────────────────────────────────
  _loadRoomFromStorage() {
    try {
      return localStorage.getItem('titan_active_room') || null;
    } catch { return null; }
  }

  _saveRoomToStorage(name) {
    try {
      if (name) localStorage.setItem('titan_active_room', name);
      else localStorage.removeItem('titan_active_room');
    } catch {}
  }

  // Override _activeRoomControl setter to persist to localStorage
  _setActiveRoom(name) {
    this._activeRoomControl = name;
    this._saveRoomToStorage(name);
    // Reset seek state when switching rooms
    this._tvSeeking = false;
    this._tvSeekValue = 0;
    this._tvSeekFailed = false;
    this._spkSeeking = false;
    this._spkSeekValue = 0;
    this._spkSeekFailed = false;
    this.requestUpdate('_activeRoomControl');
  }

  // ── Auto-select room ──────────────────────────────────────────────────────
  _autoSelectPlayingRoom() {
    if (!this.hass) return;
    // If a room is already selected and its TV is still playing, keep it
    if (this._activeRoomControl) {
      const current = this.roomDefinitions.find(r => r.name === this._activeRoomControl);
      if (current?.tv && this.hass.states[current.tv]?.state === 'playing') return;
    }
    // Otherwise find first room whose TV is playing
    for (const room of this.roomDefinitions) {
      if (!room.tv) continue;
      if (this.hass.states[room.tv]?.state === 'playing') {
        this._setActiveRoom(room.name);
        return;
      }
    }
  }

  _detectPlaybackAndSwitchRoom() {
    if (!this.hass) return;

    for (const room of this.roomDefinitions) {
      if (!room.tv) continue;

      const currentState = this.hass.states[room.tv]?.state;
      const previousState = this._previousTvStates[room.tv];

      // Detect transition to playing — auto-switch from Movies or TV tab
      if (currentState === 'playing' && previousState !== 'playing') {
        if (this._activeTab === 'movies' || this._activeTab === 'tv') {
          this._activeTab = 'rooms';
          this._setActiveRoom(room.name);
          this._showToast(`Now playing on ${room.name}`);
        }
      }

      this._previousTvStates[room.tv] = currentState;
    }
  }

  async _roomOff(room) {
    const promises = [];
    if (room.tv) {
      promises.push(this.hass.callService('media_player', 'turn_off', { entity_id: room.tv }).catch(() => {}));
    }
    if (room.speaker) {
      promises.push(this.hass.callService('media_player', 'media_stop', { entity_id: room.speaker }).catch(() => {}));
    }
    for (const light of (room.lights || [])) {
      const domain = light.entity.split('.')[0];
      promises.push(this.hass.callService(domain, 'turn_off', { entity_id: light.entity }).catch(() => {}));
    }
    await Promise.all(promises);
    this._showToast(`${room.name} turned off`);
  }

  async _turnAllRoomLights(room, turnOn) {
    for (const light of (room.lights || [])) {
      const domain = light.entity.split('.')[0];
      const action = turnOn ? 'turn_on' : 'turn_off';
      try {
        await this.hass.callService(domain, action, { entity_id: light.entity });
      } catch (e) {
        console.error(`Failed to control ${light.entity}:`, e);
      }
    }
  }

  async _toggleAllLights() {
    const anyOn = this.lightsOnCount > 0;
    const action = anyOn ? 'turn_off' : 'turn_on';

    for (const light of this.allLights) {
      const domain = light.entity.split('.')[0];
      try {
        await this.hass.callService(domain, action, { entity_id: light.entity });
      } catch (e) {
        console.error(`Failed to control ${light.entity}:`, e);
      }
    }
  }

  async _callService(domain, service, entityId) {
    try {
      await this.hass.callService(domain, service, { entity_id: entityId });
    } catch (e) {
      this._showToast(`Failed: ${service}`);
    }
  }

  async _callScript(scriptName) {
    try {
      await this.hass.callService('script', scriptName, {});
      this._showToast(`Running ${scriptName}`);
    } catch (e) {
      this._showToast(`Failed to run script`);
    }
  }

  async _launchApp(tvEntity, appName) {
    try {
      await this.hass.callService('media_player', 'select_source', {
        entity_id: tvEntity,
        source: appName,
      });
      this._showToast(`Launching ${appName}`);
    } catch (e) {
      this._showToast(`Failed to launch ${appName}`);
    }
  }

  _renderModal() {
    const item = this._selectedItem;
    const isShow = item.type === "show" || this._seasons.length > 0;

    // Get available targets (filter by room if selected via "Play to:" dropdown)
    let availableTargets = this.targets;
    if (this._selectedRoom?.tv) {
      const filtered = this.targets.filter(t => t.entity === this._selectedRoom.tv);
      if (filtered.length > 0) availableTargets = filtered;
    }

    // Plex metadata helpers
    const genres   = (item.Genre   || []).map(g => g.tag).filter(Boolean);
    const directors = (item.Director || []).map(d => d.tag).filter(Boolean);
    const cast      = (item.Role    || []).slice(0, 6).map(r => r.tag).filter(Boolean);
    const studio    = item.studio || "";
    const rating    = parseFloat(item.audienceRating || item.rating || 0);
    const ratingStr = rating > 0 ? rating.toFixed(1) : null;

    // Backdrop art URL
    const artPath = item.art || item.grandparentArt || item.thumb || null;
    const artUrl  = artPath ? this._getImageUrl(artPath) : null;

    // Progress for in-progress movies
    const hasProgress  = item.viewOffset && item.duration;
    const progressPct  = hasProgress ? Math.round((item.viewOffset / item.duration) * 100) : 0;
    const timeLeft     = hasProgress ? this._formatTimeRemaining(item.viewOffset, item.duration) : null;

    return html`
      <div class="modal-overlay" @click=${() => this._closeModal()}>
        <div class="modal modal-wide" @click=${e => e.stopPropagation()}>
          <button class="modal-close" @click=${() => this._closeModal()}>✕</button>

          <!-- Hero / backdrop -->
          <div class="modal-hero" style="${artUrl ? `background-image: url('${artUrl}')` : ''}">
            <div class="modal-hero-gradient"></div>
            <div class="modal-hero-content">
              <div class="modal-poster">
                ${item.thumb ? html`
                  <img data-thumb-url="${this._getImageUrl(item.thumb)}" src="${TRANSPARENT_PIXEL}" alt="${item.title}" onerror="this.style.display='none'" />
                ` : html`
                  <div class="poster-fallback large">${item.type === "movie" ? "🎬" : "📺"}</div>
                `}
              </div>
              <div class="modal-hero-info">
                <h2 class="modal-title">${item.title}</h2>
                <div class="modal-meta">
                  ${item.year ? html`<span class="meta-chip">${item.year}</span>` : ""}
                  ${item.duration ? html`<span class="meta-chip">${Math.round(item.duration / 60000)} min</span>` : ""}
                  ${item.contentRating ? html`<span class="meta-chip meta-rating-badge">${item.contentRating}</span>` : ""}
                  ${ratingStr ? html`<span class="meta-chip meta-star">⭐ ${ratingStr}</span>` : ""}
                </div>
                ${genres.length > 0 ? html`
                  <div class="modal-genres">
                    ${genres.map(g => html`<span class="genre-tag">${g}</span>`)}
                  </div>
                ` : ""}
                ${hasProgress ? html`
                  <div class="modal-progress-row">
                    <div class="modal-progress-bar">
                      <div class="modal-progress-fill" style="width:${progressPct}%"></div>
                    </div>
                    <span class="modal-progress-label">${timeLeft} left</span>
                  </div>
                ` : ""}
              </div>
            </div>
          </div>

          <!-- Scrollable body -->
          <div class="modal-body">
            <!-- Summary -->
            ${item.summary ? html`
              <p class="modal-summary">${item.summary}</p>
            ` : ""}

            <!-- Credits row -->
            ${(directors.length > 0 || studio || cast.length > 0) ? html`
              <div class="modal-credits">
                ${directors.length > 0 ? html`
                  <div class="credit-row">
                    <span class="credit-label">Director</span>
                    <span class="credit-value">${directors.join(", ")}</span>
                  </div>
                ` : ""}
                ${studio ? html`
                  <div class="credit-row">
                    <span class="credit-label">Studio</span>
                    <span class="credit-value">${studio}</span>
                  </div>
                ` : ""}
                ${cast.length > 0 ? html`
                  <div class="credit-row">
                    <span class="credit-label">Cast</span>
                    <span class="credit-value">${cast.join(", ")}</span>
                  </div>
                ` : ""}
              </div>
            ` : ""}

            <!-- Continue Watching (TV shows with an in-progress episode) -->
            ${isShow && item.type !== "episode" ? (() => {
              const onDeckEp = this._findOnDeckEpisode(item);
              if (!onDeckEp) return '';
              const epLabel   = `S${onDeckEp.parentIndex}E${onDeckEp.index}`;
              const epTimeLeft = this._formatTimeRemaining(onDeckEp.viewOffset, onDeckEp.duration);
              const epProgress = onDeckEp.duration
                ? Math.round((onDeckEp.viewOffset / onDeckEp.duration) * 100)
                : 0;
              return html`
                <div class="continue-watch-section">
                  <h3 class="section-label">Continue Watching</h3>
                  <div class="continue-ep-card">
                    ${onDeckEp.thumb ? html`
                      <div class="continue-ep-thumb">
                        <img data-thumb-url="${this._getImageUrl(onDeckEp.thumb)}" src="${TRANSPARENT_PIXEL}" alt="" onerror="this.parentElement.style.display='none'" />
                        <div class="continue-ep-thumb-bar" style="width:${epProgress}%"></div>
                      </div>
                    ` : ''}
                    <div class="continue-ep-details">
                      <div class="continue-ep-header">
                        <span class="continue-ep-badge">${epLabel}</span>
                        <span class="continue-ep-title">${onDeckEp.title}</span>
                      </div>
                      ${epTimeLeft ? html`<span class="continue-ep-time">${epTimeLeft} left</span>` : ''}
                    </div>
                  </div>
                  ${epTimeLeft ? html`
                    <div class="resume-choice">
                      <button
                        class="resume-choice-btn ${!this._resumeFromBeginning ? 'active' : ''}"
                        @click=${() => { this._resumeFromBeginning = false; }}
                      >
                        <span class="resume-choice-icon">▶</span>
                        <div class="resume-choice-text">
                          <span class="resume-choice-label">Resume</span>
                          <span class="resume-choice-sub">${epTimeLeft} left</span>
                        </div>
                      </button>
                      <button
                        class="resume-choice-btn ${this._resumeFromBeginning ? 'active' : ''}"
                        @click=${() => { this._resumeFromBeginning = true; }}
                      >
                        <span class="resume-choice-icon">⏮</span>
                        <div class="resume-choice-text">
                          <span class="resume-choice-label">From beginning</span>
                          <span class="resume-choice-sub">Start over</span>
                        </div>
                      </button>
                    </div>
                  ` : ''}
                  <div class="modal-targets">
                    ${availableTargets.map(target => {
                      const state = this._getDeviceState(target.entity);
                      return html`
                        <button
                          class="target-btn ${state}"
                          @click=${() => this._playMedia(onDeckEp, target)}
                          ?disabled=${state === "unavailable"}
                        >
                          <span class="target-icon">${target.icon || "📺"}</span>
                          <span class="target-name">${target.name}</span>
                          <span class="target-state">${state}</span>
                        </button>
                      `;
                    })}
                  </div>
                </div>
              `;
            })() : ''}

            <!-- Play on targets (movies / episodes) -->
            ${!isShow || item.type === "episode" ? html`
              <div class="targets-section">
                <h3 class="section-label">Play on</h3>
                ${hasProgress ? html`
                  <div class="resume-choice">
                    <button
                      class="resume-choice-btn ${!this._resumeFromBeginning ? 'active' : ''}"
                      @click=${() => { this._resumeFromBeginning = false; }}
                    >
                      <span class="resume-choice-icon">▶</span>
                      <div class="resume-choice-text">
                        <span class="resume-choice-label">Resume</span>
                        <span class="resume-choice-sub">${timeLeft} left</span>
                      </div>
                    </button>
                    <button
                      class="resume-choice-btn ${this._resumeFromBeginning ? 'active' : ''}"
                      @click=${() => { this._resumeFromBeginning = true; }}
                    >
                      <span class="resume-choice-icon">⏮</span>
                      <div class="resume-choice-text">
                        <span class="resume-choice-label">From beginning</span>
                        <span class="resume-choice-sub">Start over</span>
                      </div>
                    </button>
                  </div>
                ` : ""}
                <div class="modal-targets">
                  ${availableTargets.map(target => {
                    const state = this._getDeviceState(target.entity);
                    return html`
                      <button
                        class="target-btn ${state}"
                        @click=${() => this._playMedia(item, target)}
                        ?disabled=${state === "unavailable"}
                      >
                        <span class="target-icon">${target.icon || "📺"}</span>
                        <span class="target-name">${target.name}</span>
                        <span class="target-state">${state}</span>
                      </button>
                    `;
                  })}
                </div>
              </div>
            ` : ""}

            <!-- Seasons (TV shows) -->
            ${isShow && this._seasons.length > 0 ? html`
              <div class="seasons-section">
                <h3 class="section-label">Seasons</h3>
                <div class="seasons-list">
                  ${this._seasons.map(season => html`
                    <button
                      class="season-btn ${this._selectedSeason?.ratingKey === season.ratingKey ? "active" : ""}"
                      @click=${() => this._onSeasonClick(season)}
                    >
                      ${season.title}
                      ${season.viewedLeafCount > 0 && season.leafCount > 0 ? html`
                        <span class="season-progress">${season.viewedLeafCount}/${season.leafCount}</span>
                      ` : ""}
                    </button>
                  `)}
                </div>
              </div>
            ` : ""}

            <!-- Episodes -->
            ${this._episodes.length > 0 ? html`
              <div class="episodes-section">
                <h3 class="section-label">Episodes</h3>
                <div class="episodes-list">
                  ${this._episodes.map(ep => {
                    const watched     = ep.viewCount > 0;
                    const inProgress  = ep.viewOffset > 0 && !watched;
                    const epProgress  = inProgress ? Math.round((ep.viewOffset / ep.duration) * 100) : 0;
                    const airDate     = ep.originallyAvailableAt
                      ? new Date(ep.originallyAvailableAt).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' })
                      : null;
                    return html`
                      <div class="episode-item ${watched ? 'ep-watched' : ''} ${inProgress ? 'ep-inprogress' : ''}">
                        ${ep.thumb ? html`
                          <div class="episode-thumb">
                            <img data-thumb-url="${this._getImageUrl(ep.thumb)}" src="${TRANSPARENT_PIXEL}" alt="" onerror="this.parentElement.style.display='none'" />
                            ${inProgress ? html`
                              <div class="ep-thumb-progress" style="width:${epProgress}%"></div>
                            ` : ""}
                            ${watched ? html`<div class="ep-watched-badge">✓</div>` : ""}
                          </div>
                        ` : html`
                          <div class="episode-thumb ep-thumb-placeholder">
                            ${watched ? html`<span class="ep-watched-badge-lg">✓</span>` : html`<span>▶</span>`}
                          </div>
                        `}
                        <div class="episode-info">
                          <div class="episode-top-row">
                            <span class="episode-num">E${ep.index}</span>
                            <span class="episode-title">${ep.title}</span>
                          </div>
                          ${(airDate || ep.duration) ? html`
                            <div class="episode-sub">
                              ${airDate ? html`<span>${airDate}</span>` : ""}
                              ${ep.duration ? html`<span>${Math.round(ep.duration / 60000)} min</span>` : ""}
                            </div>
                          ` : ""}
                          ${ep.summary ? html`
                            <div class="episode-summary">${ep.summary}</div>
                          ` : ""}
                        </div>
                        <div class="episode-play-targets">
                          ${availableTargets.map(target => html`
                            <button
                              class="episode-play-btn"
                              @click=${() => this._playMedia(ep, target)}
                              title="Play on ${target.name}"
                            >${target.icon || "📺"}</button>
                          `)}
                        </div>
                      </div>
                    `;
                  })}
                </div>
              </div>
            ` : ""}
          </div>
        </div>
      </div>
    `;
  }

  _renderLoading() {
    return html`
      <div class="loading-overlay">
        <div class="spinner"></div>
      </div>
    `;
  }

  static get styles() {
    return css`
      :host {
        display: block;
        height: 100vh;
        background: linear-gradient(135deg, #0f0f0f 0%, #1a1a2e 100%);
        color: #ffffff;
        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        overflow: hidden;
      }

      * {
        box-sizing: border-box;
      }

      .root {
        display: flex;
        flex-direction: column;
        height: 100%;
      }

      /* Header */
      .header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 16px 24px;
        background: rgba(0, 0, 0, 0.4);
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        flex-shrink: 0;
      }

      .header-left {
        display: flex;
        align-items: baseline;
        gap: 12px;
      }

      .logo {
        font-size: 24px;
        font-weight: 700;
        background: linear-gradient(135deg, #f59e0b, #ef4444);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        background-clip: text;
        margin: 0;
      }

      .version {
        font-size: 12px;
        color: #666;
      }

      .header-right {
        display: flex;
        align-items: center;
      }

      .user-btn {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 8px 16px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 20px;
        color: #fff;
        cursor: pointer;
        transition: all 0.2s;
      }

      .user-btn:hover {
        background: rgba(255, 255, 255, 0.1);
      }

      .user-avatar {
        font-size: 20px;
      }

      .user-name {
        font-size: 14px;
      }

      /* Tabs */
      .tabs {
        display: flex;
        gap: 8px;
      }

      .tab {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 10px 20px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 12px;
        color: #aaa;
        font-size: 14px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .tab:hover {
        background: rgba(255, 255, 255, 0.1);
        color: #fff;
      }

      .tab.active {
        background: linear-gradient(135deg, #f59e0b, #ef4444);
        border-color: transparent;
        color: #fff;
        font-weight: 600;
      }

      .tab-icon {
        font-size: 16px;
      }

      .tab-label {
        font-size: 13px;
      }

      /* Main */
      .main {
        flex: 1;
        overflow-y: auto;
        padding: 24px;
      }

      /* User Picker */
      .user-picker-overlay {
        position: fixed;
        inset: 0;
        background: linear-gradient(135deg, #0f0f0f 0%, #1a1a2e 100%);
        display: flex;
        align-items: center;
        justify-content: center;
        z-index: 100;
      }

      .user-picker {
        text-align: center;
      }

      .picker-title {
        font-size: 32px;
        font-weight: 600;
        margin-bottom: 40px;
        background: linear-gradient(135deg, #f59e0b, #ef4444);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
      }

      .picker-users {
        display: flex;
        gap: 32px;
        justify-content: center;
      }

      .picker-user {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 12px;
        padding: 24px 32px;
        background: rgba(255, 255, 255, 0.05);
        border: 2px solid rgba(255, 255, 255, 0.1);
        border-radius: 20px;
        color: #fff;
        cursor: pointer;
        transition: all 0.3s;
      }

      .picker-user:hover {
        background: rgba(255, 255, 255, 0.1);
        border-color: #f59e0b;
        transform: scale(1.05);
      }

      .picker-avatar {
        font-size: 64px;
      }

      .picker-name {
        font-size: 18px;
        font-weight: 500;
      }

      /* =====================
         HOME VIEW STYLES
         ===================== */

      .home-grid {
        display: grid;
        grid-template-columns: 280px 1fr 280px;
        gap: 20px;
        height: calc(100vh - 120px);
        overflow: hidden;
      }

      .home-sidebar-left,
      .home-sidebar-right {
        display: flex;
        flex-direction: column;
        gap: 16px;
        overflow-y: auto;
      }

      .home-center {
        overflow-y: auto;
        padding-right: 8px;
      }

      .home-card {
        background: rgba(40, 40, 40, 0.6);
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border-radius: 20px;
        border: 1px solid rgba(255, 255, 255, 0.05);
        padding: 16px;
      }

      .card-title {
        font-size: 16px;
        font-weight: 600;
        margin: 0 0 16px 0;
      }

      /* Family Section */
      .family-grid {
        display: flex;
        justify-content: center;
        gap: 24px;
      }

      .family-member {
        display: flex;
        flex-direction: column;
        align-items: center;
      }

      .avatar-container {
        position: relative;
      }

      .avatar {
        width: 56px;
        height: 56px;
        border-radius: 50%;
        background: linear-gradient(135deg, #4a4a4a, #3a3a3a);
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 28px;
      }

      .avatar.avatar-img {
        object-fit: cover;
        border: 2px solid rgba(255, 255, 255, 0.1);
      }

      .status-badge {
        position: absolute;
        top: -4px;
        right: -8px;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 10px;
        font-weight: 700;
      }

      .status-badge.home {
        background: #22c55e;
        color: white;
      }

      .status-badge.away {
        background: #4a4a4a;
        color: #999;
      }

      .member-name {
        margin-top: 8px;
        font-size: 14px;
        font-weight: 500;
      }

      .member-device {
        font-size: 11px;
        color: #666;
        margin-top: 2px;
      }

      .battery {
        font-size: 11px;
        color: #888;
        display: flex;
        align-items: center;
        gap: 4px;
      }

      .battery.low {
        color: #ef4444;
      }

      /* Weather Card */
      .weather-card {
        padding: 24px;
        cursor: pointer;
        transition: transform 0.2s, box-shadow 0.2s;
      }

      .weather-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3);
      }

      .time-display {
        font-size: 48px;
        font-weight: 700;
        color: #22d3ee;
        margin-bottom: 4px;
      }

      .date-display {
        color: #888;
        text-transform: capitalize;
        margin-bottom: 24px;
      }

      .weather-row {
        display: flex;
        align-items: center;
        gap: 16px;
      }

      .weather-icon {
        font-size: 48px;
      }

      .weather-info .temp {
        font-size: 32px;
        font-weight: 600;
      }

      .weather-info .condition {
        color: #888;
        text-transform: capitalize;
      }

      .weather-info .feels-like {
        font-size: 12px;
        color: #666;
        margin-top: 2px;
      }

      .weather-details {
        display: flex;
        gap: 16px;
        margin-top: 16px;
        padding-top: 16px;
        border-top: 1px solid rgba(255, 255, 255, 0.1);
        font-size: 14px;
        color: #aaa;
      }

      .tap-hint {
        margin-top: 12px;
        font-size: 12px;
        color: #666;
        text-align: center;
      }

      .weather-hint {
        font-size: 11px;
        color: #666;
        font-style: italic;
      }

      /* Compact Profile */
      .profile-compact {
        display: flex;
        align-items: center;
        gap: 12px;
      }

      .profile-avatar-sm {
        font-size: 24px;
      }

      .profile-name-sm {
        flex: 1;
        font-size: 14px;
        font-weight: 500;
      }

      .profile-switch-sm {
        padding: 6px 12px;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        border-radius: 12px;
        color: #aaa;
        font-size: 12px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .profile-switch-sm:hover {
        background: rgba(255, 255, 255, 0.2);
        color: #fff;
      }

      /* Lights Overview Card */
      .lights-ov-header {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 10px;
      }

      .lights-ov-title {
        font-size: 14px;
        font-weight: 600;
        flex: 1;
      }

      .lights-ov-count {
        font-size: 12px;
        color: #f59e0b;
        font-weight: 500;
      }

      .lights-ov-alloff {
        font-size: 11px;
        padding: 3px 8px;
        border-radius: 6px;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        color: #aaa;
        cursor: pointer;
        transition: all 0.2s;
      }

      .lights-ov-alloff:hover {
        background: rgba(239, 68, 68, 0.3);
        color: #fff;
      }

      .lights-ov-room {
        margin-bottom: 10px;
      }

      .lights-ov-room:last-child {
        margin-bottom: 0;
      }

      .lights-ov-room-name {
        font-size: 11px;
        color: #666;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        margin-bottom: 4px;
        display: flex;
        align-items: center;
        gap: 4px;
      }

      .lights-ov-room-count {
        margin-left: auto;
        color: #f59e0b;
        font-size: 11px;
        text-transform: none;
        letter-spacing: 0;
      }

      .lights-ov-list {
        display: flex;
        flex-direction: column;
        gap: 2px;
      }

      .lights-ov-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 5px 8px;
        border-radius: 8px;
        cursor: pointer;
        transition: background 0.15s;
        background: rgba(255, 255, 255, 0.03);
      }

      .lights-ov-row:hover {
        background: rgba(255, 255, 255, 0.08);
      }

      .lights-ov-row.on {
        background: rgba(245, 158, 11, 0.1);
      }

      .lights-ov-name {
        font-size: 12px;
        color: rgba(255, 255, 255, 0.7);
      }

      .lights-ov-row.on .lights-ov-name {
        color: rgba(255, 255, 255, 0.95);
      }

      .lights-ov-status {
        font-size: 11px;
        color: #555;
      }

      .lights-ov-row.on .lights-ov-status {
        color: #f59e0b;
      }

      /* Weather Popup */
      .weather-popup {
        position: relative;
        background: linear-gradient(135deg, #1a1a2e, #0f0f0f);
        border-radius: 24px;
        max-width: 600px;
        width: 100%;
        max-height: 85vh;
        overflow-y: auto;
        box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
        border: 1px solid rgba(255, 255, 255, 0.1);
        padding: 24px;
      }

      .weather-current {
        display: flex;
        align-items: center;
        gap: 24px;
        padding-bottom: 24px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.1);
        margin-bottom: 24px;
      }

      .current-icon {
        font-size: 80px;
      }

      .current-details {
        flex: 1;
      }

      .current-temp {
        font-size: 56px;
        font-weight: 700;
        color: #22d3ee;
      }

      .current-condition {
        font-size: 20px;
        text-transform: capitalize;
        color: #ccc;
        margin-bottom: 8px;
      }

      .current-meta {
        display: flex;
        gap: 20px;
        font-size: 14px;
        color: #888;
      }

      .forecast-header {
        font-size: 18px;
        font-weight: 600;
        margin-bottom: 16px;
        color: #f59e0b;
      }

      .forecast-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(100px, 1fr));
        gap: 12px;
      }

      .forecast-day {
        background: rgba(255, 255, 255, 0.05);
        border-radius: 16px;
        padding: 16px;
        text-align: center;
        transition: background 0.2s;
      }

      .forecast-day:hover {
        background: rgba(255, 255, 255, 0.1);
      }

      .forecast-date {
        font-size: 12px;
        font-weight: 600;
        color: #aaa;
        margin-bottom: 8px;
      }

      .forecast-icon {
        font-size: 32px;
        margin-bottom: 8px;
      }

      .forecast-temps {
        display: flex;
        justify-content: center;
        gap: 8px;
        margin-bottom: 4px;
      }

      .temp-high {
        font-weight: 700;
        font-size: 16px;
      }

      .temp-low {
        color: #888;
        font-size: 14px;
      }

      .forecast-condition {
        font-size: 11px;
        color: #888;
        text-transform: capitalize;
      }

      .no-forecast {
        text-align: center;
        padding: 40px;
        color: #888;
      }

      /* Rooms Grid */
      .section {
        margin-bottom: 24px;
      }

      .section-title {
        font-size: 20px;
        font-weight: 600;
        margin: 0 0 16px 0;
      }

      .rooms-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
        gap: 12px;
      }

      .room-card {
        background: rgba(60, 60, 60, 0.5);
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border-radius: 16px;
        border: 1px solid rgba(255, 255, 255, 0.05);
        padding: 16px;
        transition: all 0.3s;
        cursor: pointer;
      }

      .room-card:hover {
        background: rgba(70, 70, 70, 0.6);
        border-color: rgba(255, 255, 255, 0.15);
        transform: translateY(-2px);
      }

      .room-card.active {
        background: linear-gradient(135deg, rgba(234, 158, 54, 0.8), rgba(204, 128, 24, 0.9));
      }

      .room-header {
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        margin-bottom: 12px;
      }

      .room-name {
        font-size: 14px;
        font-weight: 600;
      }

      .room-lights {
        font-size: 11px;
        color: rgba(255, 255, 255, 0.6);
        margin-top: 4px;
      }

      .room-media-title {
        font-size: 11px;
        color: rgba(99, 179, 237, 0.9);
        margin-top: 3px;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        max-width: 140px;
      }

      .np-media-title {
        font-size: 11px;
        color: rgba(99, 179, 237, 0.9);
        margin: 2px 0 6px 0;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      /* Now Playing controls row */
      .np-controls-row {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-top: 4px;
        margin-bottom: 4px;
      }

      .np-play-btn {
        width: 28px;
        height: 28px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.12);
        border: none;
        color: #fff;
        font-size: 13px;
        cursor: pointer;
        flex-shrink: 0;
        display: flex;
        align-items: center;
        justify-content: center;
        transition: background 0.15s;
      }

      .np-play-btn:hover {
        background: rgba(255, 255, 255, 0.22);
      }

      .np-vol-row {
        display: flex;
        align-items: center;
        gap: 5px;
        flex: 1;
        min-width: 0;
      }

      .np-mute-btn {
        background: none;
        border: none;
        color: #aaa;
        font-size: 14px;
        cursor: pointer;
        padding: 0;
        flex-shrink: 0;
      }

      .np-mute-btn.muted {
        color: #ef4444;
      }

      .np-vol-slider {
        flex: 1;
        accent-color: #22c55e;
        min-width: 0;
      }

      .np-vol-pct {
        font-size: 10px;
        color: #666;
        flex-shrink: 0;
        width: 28px;
        text-align: right;
      }

      .np-vol-na {
        font-size: 10px;
        color: #555;
        font-style: italic;
        flex: 1;
      }

      /* Now Playing seek row */
      .np-seek-row {
        display: flex;
        flex-direction: column;
        gap: 3px;
        margin-bottom: 4px;
      }

      .np-seek-times {
        display: flex;
        align-items: center;
        gap: 2px;
        font-size: 10px;
      }

      .np-seek-pos {
        color: #ccc;
        font-variant-numeric: tabular-nums;
      }

      .np-seek-sep {
        color: #555;
      }

      .np-seek-dur {
        color: #666;
        font-variant-numeric: tabular-nums;
      }

      .np-seek-slider {
        width: 100%;
        accent-color: #f59e0b;
        cursor: pointer;
      }

      /* Now Playing artwork thumbnail */
      .np-entry-header {
        display: flex;
        gap: 10px;
        align-items: flex-start;
        margin-bottom: 6px;
      }

      .np-art-thumb {
        width: 46px;
        height: 46px;
        border-radius: 6px;
        object-fit: cover;
        flex-shrink: 0;
        background: rgba(0, 0, 0, 0.3);
      }

      .np-art-placeholder {
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 20px;
        background: rgba(255, 255, 255, 0.05);
        border-radius: 6px;
      }

      .np-entry-title-area {
        flex: 1;
        min-width: 0;
      }

      /* Play Next button overlay */
      .next-ep-actions {
        background: rgba(0, 0, 0, 0.5);
        border-top: 1px solid rgba(255, 255, 255, 0.05);
      }

      .next-ep-btn {
        background: rgba(34, 197, 94, 0.2);
        font-size: 12px;
      }

      .next-ep-btn:hover {
        background: rgba(34, 197, 94, 0.4);
      }

      /* Watchlist browse button (shows) */
      .watchlist-show-actions {
        justify-content: center;
      }

      .watchlist-browse-btn {
        background: rgba(59, 130, 246, 0.25);
        font-size: 15px;
        width: 36px;
        height: 36px;
      }

      .watchlist-browse-btn:hover {
        background: rgba(59, 130, 246, 0.45);
      }

      /* Arr (Sonarr/Radarr) Coming Soon card */
      .arr-card {
        border-left: 3px solid #3b82f6;
        margin-top: 8px;
      }

      .arr-header {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 10px;
      }

      .arr-header .card-title {
        flex: 1;
        margin: 0;
      }

      .arr-icon { font-size: 18px; }

      .arr-dl-badge {
        background: rgba(59, 130, 246, 0.7);
        color: #fff;
        font-size: 11px;
        font-weight: 600;
        padding: 2px 7px;
        border-radius: 10px;
      }

      .arr-stats {
        display: flex;
        flex-direction: column;
        gap: 4px;
        margin-bottom: 10px;
      }

      .arr-stat {
        display: flex;
        justify-content: space-between;
        align-items: center;
        font-size: 12px;
      }

      .arr-stat-label { color: #888; }
      .arr-stat-value { color: #ccc; font-weight: 500; }

      .arr-section-label {
        font-size: 10px;
        color: #555;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: 6px;
      }

      .arr-downloads {
        display: flex;
        flex-direction: column;
        gap: 7px;
      }

      .arr-download-item {
        display: flex;
        flex-direction: column;
        gap: 3px;
      }

      .arr-download-info {
        display: flex;
        align-items: baseline;
        gap: 4px;
        min-width: 0;
      }

      .arr-download-title {
        font-size: 11px;
        color: #ccc;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        flex: 1;
      }

      .arr-download-sub {
        font-size: 10px;
        color: #666;
        flex-shrink: 0;
      }

      .arr-download-progress {
        display: flex;
        align-items: center;
        gap: 6px;
      }

      .arr-progress-bar {
        flex: 1;
        height: 4px;
        background: rgba(255, 255, 255, 0.08);
        border-radius: 2px;
        overflow: hidden;
      }

      .arr-progress-fill {
        height: 100%;
        background: #3b82f6;
        border-radius: 2px;
        transition: width 0.5s ease;
      }

      .arr-pct {
        font-size: 10px;
        color: #555;
        width: 26px;
        text-align: right;
        flex-shrink: 0;
      }

      /* Watchlist tab */
      .watchlist-tab {
        padding: 0 4px;
      }

      .watchlist-note {
        font-size: 12px;
        color: #666;
        margin: 0 0 12px 0;
      }

      .section-header-row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 8px;
      }

      .room-icon {
        font-size: 24px;
      }

      .room-controls {
        display: flex;
        gap: 8px;
      }

      .control-btn {
        width: 36px;
        height: 36px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        cursor: pointer;
        font-size: 16px;
        transition: all 0.2s;
        display: flex;
        align-items: center;
        justify-content: center;
      }

      .control-btn:hover {
        background: rgba(255, 255, 255, 0.2);
        transform: scale(1.1);
      }

      .control-btn.on {
        background: #f59e0b;
      }

      .control-btn.media-on {
        background: #22c55e;
      }


      /* Now Playing Card */
      .now-playing-card {
        border-left: 3px solid #22c55e;
      }

      .now-playing-header {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 12px;
      }

      .now-playing-header .card-title {
        flex: 1;
        margin: 0;
      }

      .now-playing-icon {
        font-size: 18px;
      }

      .now-playing-count {
        background: rgba(229, 9, 20, 0.8);
        color: white;
        font-size: 11px;
        font-weight: 600;
        padding: 2px 8px;
        border-radius: 10px;
      }

      .now-playing-list {
        display: flex;
        flex-direction: column;
        gap: 10px;
        max-height: 300px;
        overflow-y: auto;
      }

      .home-np-list {
        display: flex;
        flex-direction: column;
        gap: 16px;
        max-height: 500px;
        overflow-y: auto;
      }

      .home-np-entry {
        display: flex;
        flex-direction: column;
        gap: 6px;
      }

      .now-playing-item {
        display: flex;
        gap: 10px;
        padding: 10px;
        background: rgba(255, 255, 255, 0.05);
        border-radius: 12px;
        transition: background 0.2s;
      }

      .now-playing-item:hover {
        background: rgba(255, 255, 255, 0.1);
      }

      .now-playing-item.paused {
        opacity: 0.8;
      }

      .np-artwork {
        position: relative;
        width: 55px;
        height: 55px;
        flex-shrink: 0;
        border-radius: 8px;
        overflow: hidden;
        background: rgba(0,0,0,0.3);
      }

      .np-thumb {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }

      .np-thumb-placeholder {
        width: 100%;
        height: 100%;
        display: flex;
        align-items: center;
        justify-content: center;
        background: rgba(255, 255, 255, 0.1);
        font-size: 24px;
      }

      .np-state-badge {
        position: absolute;
        bottom: 2px;
        right: 2px;
        background: rgba(0,0,0,0.7);
        color: white;
        font-size: 10px;
        padding: 2px 4px;
        border-radius: 3px;
      }

      .np-state-badge.playing {
        color: #4ade80;
      }

      .np-state-badge.paused {
        color: #fbbf24;
      }

      .np-info {
        flex: 1;
        min-width: 0;
        display: flex;
        flex-direction: column;
        justify-content: center;
        gap: 2px;
      }

      .np-room {
        font-size: 10px;
        color: #888;
        text-transform: uppercase;
        letter-spacing: 0.5px;
      }

      .np-title {
        font-size: 13px;
        font-weight: 500;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .np-subtitle {
        font-size: 11px;
        color: #aaa;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .np-progress {
        display: flex;
        align-items: center;
        gap: 6px;
        margin-top: 4px;
      }

      .np-progress-bar {
        flex: 1;
        height: 3px;
        background: rgba(255,255,255,0.2);
        border-radius: 2px;
        overflow: hidden;
      }

      .np-progress-fill {
        height: 100%;
        background: #e50914;
        border-radius: 2px;
      }

      .np-progress-time {
        font-size: 9px;
        color: #888;
        white-space: nowrap;
      }

      .np-controls {
        display: flex;
        gap: 8px;
        align-items: center;
      }

      .np-btn {
        width: 32px;
        height: 32px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        color: #fff;
        font-size: 14px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .np-btn:hover {
        background: #22c55e;
        transform: scale(1.1);
      }

      .no-media {
        text-align: center;
        padding: 24px;
      }

      .no-media-icon {
        font-size: 40px;
        margin-bottom: 8px;
        opacity: 0.5;
      }

      .no-media-text {
        color: #666;
        font-size: 14px;
      }

      /* Lights Card */
      .lights-card {
        border-left: 3px solid #f59e0b;
      }

      .lights-list {
        display: flex;
        flex-direction: column;
        gap: 8px;
      }

      .light-row {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 10px 12px;
        background: rgba(255, 255, 255, 0.03);
        border-radius: 10px;
        transition: background 0.2s;
      }

      .light-row.on {
        background: rgba(245, 158, 11, 0.1);
      }

      .light-toggle-btn {
        background: none;
        border: none;
        font-size: 18px;
        cursor: pointer;
        padding: 0;
      }

      .light-name {
        flex: 1;
        font-size: 13px;
      }

      .light-state {
        font-size: 11px;
        color: #666;
        text-transform: uppercase;
      }

      .no-lights {
        text-align: center;
        padding: 16px;
        color: #666;
        font-size: 13px;
      }

      /* Legacy widget styles for compatibility */
      .widget {
        background: rgba(40, 40, 40, 0.6);
        backdrop-filter: blur(10px);
        border: 1px solid rgba(255, 255, 255, 0.05);
        border-radius: 20px;
        padding: 16px;
      }

      .widget-header {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 12px;
        padding-bottom: 12px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.1);
      }

      .widget-icon {
        font-size: 18px;
      }

      .widget-title {
        font-size: 14px;
        font-weight: 600;
        color: #aaa;
        text-transform: uppercase;
        letter-spacing: 0.5px;
      }

      .widget-empty {
        color: #666;
        font-size: 13px;
        text-align: center;
        padding: 16px;
      }
        min-width: 0;
      }

      .np-title {
        font-size: 14px;
        font-weight: 500;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .np-subtitle {
        font-size: 12px;
        color: #888;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      /* Lights Widget */
      .lights-content {
        display: flex;
        flex-direction: column;
        gap: 8px;
      }

      .light-item {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 10px 12px;
        background: rgba(255, 255, 255, 0.03);
        border-radius: 10px;
        transition: background 0.2s;
      }

      .light-item.on {
        background: rgba(245, 158, 11, 0.1);
      }

      .light-name {
        font-size: 13px;
      }

      .light-toggle {
        padding: 4px 12px;
        font-size: 11px;
        font-weight: 600;
        border: none;
        border-radius: 12px;
        cursor: pointer;
        transition: all 0.2s;
        background: rgba(255, 255, 255, 0.1);
        color: #888;
      }

      .light-toggle.on {
        background: #f59e0b;
        color: #000;
      }

      /* Sections */
      .section {
        margin-bottom: 32px;
      }

      .section-title {
        font-size: 20px;
        font-weight: 600;
        margin-bottom: 16px;
        color: #fff;
      }

      .section-label {
        font-size: 14px;
        font-weight: 600;
        color: #f59e0b;
        margin: 16px 0 12px 0;
      }

      /* Horizontal Scroll */
      .horizontal-scroll {
        display: flex;
        gap: 16px;
        overflow-x: auto;
        padding-bottom: 16px;
        scrollbar-width: thin;
      }

      .horizontal-scroll::-webkit-scrollbar {
        height: 6px;
      }

      .horizontal-scroll::-webkit-scrollbar-thumb {
        background: rgba(255, 255, 255, 0.2);
        border-radius: 3px;
      }

      .horizontal-scroll .media-card {
        flex-shrink: 0;
        width: 140px;
      }

      /* Rooms Grid */
      .rooms-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
        gap: 16px;
      }

      .room-card {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 8px;
        padding: 20px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 16px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .room-card:hover {
        background: rgba(255, 255, 255, 0.1);
        transform: translateY(-2px);
      }

      .room-card.active {
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.2), rgba(239, 68, 68, 0.2));
        border-color: #f59e0b;
      }

      .room-icon {
        font-size: 32px;
      }

      .room-name {
        font-size: 14px;
        font-weight: 500;
      }

      .room-floor {
        font-size: 12px;
        color: #666;
      }

      .room-state {
        font-size: 11px;
        padding: 2px 8px;
        border-radius: 10px;
        background: rgba(255, 255, 255, 0.1);
        text-transform: uppercase;
      }

      .room-state.playing {
        background: rgba(34, 197, 94, 0.2);
        color: #22c55e;
      }

      /* Targets Grid */
      .targets-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(160px, 1fr));
        gap: 16px;
      }

      .target-card {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 8px;
        padding: 20px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 16px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .target-card:hover {
        background: rgba(255, 255, 255, 0.1);
      }

      .target-card.active {
        border-color: #22c55e;
        background: rgba(34, 197, 94, 0.1);
      }

      .target-icon {
        font-size: 28px;
      }

      .target-name {
        font-size: 13px;
        font-weight: 500;
      }

      .target-state {
        font-size: 11px;
        color: #666;
        text-transform: uppercase;
      }

      .target-state.playing,
      .target-state.on {
        color: #22c55e;
      }

      .target-state.unavailable {
        color: #ef4444;
      }

      /* Media Section */
      .media-section {
        display: flex;
        flex-direction: column;
        gap: 24px;
        height: 100%;
      }

      .media-header {
        display: flex;
        align-items: center;
        gap: 12px;
        flex-wrap: wrap;
        flex-shrink: 0;
        flex-direction: column;
        align-items: stretch;
      }

      /* Sort / filter bar */
      .sort-filter-row {
        display: flex;
        gap: 16px;
        flex-wrap: wrap;
        align-items: center;
      }
      .sort-filter-group {
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .sort-filter-label {
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: rgba(255,255,255,0.5);
        white-space: nowrap;
      }
      .sort-filter-pills {
        display: flex;
        gap: 4px;
        flex-wrap: wrap;
      }
      .sort-pill {
        background: rgba(255,255,255,0.08);
        border: 1px solid rgba(255,255,255,0.12);
        color: rgba(255,255,255,0.7);
        border-radius: 20px;
        padding: 4px 10px;
        font-size: 12px;
        cursor: pointer;
        transition: background 0.15s, color 0.15s, border-color 0.15s;
        white-space: nowrap;
      }
      .sort-pill:hover {
        background: rgba(255,255,255,0.15);
        color: #fff;
      }
      .sort-pill.active {
        background: rgba(99,102,241,0.35);
        border-color: rgba(99,102,241,0.7);
        color: #fff;
      }

      /* Virtual Scrolling */
      .virtual-scroll-container {
        flex: 1;
        overflow-y: auto;
        overflow-x: hidden;
        min-height: 400px;
        max-height: calc(100vh - 220px);
        scrollbar-width: thin;
        scrollbar-color: rgba(255, 255, 255, 0.3) transparent;
      }

      .virtual-scroll-container::-webkit-scrollbar {
        width: 8px;
      }

      .virtual-scroll-container::-webkit-scrollbar-track {
        background: transparent;
      }

      .virtual-scroll-container::-webkit-scrollbar-thumb {
        background: rgba(255, 255, 255, 0.3);
        border-radius: 4px;
      }

      .virtual-scroll-container::-webkit-scrollbar-thumb:hover {
        background: rgba(255, 255, 255, 0.5);
      }

      .virtual-scroll-spacer {
        position: relative;
        width: 100%;
      }

      .virtual-grid {
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        will-change: transform;
      }

      .virtual-scroll-info {
        font-size: 12px;
        color: #888;
        margin-left: auto;
      }

      .load-more-container {
        display: flex;
        justify-content: center;
        padding: 24px;
      }

      .load-more-btn {
        padding: 12px 32px;
        background: linear-gradient(135deg, #f59e0b, #ef4444);
        border: none;
        border-radius: 12px;
        color: #fff;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.2s;
      }

      .load-more-btn:hover:not(:disabled) {
        transform: translateY(-2px);
        box-shadow: 0 4px 20px rgba(245, 158, 11, 0.4);
      }

      .load-more-btn:disabled {
        opacity: 0.6;
        cursor: not-allowed;
      }

      /* Room Selector */
      .room-selector {
        display: flex;
        align-items: center;
        gap: 12px;
      }

      .room-selector-label {
        font-size: 14px;
        color: #aaa;
      }

      .room-select {
        padding: 10px 16px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 10px;
        color: #fff;
        font-size: 14px;
        cursor: pointer;
        min-width: 160px;
      }

      .room-select:focus {
        outline: none;
        border-color: #f59e0b;
      }

      .room-select option {
        background: #1a1a2e;
        color: #fff;
      }

      /* Search */
      .search-container {
        position: relative;
        max-width: 400px;
        flex: 1;
      }

      .search-input {
        width: 100%;
        padding: 12px 40px 12px 16px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 12px;
        color: #fff;
        font-size: 14px;
        outline: none;
        transition: all 0.2s;
      }

      .search-input:focus {
        border-color: #f59e0b;
        background: rgba(255, 255, 255, 0.08);
      }

      .search-input::placeholder {
        color: #666;
      }

      .search-clear {
        position: absolute;
        right: 12px;
        top: 50%;
        transform: translateY(-50%);
        background: none;
        border: none;
        color: #666;
        cursor: pointer;
        font-size: 16px;
      }

      .search-results {
        position: absolute;
        top: 100%;
        left: 0;
        right: 0;
        margin-top: 8px;
        background: rgba(30, 30, 30, 0.98);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 12px;
        max-height: 400px;
        overflow-y: auto;
        z-index: 50;
      }

      .search-result {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 12px;
        cursor: pointer;
        transition: background 0.2s;
      }

      .search-result:hover {
        background: rgba(255, 255, 255, 0.1);
      }

      .search-thumb {
        width: 40px;
        height: 60px;
        object-fit: cover;
        border-radius: 6px;
        background: #333;
      }

      .search-title {
        font-weight: 500;
      }

      .search-meta {
        font-size: 12px;
        color: #666;
      }

      /* Media Grid */
      .media-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
        gap: 20px;
      }

      .media-card {
        cursor: pointer;
        transition: transform 0.2s, box-shadow 0.2s;
      }

      .media-card:hover {
        transform: translateY(-8px) scale(1.02);
      }

      .media-poster {
        position: relative;
        aspect-ratio: 2/3;
        border-radius: 12px;
        overflow: hidden;
        background: rgba(255, 255, 255, 0.05);
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
      }

      .media-poster img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        position: relative;
        z-index: 1;
      }

      .poster-fallback {
        position: absolute;
        inset: 0;
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 48px;
        background: linear-gradient(135deg, #1a1a2e, #2d2d44);
      }

      .poster-fallback.large {
        font-size: 80px;
      }

      .progress-bar {
        position: absolute;
        bottom: 0;
        left: 0;
        right: 0;
        height: 4px;
        background: rgba(255, 255, 255, 0.2);
        z-index: 2;
      }

      .progress-fill {
        height: 100%;
        background: #f59e0b;
      }

      /* Time Remaining Badge */
      .time-remaining {
        position: absolute;
        bottom: 8px;
        right: 6px;
        background: rgba(0, 0, 0, 0.75);
        color: #fff;
        font-size: 10px;
        font-weight: 500;
        padding: 3px 6px;
        border-radius: 4px;
        backdrop-filter: blur(4px);
        white-space: nowrap;
        z-index: 3;
        transition: opacity 0.2s;
      }

      /* Room Quick Actions */
      .room-quick-actions {
        position: absolute;
        bottom: 0;
        left: 0;
        right: 0;
        display: flex;
        justify-content: center;
        gap: 4px;
        padding: 8px 4px;
        background: linear-gradient(to top, rgba(0,0,0,0.9) 0%, rgba(0,0,0,0.7) 60%, transparent 100%);
        opacity: 0;
        transform: translateY(10px);
        transition: all 0.2s ease;
        z-index: 5;
      }

      .media-card:hover .room-quick-actions {
        opacity: 1;
        transform: translateY(0);
      }

      .media-card:hover .time-remaining {
        opacity: 0;
      }

      .room-action-btn {
        width: 32px;
        height: 32px;
        border-radius: 8px;
        background: rgba(255, 255, 255, 0.1);
        border: 1px solid rgba(255, 255, 255, 0.2);
        cursor: pointer;
        font-size: 14px;
        display: flex;
        align-items: center;
        justify-content: center;
        transition: all 0.15s ease;
      }

      .room-action-btn:hover {
        background: linear-gradient(135deg, #f59e0b, #ef4444);
        border-color: transparent;
        transform: scale(1.1);
      }

      .media-info {
        padding: 12px 4px;
      }

      .media-title {
        font-size: 14px;
        font-weight: 500;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .media-year {
        font-size: 12px;
        color: #666;
        margin-top: 4px;
      }

      /* Empty State */
      .empty-state {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: 80px 20px;
        text-align: center;
      }

      .empty-icon {
        font-size: 64px;
        margin-bottom: 16px;
        opacity: 0.5;
      }

      .empty-text {
        color: #666;
        font-size: 16px;
      }

      /* Music */
      /* =====================
         MUSIC TAB STYLES
         ===================== */

      /* ── Music tab ──────────────────────────────────────────────── */
      .music-view {
        display: grid;
        grid-template-columns: 1fr 380px;
        gap: 20px;
        height: calc(100vh - 140px);
      }

      .music-left-panel {
        border-radius: 16px;
        overflow: hidden;
        background: #111;
      }

      .music-iframe-embedded {
        width: 100%;
        height: 100%;
        border: none;
      }

      .music-right-panel {
        display: flex;
        flex-direction: column;
        gap: 16px;
        overflow-y: auto;
      }

      /* Mobile-only: link to MA instead of embedded iframe */
      .music-mobile-ma-link {
        display: none;
        align-items: center;
        justify-content: space-between;
        padding: 12px 16px;
        background: rgba(255, 255, 255, 0.06);
        border-radius: 12px;
        text-decoration: none;
        color: #fff;
        font-size: 15px;
        font-weight: 500;
        border: 1px solid rgba(255, 255, 255, 0.08);
      }

      .music-mobile-ma-arrow {
        font-size: 18px;
        opacity: 0.55;
      }

      .music-rooms-title {
        font-size: 13px;
        font-weight: 600;
        color: rgba(255, 255, 255, 0.5);
        margin: 0 0 12px 0;
        text-transform: uppercase;
        letter-spacing: 0.6px;
      }

      /* Now Playing */
      .music-now-playing-section {
        background: rgba(255, 255, 255, 0.05);
        border-radius: 16px;
        padding: 16px;
      }

      .music-now-playing {
        display: flex;
        flex-direction: column;
        gap: 12px;
      }

      .music-np-art {
        width: 100%;
        aspect-ratio: 1;
        border-radius: 12px;
        overflow: hidden;
        background: rgba(0, 0, 0, 0.3);
      }

      .music-np-art img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }

      .music-np-placeholder {
        width: 100%;
        height: 100%;
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 64px;
        background: linear-gradient(135deg, #1a1a2e, #16213e);
      }

      .music-np-info { text-align: center; }

      .music-np-title {
        font-size: 18px;
        font-weight: 600;
        color: #fff;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .music-np-artist {
        font-size: 14px;
        color: rgba(255, 255, 255, 0.7);
        margin-top: 4px;
      }

      .music-np-album {
        font-size: 12px;
        color: rgba(255, 255, 255, 0.5);
        margin-top: 2px;
      }

      .music-np-controls {
        display: flex;
        justify-content: center;
        gap: 12px;
      }

      .music-ctrl-btn {
        width: 44px;
        height: 44px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        color: #fff;
        font-size: 16px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .music-ctrl-btn:hover {
        background: rgba(255, 255, 255, 0.2);
        transform: scale(1.05);
      }

      .music-ctrl-btn.main {
        width: 56px;
        height: 56px;
        background: #22c55e;
        font-size: 20px;
      }

      .music-ctrl-btn.main:hover { background: #16a34a; }

      /* Room icon grid */
      .music-room-icons-grid {
        display: grid;
        grid-template-columns: repeat(7, 1fr);
        gap: 6px;
      }

      .music-room-icon-btn {
        aspect-ratio: 1;
        border-radius: 18px;
        background: var(--room-color, #333);
        border: 3px solid transparent;
        color: #fff;
        font-size: 18px;
        cursor: pointer;
        display: flex;
        align-items: center;
        justify-content: center;
        opacity: 0.55;
        transition: opacity 0.2s, transform 0.15s, border-color 0.2s;
        padding: 0;
      }

      .music-room-icon-btn:hover { opacity: 1; transform: scale(1.08); }
      .music-room-icon-btn.playing { opacity: 1; }
      .music-room-icon-btn.selected { border-color: rgba(255, 255, 255, 0.9); opacity: 1; }

      /* Action pills shown when not playing */
      .music-action-btns-row {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 10px;
      }

      .music-action-pill {
        padding: 12px 10px;
        border-radius: 12px;
        border: 1px solid rgba(255, 255, 255, 0.12);
        background: rgba(255, 255, 255, 0.06);
        color: #fff;
        font-size: 13px;
        font-weight: 500;
        cursor: pointer;
        transition: all 0.2s;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .music-action-pill:hover { background: rgba(255, 255, 255, 0.12); }
      .music-action-pill.primary { background: #22c55e; color: #000; border-color: transparent; }
      .music-action-pill.primary:hover { background: #16a34a; }

      /* Volume row for selected room */
      .music-selected-room-volume {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 10px 14px;
        background: rgba(255, 255, 255, 0.05);
        border-radius: 12px;
      }

      .music-vol-room-name {
        font-size: 12px;
        font-weight: 600;
        flex-shrink: 0;
        min-width: 52px;
      }

      .music-volume-slider {
        flex: 1;
        height: 4px;
        accent-color: #22c55e;
        cursor: pointer;
      }

      .music-room-vol-pct {
        font-size: 11px;
        color: rgba(255, 255, 255, 0.45);
        min-width: 32px;
        text-align: right;
        flex-shrink: 0;
        font-variant-numeric: tabular-nums;
      }

      /* Playlists */
      .music-playlists-section {
        background: rgba(255, 255, 255, 0.03);
        border-radius: 16px;
        padding: 16px;
      }

      .music-playlists-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 12px;
      }

      .music-playlists-header .music-rooms-title { margin-bottom: 0; }

      .music-playlists-header-right {
        display: flex;
        align-items: center;
        gap: 8px;
      }

      .music-playlist-play-in {
        font-size: 11px;
        color: rgba(255, 255, 255, 0.4);
      }

      .music-playlist-play-in strong {
        color: #22c55e;
        font-weight: 600;
      }

      .music-playlists-refresh {
        width: 28px;
        height: 28px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.08);
        border: none;
        color: #aaa;
        font-size: 16px;
        cursor: pointer;
        display: flex;
        align-items: center;
        justify-content: center;
        transition: all 0.2s;
      }

      .music-playlists-refresh:hover { background: rgba(255, 255, 255, 0.15); color: #fff; }
      .music-playlists-refresh.loading { animation: spin 1s linear infinite; cursor: not-allowed; }

      .music-playlists-loading {
        text-align: center;
        font-size: 13px;
        color: rgba(255, 255, 255, 0.4);
        padding: 20px 0;
      }

      .music-playlists-grid {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 8px;
      }

      .music-playlist-card {
        background: none;
        border: none;
        cursor: pointer;
        padding: 0;
        display: block;
        transition: transform 0.2s;
      }

      .music-playlist-card:hover { transform: scale(1.05); }

      .playlist-art {
        width: 100%;
        aspect-ratio: 1;
        border-radius: 20px;
        overflow: hidden;
        background: rgba(255, 255, 255, 0.1);
      }

      .playlist-art img { width: 100%; height: 100%; object-fit: cover; }

      .playlist-placeholder {
        width: 100%;
        height: 100%;
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 28px;
        background: linear-gradient(135deg, #1a1a2e, #16213e);
      }

      /* Section heading */
      .music-section-heading {
        font-size: 22px;
        font-weight: 700;
        color: #fff;
        margin: 0;
        padding: 4px 0 0;
      }

      /* Stop All button */
      .music-stop-all-btn {
        padding: 12px;
        border-radius: 12px;
        background: rgba(239, 68, 68, 0.12);
        border: 1px solid rgba(239, 68, 68, 0.25);
        color: #ef4444;
        font-size: 13px;
        font-weight: 500;
        cursor: pointer;
        transition: all 0.2s;
        text-align: center;
        width: 100%;
      }

      .music-stop-all-btn:hover {
        background: rgba(239, 68, 68, 0.22);
        border-color: rgba(239, 68, 68, 0.45);
      }

      /* Mobile music layout */
      @media (max-width: 768px) {
        .music-view {
          grid-template-columns: 1fr;
          height: auto;
        }

        .music-left-panel {
          display: none;
        }

        .music-mobile-ma-link {
          display: flex;
        }

        .music-playlists-grid {
          grid-template-columns: repeat(4, 1fr);
        }

        .music-room-icons-grid {
          grid-template-columns: repeat(7, 1fr);
        }
      }

      /* =====================
         ROOMS TAB STYLES
         ===================== */

      .rooms-tab {
        display: flex;
        flex-direction: column;
        gap: 24px;
        height: calc(100vh - 140px);
      }

      .room-selector-bar {
        display: flex;
        gap: 12px;
        overflow-x: auto;
        padding-bottom: 8px;
        flex-shrink: 0;
      }

      .room-selector-bar::-webkit-scrollbar {
        height: 4px;
      }

      .room-selector-bar::-webkit-scrollbar-thumb {
        background: rgba(255, 255, 255, 0.2);
        border-radius: 2px;
      }

      .room-select-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 8px;
        padding: 16px 24px;
        background: rgba(255, 255, 255, 0.05);
        border: 2px solid rgba(255, 255, 255, 0.1);
        border-radius: 16px;
        color: #fff;
        cursor: pointer;
        transition: all 0.3s;
        min-width: 120px;
        flex-shrink: 0;
      }

      .room-select-btn:hover {
        background: rgba(255, 255, 255, 0.1);
        border-color: rgba(255, 255, 255, 0.2);
        transform: translateY(-2px);
      }

      .room-select-btn.active {
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.2), rgba(239, 68, 68, 0.2));
        border-color: #f59e0b;
      }

      .room-select-btn.playing {
        border-color: #22c55e;
        box-shadow: 0 0 20px rgba(34, 197, 94, 0.3);
      }

      .room-select-icon {
        font-size: 32px;
      }

      .room-select-name {
        font-size: 14px;
        font-weight: 500;
      }

      .room-select-status {
        display: flex;
        gap: 8px;
        font-size: 12px;
      }

      .light-indicator {
        color: #f59e0b;
      }

      .play-indicator {
        color: #22c55e;
      }

      .select-room-prompt {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        flex: 1;
        color: #666;
      }

      .prompt-icon {
        font-size: 64px;
        margin-bottom: 16px;
        opacity: 0.5;
      }

      .prompt-text {
        font-size: 18px;
      }

      .room-controls-panel {
        flex: 1;
        background: rgba(40, 40, 40, 0.6);
        backdrop-filter: blur(10px);
        border-radius: 20px;
        border: 1px solid rgba(255, 255, 255, 0.05);
        padding: 24px;
        overflow-y: auto;
      }

      .room-controls-header {
        display: flex;
        align-items: center;
        gap: 16px;
        margin-bottom: 24px;
        padding-bottom: 16px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.1);
      }

      .room-controls-icon {
        font-size: 48px;
      }

      .room-controls-title {
        font-size: 28px;
        font-weight: 700;
        margin: 0;
      }

      .room-controls-floor {
        font-size: 14px;
        color: #888;
        text-transform: capitalize;
      }

      .control-section {
        margin-bottom: 32px;
      }

      .control-section-title {
        font-size: 18px;
        font-weight: 600;
        margin: 0 0 16px 0;
        color: #f59e0b;
      }

      .lights-controls {
        display: flex;
        flex-direction: column;
        gap: 12px;
        margin-bottom: 16px;
      }

      .light-control {
        background: rgba(255, 255, 255, 0.03);
        border-radius: 12px;
        padding: 16px;
        transition: background 0.2s;
      }

      .light-control.on {
        background: rgba(245, 158, 11, 0.1);
      }

      .light-control-header {
        display: flex;
        align-items: center;
        gap: 12px;
      }

      .light-toggle {
        width: 40px;
        height: 40px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        font-size: 20px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .light-toggle.on {
        background: #f59e0b;
      }

      .light-toggle:hover {
        transform: scale(1.1);
      }

      .light-control-name {
        flex: 1;
        font-size: 16px;
        font-weight: 500;
      }

      .light-control-state {
        font-size: 14px;
        color: #888;
      }

      .light-slider-container {
        margin-top: 12px;
        padding-left: 52px;
      }

      .light-slider {
        width: 100%;
        height: 8px;
        -webkit-appearance: none;
        background: rgba(255, 255, 255, 0.1);
        border-radius: 4px;
        outline: none;
      }

      .light-slider::-webkit-slider-thumb {
        -webkit-appearance: none;
        width: 20px;
        height: 20px;
        background: #f59e0b;
        border-radius: 50%;
        cursor: pointer;
        box-shadow: 0 2px 8px rgba(245, 158, 11, 0.4);
      }

      .light-actions {
        display: flex;
        gap: 12px;
      }

      .light-action-btn {
        padding: 10px 20px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 10px;
        color: #aaa;
        font-size: 14px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .light-action-btn:hover {
        background: rgba(255, 255, 255, 0.1);
        color: #fff;
      }

      .media-controls-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
        gap: 16px;
      }

      .media-control-card {
        background: rgba(255, 255, 255, 0.03);
        border: 1px solid rgba(255, 255, 255, 0.05);
        border-radius: 16px;
        padding: 20px;
        transition: all 0.2s;
      }

      .media-control-card.active {
        border-color: #22c55e;
        background: rgba(34, 197, 94, 0.05);
      }

      .media-control-header {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-bottom: 12px;
      }

      .media-control-icon {
        font-size: 24px;
      }

      .media-control-name {
        font-size: 16px;
        font-weight: 600;
        flex: 1;
      }

      .media-control-state {
        font-size: 12px;
        color: #888;
        text-transform: uppercase;
        padding: 4px 10px;
        background: rgba(255, 255, 255, 0.05);
        border-radius: 8px;
      }

      .media-now-playing {
        padding: 12px;
        background: rgba(255, 255, 255, 0.03);
        border-radius: 10px;
        margin-bottom: 12px;
      }

      .media-now-playing .media-title {
        font-size: 14px;
        font-weight: 500;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .media-now-playing .media-subtitle {
        font-size: 12px;
        color: #888;
        margin-top: 4px;
      }

      .media-buttons {
        display: flex;
        gap: 8px;
        margin-bottom: 16px;
      }

      .media-btn {
        width: 44px;
        height: 44px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        color: #fff;
        font-size: 18px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .media-btn:hover {
        background: rgba(255, 255, 255, 0.2);
        transform: scale(1.1);
      }

      .quick-launch-grid {
        display: grid;
        grid-template-columns: repeat(2, 1fr);
        gap: 8px;
      }

      .quick-launch-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 4px;
        padding: 12px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 10px;
        color: #ccc;
        font-size: 12px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .quick-launch-btn:hover {
        background: rgba(255, 255, 255, 0.1);
        color: #fff;
        transform: translateY(-2px);
      }

      .quick-launch-icon {
        font-size: 20px;
      }

      /* =====================
         3-PANEL ROOM CONTROLS LAYOUT
         ===================== */

      .room-controls-panel.three-panel {
        display: grid;
        grid-template-columns: 1fr 1.2fr 1fr;
        gap: 20px;
        flex: 1;
        min-height: 0;
        overflow: hidden;
      }

      .panel {
        background: rgba(30, 30, 30, 0.8);
        border-radius: 20px;
        padding: 20px;
        display: flex;
        flex-direction: column;
        overflow: hidden;
      }

      /* Left Panel - Room Info */
      .panel-left {
        gap: 16px;
      }

      .panel-room-header {
        display: flex;
        align-items: center;
        gap: 12px;
      }

      .panel-room-icon {
        font-size: 28px;
      }

      .panel-room-name {
        font-size: 22px;
        font-weight: 700;
        margin: 0;
      }

      .panel-room-features {
        font-size: 13px;
        color: #888;
        margin-top: -8px;
      }

      .panel-card {
        display: flex;
        align-items: center;
        gap: 16px;
        padding: 16px 20px;
        background: rgba(60, 60, 60, 0.5);
        border-radius: 16px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .panel-card:hover {
        background: rgba(70, 70, 70, 0.6);
      }

      .panel-card.light-card.on {
        background: rgba(245, 158, 11, 0.15);
      }

      .panel-card.light-card.on .panel-card-icon {
        color: #f59e0b;
      }

      .panel-card-icon {
        color: #666;
      }

      .panel-card-info {
        flex: 1;
      }

      .panel-card-name {
        display: block;
        font-size: 15px;
        font-weight: 500;
      }

      .panel-card-state {
        display: block;
        font-size: 13px;
        color: #888;
      }

      /* Individual light controls */
      .lights-section {
        display: flex;
        flex-direction: column;
        gap: 8px;
      }

      .lights-section-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 2px;
      }

      .lights-section-title {
        font-size: 15px;
        font-weight: 600;
      }

      .lights-all-btn {
        font-size: 12px;
        padding: 4px 12px;
        border: 1px solid rgba(255,255,255,0.2);
        border-radius: 12px;
        background: transparent;
        color: #888;
        cursor: pointer;
        transition: all 0.15s;
      }

      .lights-all-btn.on {
        border-color: #f59e0b;
        color: #f59e0b;
      }

      .lights-all-btn:hover {
        background: rgba(255,255,255,0.05);
      }

      .light-row {
        background: rgba(50, 50, 50, 0.5);
        border-radius: 12px;
        padding: 10px 14px;
        border-left: 3px solid transparent;
        transition: all 0.2s;
      }

      .light-row.on {
        background: rgba(245, 158, 11, 0.1);
        border-left-color: #f59e0b;
      }

      .light-row-top {
        display: flex;
        align-items: center;
        justify-content: space-between;
      }

      .light-row-name {
        font-size: 14px;
        font-weight: 500;
      }

      .light-toggle-btn {
        font-size: 12px;
        padding: 4px 14px;
        border: 1px solid rgba(255,255,255,0.2);
        border-radius: 10px;
        background: transparent;
        color: #888;
        cursor: pointer;
        transition: all 0.15s;
      }

      .light-toggle-btn.on {
        background: rgba(245, 158, 11, 0.2);
        border-color: #f59e0b;
        color: #f59e0b;
      }

      .light-toggle-btn:hover {
        background: rgba(255,255,255,0.08);
      }

      .light-slider {
        width: 100%;
        margin-top: 8px;
        accent-color: #f59e0b;
        cursor: pointer;
      }

      .panel-tiles-grid {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 12px;
        flex: 1;
      }

      .panel-tile {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        gap: 10px;
        padding: 20px;
        background: rgba(50, 50, 50, 0.5);
        border: none;
        border-radius: 16px;
        color: #fff;
        cursor: pointer;
        transition: all 0.2s;
      }

      .panel-tile:hover {
        background: rgba(60, 60, 60, 0.7);
        transform: translateY(-2px);
      }

      .panel-tile.active {
        background: rgba(245, 158, 11, 0.15);
      }

      .panel-tile-icon {
        font-size: 28px;
      }

      .panel-tile-name {
        font-size: 13px;
        font-weight: 500;
      }

      /* Center Panel - Remote */
      .panel-center {
        gap: 16px;
      }

      .panel-selector {
        display: flex;
        align-items: center;
        gap: 16px;
        padding: 12px 16px;
        background: rgba(50, 50, 50, 0.6);
        border-radius: 12px;
      }

      .panel-selector-icon {
        font-size: 24px;
      }

      .panel-selector-info {
        flex: 1;
      }

      .panel-selector-label {
        display: block;
        font-size: 12px;
        color: #888;
      }

      .panel-selector-dropdown {
        background: transparent;
        border: none;
        color: #fff;
        font-size: 15px;
        font-weight: 500;
        cursor: pointer;
        padding: 0;
        width: 100%;
      }

      .panel-selector-dropdown option {
        background: #222;
        color: #fff;
      }

      .panel-remote-title {
        text-align: center;
        margin-bottom: 8px;
      }

      .panel-remote-title h3 {
        margin: 0;
        font-size: 18px;
        font-weight: 600;
      }

      .panel-remote-title span {
        font-size: 13px;
        color: #888;
      }

      /* Firemote Apps Grid */
      .firemote-apps-grid {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 8px;
        margin-bottom: 16px;
      }

      .firemote-app {
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        padding: 8px 12px;
        border: none;
        border-radius: 6px;
        color: #fff;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.2s;
        height: 36px;
      }

      .firemote-app:hover {
        transform: scale(1.02);
        filter: brightness(1.1);
      }

      .firemote-app.youtube-tv,
      .firemote-app.youtube {
        background: #cc0000;
      }

      .firemote-app.jellyfin {
        background: #00a4dc;
      }

      .firemote-app.netflix {
        background: #e50914;
      }

      .firemote-app.plex {
        background: #282828;
        color: #e5a00d;
      }

      .firemote-app.hdhomerun {
        background: #1a1a1a;
        border: 1px solid #333;
        color: #8bc34a;
      }

      .firemote-app-icon {
        font-size: 10px;
      }

      .firemote-app-text {
        font-size: 11px;
      }

      /* Firemote Controls Layout */
      .firemote-layout {
        display: flex;
        gap: 16px;
        background: rgba(40, 40, 40, 0.8);
        border-radius: 16px;
        padding: 16px;
      }

      .firemote-buttons {
        display: flex;
        flex-direction: column;
        gap: 12px;
      }

      .firemote-row {
        display: flex;
        gap: 8px;
      }

      .firemote-btn {
        width: 44px;
        height: 44px;
        display: flex;
        align-items: center;
        justify-content: center;
        background: rgba(60, 60, 60, 0.8);
        border: none;
        border-radius: 10px;
        color: #888;
        cursor: pointer;
        transition: all 0.15s;
      }

      .firemote-btn:hover {
        background: rgba(80, 80, 80, 0.9);
        color: #fff;
      }

      .firemote-btn:active {
        transform: scale(0.95);
      }

      .firemote-btn.power-on {
        color: #ef4444;
      }

      .firemote-btn.play {
        background: rgba(34, 197, 94, 0.2);
        color: #22c55e;
      }

      /* Circular D-Pad */
      .firemote-dpad-wrap {
        flex: 1;
        display: flex;
        align-items: center;
        justify-content: center;
      }

      .firemote-dpad {
        position: relative;
        width: 140px;
        height: 140px;
        background: linear-gradient(145deg, #3a3a3a, #252525);
        border-radius: 50%;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4), inset 0 2px 4px rgba(255, 255, 255, 0.05);
      }

      .firemote-dpad-up,
      .firemote-dpad-down,
      .firemote-dpad-left,
      .firemote-dpad-right,
      .firemote-dpad-center {
        position: absolute;
        display: flex;
        align-items: center;
        justify-content: center;
        background: transparent;
        border: none;
        color: #666;
        cursor: pointer;
        transition: all 0.15s;
      }

      .firemote-dpad-up:hover,
      .firemote-dpad-down:hover,
      .firemote-dpad-left:hover,
      .firemote-dpad-right:hover {
        color: #fff;
      }

      .firemote-dpad-up:active,
      .firemote-dpad-down:active,
      .firemote-dpad-left:active,
      .firemote-dpad-right:active {
        color: #f59e0b;
      }

      .firemote-dpad-up {
        top: 8px;
        left: 50%;
        transform: translateX(-50%);
        width: 40px;
        height: 40px;
      }

      .firemote-dpad-down {
        bottom: 8px;
        left: 50%;
        transform: translateX(-50%);
        width: 40px;
        height: 40px;
      }

      .firemote-dpad-left {
        left: 8px;
        top: 50%;
        transform: translateY(-50%);
        width: 40px;
        height: 40px;
      }

      .firemote-dpad-right {
        right: 8px;
        top: 50%;
        transform: translateY(-50%);
        width: 40px;
        height: 40px;
      }

      .firemote-dpad-center {
        top: 50%;
        left: 50%;
        transform: translate(-50%, -50%);
        width: 50px;
        height: 50px;
        background: linear-gradient(145deg, #4a4a4a, #333);
        border-radius: 50%;
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.3);
      }

      .firemote-dpad-center:hover {
        background: linear-gradient(145deg, #555, #3a3a3a);
      }

      .firemote-dpad-center:active {
        background: linear-gradient(145deg, #f59e0b, #d97706);
      }

      /* Firemote container & states */
      .firemote-container {
        flex: 1;
        display: flex;
        flex-direction: column;
        min-height: 200px;
        overflow: auto;
      }

      .firemote-loading {
        flex: 1;
        display: flex;
        align-items: center;
        justify-content: center;
        color: #666;
        font-size: 14px;
      }

      .firemote-unavailable {
        flex: 1;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        color: #666;
        text-align: center;
        gap: 8px;
        padding: 16px;
      }

      .firemote-unavailable p {
        margin: 0;
        font-size: 13px;
        color: #555;
      }

      .firemote-hint {
        font-size: 11px !important;
        color: #444 !important;
        font-style: italic;
      }

      /* Fallback TV remote */
      .tv-remote {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 12px;
        padding: 16px;
        background: rgba(30, 30, 30, 0.6);
        border-radius: 16px;
      }

      .remote-row {
        display: flex;
        gap: 8px;
        justify-content: center;
      }

      .remote-nav {
        margin-top: 4px;
      }

      .remote-playback {
        margin-top: 4px;
      }

      .remote-btn {
        min-width: 52px;
        height: 44px;
        padding: 0 10px;
        display: flex;
        align-items: center;
        justify-content: center;
        background: rgba(60, 60, 60, 0.8);
        border: none;
        border-radius: 10px;
        color: #bbb;
        font-size: 15px;
        cursor: pointer;
        transition: all 0.15s;
      }

      .remote-btn:hover {
        background: rgba(80, 80, 80, 0.9);
        color: #fff;
      }

      .remote-btn:active {
        transform: scale(0.93);
      }

      .remote-btn.power.on {
        color: #22c55e;
      }

      .remote-btn.play {
        background: rgba(34, 197, 94, 0.15);
        color: #22c55e;
      }

      .remote-dpad {
        display: grid;
        grid-template-columns: 44px 44px 44px;
        grid-template-rows: 44px 44px 44px;
        gap: 4px;
      }

      .remote-dpad .dpad-up    { grid-column: 2; grid-row: 1; }
      .remote-dpad .dpad-left  { grid-column: 1; grid-row: 2; }
      .remote-dpad .dpad-center{ grid-column: 2; grid-row: 2;
                                  background: rgba(80, 80, 80, 0.8);
                                  border-radius: 50%; font-size: 12px; font-weight: 600; }
      .remote-dpad .dpad-right { grid-column: 3; grid-row: 2; }
      .remote-dpad .dpad-down  { grid-column: 2; grid-row: 3; }

      .remote-volume {
        display: flex;
        align-items: center;
        gap: 8px;
        width: 100%;
        max-width: 220px;
      }

      .volume-bar {
        flex: 1;
      }

      .volume-bar input[type=range] {
        width: 100%;
        accent-color: #f59e0b;
        cursor: pointer;
      }

      .no-tv-message {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        flex: 1;
        color: #666;
        gap: 12px;
      }

      .no-tv-icon {
        font-size: 48px;
        opacity: 0.5;
      }

      /* Right Panel - Now Playing */
      .panel-right {
        gap: 16px;
      }

      /* Room tab Now Playing artwork banner */
      .room-np-art-banner {
        position: relative;
        width: 100%;
        height: 160px;
        border-radius: 12px;
        overflow: hidden;
        flex-shrink: 0;
      }

      .room-np-art-img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        object-position: center top;
        display: block;
      }

      .room-np-art-overlay {
        position: absolute;
        bottom: 0;
        left: 0;
        right: 0;
        padding: 28px 10px 8px;
        background: linear-gradient(transparent, rgba(0, 0, 0, 0.85));
        font-size: 13px;
        font-weight: 500;
        color: #fff;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .panel-section-title {
        font-size: 18px;
        font-weight: 600;
        margin: 0 0 12px 0;
      }

      .np-section-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        font-size: 13px;
        color: #aaa;
        margin-bottom: 6px;
        margin-top: 8px;
      }

      .np-state {
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        padding: 2px 8px;
        border-radius: 8px;
        background: rgba(255,255,255,0.08);
      }
      .np-state.playing { color: #4ade80; }
      .np-state.paused  { color: #fbbf24; }

      .mediocre-container {
        min-height: 80px;
        border-radius: 12px;
        overflow: hidden;
      }

      .mediocre-container mediocre-media-player-card {
        --ha-card-background: transparent;
        --ha-card-border-radius: 12px;
        --ha-card-box-shadow: none;
        display: block;
      }

      .mediocre-loading {
        display: flex;
        align-items: center;
        justify-content: center;
        height: 80px;
        color: #666;
        font-size: 14px;
      }

      .mediocre-unavailable {
        text-align: center;
        padding: 20px;
        color: #888;
        font-size: 13px;
      }

      .nothing-playing {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: 32px 16px;
        color: #555;
        gap: 8px;
      }

      .nothing-icon {
        font-size: 36px;
      }

      .nothing-playing p {
        margin: 0;
        font-size: 14px;
      }

      .speaker-volume-row {
        background: rgba(50, 50, 50, 0.5);
        border-radius: 12px;
        padding: 12px 14px;
        display: flex;
        flex-direction: column;
        gap: 8px;
      }

      .speaker-volume-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
      }

      .speaker-volume-label {
        font-size: 14px;
        font-weight: 500;
        color: #ccc;
      }

      .speaker-mute-btn {
        background: transparent;
        border: none;
        font-size: 18px;
        cursor: pointer;
        padding: 0 4px;
        opacity: 0.8;
        transition: opacity 0.15s;
      }

      .speaker-mute-btn:hover { opacity: 1; }
      .speaker-mute-btn.muted { opacity: 0.4; }

      .speaker-volume-ctrl {
        display: flex;
        align-items: center;
        gap: 10px;
      }

      .speaker-volume-ctrl .light-slider {
        flex: 1;
        margin-top: 0;
      }

      .speaker-volume-pct {
        font-size: 12px;
        color: #888;
        min-width: 32px;
        text-align: right;
      }

      .media-seek-row {
        background: rgba(50, 50, 50, 0.5);
        border-radius: 12px;
        padding: 10px 14px;
        display: flex;
        flex-direction: column;
        gap: 6px;
        margin-top: 4px;
      }

      .media-seek-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
      }

      .media-seek-label {
        font-size: 12px;
        font-weight: 500;
        color: #aaa;
      }

      .media-seek-times {
        display: flex;
        align-items: center;
        gap: 2px;
      }

      .media-seek-pos {
        font-size: 12px;
        color: #ccc;
        font-variant-numeric: tabular-nums;
      }

      .media-seek-sep {
        font-size: 12px;
        color: #555;
      }

      .media-seek-dur {
        font-size: 12px;
        color: #666;
        font-variant-numeric: tabular-nums;
      }

      .media-seek-slider {
        width: 100%;
        accent-color: #f59e0b;
        cursor: pointer;
      }

      .media-seek-slider:disabled {
        opacity: 0.35;
        cursor: not-allowed;
      }

      .media-seek-unavailable {
        font-size: 11px;
        color: #555;
        text-align: center;
        padding: 2px 0;
      }

      .media-seek-readonly {
        display: flex;
        flex-direction: column;
        gap: 4px;
      }

      .media-seek-bar-track {
        height: 4px;
        background: rgba(255, 255, 255, 0.1);
        border-radius: 2px;
        overflow: hidden;
      }

      .media-seek-bar-fill {
        height: 100%;
        background: #f59e0b;
        border-radius: 2px;
        transition: width 1s linear;
      }

      .media-seek-noseek {
        font-size: 10px;
        color: #555;
        text-align: center;
      }

      .media-seek-noseek a {
        color: #f59e0b;
        text-decoration: none;
      }

      .panel-section-sub {
        font-size: 13px;
        color: #888;
      }

      .panel-section-header .now-playing-count {
        background: rgba(229, 9, 20, 0.8);
        color: white;
        font-size: 11px;
        font-weight: 600;
        padding: 2px 8px;
        border-radius: 10px;
        margin-left: 8px;
      }

      .panel-now-playing-list {
        display: flex;
        flex-direction: column;
        gap: 8px;
        margin-bottom: 16px;
      }

      .panel-np-item {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 10px;
        background: rgba(50, 50, 50, 0.5);
        border-radius: 12px;
        transition: background 0.2s;
      }

      .panel-np-item:hover {
        background: rgba(60, 60, 60, 0.6);
      }

      .panel-np-item.paused {
        opacity: 0.8;
      }

      .panel-np-artwork {
        position: relative;
        width: 50px;
        height: 50px;
        flex-shrink: 0;
        border-radius: 8px;
        overflow: hidden;
        background: rgba(0,0,0,0.3);
      }

      .panel-np-artwork img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }

      .panel-np-placeholder {
        display: flex;
        align-items: center;
        justify-content: center;
        width: 100%;
        height: 100%;
        font-size: 22px;
      }

      .panel-np-badge {
        position: absolute;
        bottom: 2px;
        right: 2px;
        background: rgba(0,0,0,0.7);
        color: white;
        font-size: 9px;
        padding: 2px 4px;
        border-radius: 3px;
      }

      .panel-np-badge.playing { color: #4ade80; }
      .panel-np-badge.paused { color: #fbbf24; }

      .panel-np-info {
        flex: 1;
        min-width: 0;
        display: flex;
        flex-direction: column;
        gap: 2px;
      }

      .panel-np-room {
        font-size: 9px;
        color: #888;
        text-transform: uppercase;
        letter-spacing: 0.5px;
      }

      .panel-np-title {
        font-size: 12px;
        font-weight: 500;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .panel-np-subtitle {
        font-size: 10px;
        color: #aaa;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .panel-np-progress {
        display: flex;
        align-items: center;
        gap: 6px;
        margin-top: 2px;
      }

      .panel-np-bar {
        flex: 1;
        height: 2px;
        background: rgba(255,255,255,0.2);
        border-radius: 1px;
        overflow: hidden;
      }

      .panel-np-fill {
        height: 100%;
        background: #e50914;
      }

      .panel-np-time {
        font-size: 8px;
        color: #666;
        white-space: nowrap;
      }

      .panel-np-btn {
        width: 28px;
        height: 28px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        color: #fff;
        font-size: 12px;
        cursor: pointer;
        transition: all 0.2s;
        flex-shrink: 0;
      }

      .panel-np-btn:hover {
        background: rgba(255, 255, 255, 0.2);
        transform: scale(1.1);
      }

      .panel-speaker-card {
        display: flex;
        align-items: center;
        gap: 16px;
        padding: 16px;
        background: rgba(50, 50, 50, 0.5);
        border-radius: 16px;
      }

      .panel-speaker-card.empty {
        justify-content: center;
        padding: 40px;
        color: #666;
      }

      .panel-speaker-art {
        width: 64px;
        height: 64px;
        border-radius: 8px;
        overflow: hidden;
        background: rgba(60, 60, 60, 0.5);
        display: flex;
        align-items: center;
        justify-content: center;
      }

      .panel-speaker-art img {
        width: 100%;
        height: 100%;
        object-fit: cover;
      }

      .panel-speaker-icon {
        color: #666;
      }

      .panel-speaker-info {
        flex: 1;
      }

      .panel-speaker-state {
        display: block;
        font-size: 15px;
        font-weight: 600;
      }

      .panel-speaker-name {
        display: block;
        font-size: 12px;
        color: #888;
      }

      .panel-speaker-btns {
        display: flex;
        gap: 8px;
      }

      .panel-speaker-btn {
        width: 40px;
        height: 40px;
        display: flex;
        align-items: center;
        justify-content: center;
        background: rgba(60, 60, 60, 0.6);
        border: none;
        border-radius: 50%;
        color: #888;
        cursor: pointer;
        transition: all 0.2s;
      }

      .panel-speaker-btn:hover {
        background: rgba(80, 80, 80, 0.8);
        color: #fff;
      }

      .panel-speaker-btn.power:hover {
        color: #ef4444;
      }

      /* TV Power Button */
      .tv-power-btn {
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 12px;
        width: 100%;
        padding: 18px 20px;
        border: none;
        border-radius: 16px;
        cursor: pointer;
        font-size: 15px;
        font-weight: 600;
        transition: all 0.2s;
        margin-top: auto;
      }

      .tv-power-btn.tv-on {
        background: rgba(239, 68, 68, 0.15);
        border: 1px solid rgba(239, 68, 68, 0.4);
        color: #fca5a5;
      }

      .tv-power-btn.tv-on:hover {
        background: rgba(239, 68, 68, 0.28);
        border-color: #ef4444;
        color: #fff;
      }

      .tv-power-btn.tv-off {
        background: rgba(34, 197, 94, 0.12);
        border: 1px solid rgba(34, 197, 94, 0.35);
        color: #86efac;
      }

      .tv-power-btn.tv-off:hover {
        background: rgba(34, 197, 94, 0.25);
        border-color: #22c55e;
        color: #fff;
      }

      .tv-power-icon {
        font-size: 22px;
        line-height: 1;
      }

      .tv-power-label {
        letter-spacing: 0.02em;
      }

      /* Legacy dpad styles for compatibility */
      .dpad-btn {
        display: flex;
        align-items: center;
        justify-content: center;
        background: rgba(255, 255, 255, 0.06);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 12px;
        color: #888;
        cursor: pointer;
        transition: all 0.15s;
      }

      .dpad-btn:hover {
        background: rgba(255, 255, 255, 0.12);
        color: #fff;
      }

      .dpad-btn:active {
        transform: scale(0.95);
        background: rgba(245, 158, 11, 0.2);
      }

      .dpad-btn.up { grid-column: 2; grid-row: 1; border-radius: 16px 16px 8px 8px; }
      .dpad-btn.down { grid-column: 2; grid-row: 3; border-radius: 8px 8px 16px 16px; }
      .dpad-btn.left { grid-column: 1; grid-row: 2; border-radius: 16px 8px 8px 16px; }
      .dpad-btn.right { grid-column: 3; grid-row: 2; border-radius: 8px 16px 16px 8px; }
      .dpad-btn.center {
        grid-column: 2;
        grid-row: 2;
        background: linear-gradient(135deg, #f59e0b, #d97706);
        color: #fff;
        font-weight: 700;
        font-size: 16px;
        border-radius: 50%;
        box-shadow: 0 4px 16px rgba(245, 158, 11, 0.4);
      }

      .dpad-btn.center:hover {
        background: linear-gradient(135deg, #fbbf24, #f59e0b);
      }

      .remote-control-row {
        display: flex;
        justify-content: center;
        gap: 16px;
        margin-bottom: 20px;
      }

      .remote-btn.nav {
        width: 52px;
        height: 52px;
      }

      .remote-media-row {
        display: flex;
        justify-content: center;
        gap: 12px;
        margin-bottom: 20px;
      }

      .remote-btn.media {
        width: 48px;
        height: 48px;
      }

      .remote-btn.media.play {
        width: 56px;
        height: 56px;
        background: linear-gradient(135deg, #22c55e, #16a34a);
        color: #fff;
        box-shadow: 0 4px 16px rgba(34, 197, 94, 0.4);
      }

      .remote-btn.media.play:hover {
        background: linear-gradient(135deg, #4ade80, #22c55e);
      }

      .volume-control-section {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 16px;
        background: rgba(0, 0, 0, 0.2);
        border-radius: 16px;
      }

      .remote-btn.volume {
        width: 40px;
        height: 40px;
        flex-shrink: 0;
      }

      .volume-slider-container {
        flex: 1;
        display: flex;
        align-items: center;
        gap: 12px;
      }

      .volume-slider {
        flex: 1;
        height: 6px;
        -webkit-appearance: none;
        background: rgba(255, 255, 255, 0.1);
        border-radius: 3px;
        outline: none;
      }

      .volume-slider::-webkit-slider-thumb {
        -webkit-appearance: none;
        width: 18px;
        height: 18px;
        background: #3b82f6;
        border-radius: 50%;
        cursor: pointer;
        box-shadow: 0 2px 8px rgba(59, 130, 246, 0.4);
      }

      .volume-value {
        font-size: 12px;
        color: #888;
        min-width: 36px;
        text-align: right;
      }

      /* App Launcher Section */
      .app-launcher-section {
        background: rgba(40, 40, 40, 0.6);
        border-radius: 20px;
        padding: 20px;
        border: 1px solid rgba(255, 255, 255, 0.05);
      }

      .app-launcher-title {
        font-size: 14px;
        font-weight: 600;
        color: #888;
        margin: 0 0 16px 0;
        text-transform: uppercase;
        letter-spacing: 1px;
      }

      .app-launcher-grid {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 12px;
      }

      .app-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 8px;
        padding: 16px 12px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 16px;
        color: #fff;
        cursor: pointer;
        transition: all 0.2s;
      }

      .app-btn:hover {
        transform: translateY(-4px);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3);
      }

      .app-btn.plex { border-color: rgba(229, 160, 13, 0.3); }
      .app-btn.plex:hover { background: rgba(229, 160, 13, 0.15); }
      .app-btn.plex .app-icon svg { fill: #e5a00d; }

      .app-btn.netflix { border-color: rgba(229, 9, 20, 0.3); }
      .app-btn.netflix:hover { background: rgba(229, 9, 20, 0.15); }
      .app-btn.netflix .app-icon svg { fill: #e50914; }

      .app-btn.youtube-tv, .app-btn.youtube { border-color: rgba(255, 0, 0, 0.3); }
      .app-btn.youtube-tv:hover, .app-btn.youtube:hover { background: rgba(255, 0, 0, 0.15); }
      .app-btn.youtube-tv .app-icon svg, .app-btn.youtube .app-icon svg { fill: #ff0000; }

      .app-btn.jellyfin { border-color: rgba(148, 85, 211, 0.3); }
      .app-btn.jellyfin:hover { background: rgba(148, 85, 211, 0.15); }

      .app-btn.hdhomerun { border-color: rgba(34, 197, 94, 0.3); }
      .app-btn.hdhomerun:hover { background: rgba(34, 197, 94, 0.15); }

      .app-icon {
        width: 44px;
        height: 44px;
        display: flex;
        align-items: center;
        justify-content: center;
        font-size: 28px;
      }

      .app-name {
        font-size: 11px;
        font-weight: 500;
        text-align: center;
      }

      /* Room Info Panel */
      .room-info-panel {
        display: flex;
        flex-direction: column;
        gap: 20px;
        overflow-y: auto;
      }

      .now-playing-card {
        background: linear-gradient(135deg, rgba(34, 197, 94, 0.1), rgba(34, 197, 94, 0.05));
        border: 1px solid rgba(34, 197, 94, 0.2);
        border-radius: 20px;
        padding: 20px;
        overflow: hidden;
      }

      .now-playing-header {
        margin-bottom: 16px;
      }

      .now-playing-badge {
        font-size: 12px;
        font-weight: 600;
        color: #22c55e;
        padding: 4px 12px;
        background: rgba(34, 197, 94, 0.2);
        border-radius: 20px;
      }

      .now-playing-thumb {
        width: 100%;
        height: 180px;
        object-fit: cover;
        border-radius: 12px;
        margin-bottom: 16px;
      }

      .now-playing-info {
        text-align: center;
      }

      .now-playing-title {
        font-size: 18px;
        font-weight: 600;
        margin-bottom: 4px;
      }

      .now-playing-subtitle {
        font-size: 14px;
        color: #888;
      }

      .no-playing-card {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: 40px;
        background: rgba(255, 255, 255, 0.03);
        border-radius: 20px;
        border: 1px solid rgba(255, 255, 255, 0.05);
      }

      .no-playing-icon {
        font-size: 48px;
        opacity: 0.3;
        margin-bottom: 12px;
      }

      .no-playing-text {
        color: #666;
        font-size: 14px;
      }

      .room-lights-section {
        background: rgba(40, 40, 40, 0.6);
        border-radius: 20px;
        padding: 20px;
        border: 1px solid rgba(255, 255, 255, 0.05);
      }

      .room-lights-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 16px;
      }

      .room-lights-title {
        font-size: 16px;
        font-weight: 600;
        margin: 0;
        color: #f59e0b;
      }

      .room-lights-actions {
        display: flex;
        gap: 8px;
      }

      .light-quick-btn {
        padding: 6px 12px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 8px;
        color: #aaa;
        font-size: 12px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .light-quick-btn:hover {
        background: rgba(255, 255, 255, 0.1);
        color: #fff;
      }

      .room-lights-controls {
        display: flex;
        flex-direction: column;
        gap: 12px;
      }

      .speaker-section {
        background: rgba(40, 40, 40, 0.6);
        border-radius: 20px;
        padding: 20px;
        border: 1px solid rgba(255, 255, 255, 0.05);
      }

      .speaker-header {
        display: flex;
        align-items: center;
        gap: 12px;
        margin-bottom: 12px;
      }

      .speaker-icon {
        font-size: 24px;
      }

      .speaker-name {
        flex: 1;
        font-size: 16px;
        font-weight: 600;
      }

      .speaker-state {
        font-size: 12px;
        color: #888;
        text-transform: uppercase;
      }

      .speaker-now-playing {
        padding: 12px;
        background: rgba(255, 255, 255, 0.03);
        border-radius: 10px;
        margin-bottom: 12px;
      }

      .speaker-title {
        font-size: 14px;
        font-weight: 500;
      }

      .speaker-artist {
        font-size: 12px;
        color: #888;
        margin-top: 4px;
      }

      .speaker-buttons {
        display: flex;
        gap: 8px;
      }

      .speaker-btn {
        width: 44px;
        height: 44px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        color: #fff;
        font-size: 18px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .speaker-btn:hover {
        background: rgba(255, 255, 255, 0.2);
        transform: scale(1.1);
      }

      /* =====================
         BUBBLE DASHBOARD LIGHTS STYLES
         ===================== */

      .lights-tab.bubble-style {
        padding: 0;
      }

      .lights-top-row {
        display: flex;
        align-items: stretch;
        gap: 16px;
        margin-bottom: 24px;
      }

      .bubble-stat-card {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 16px 20px;
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.15), rgba(251, 191, 36, 0.05));
        border-radius: 24px;
        border: 1px solid rgba(245, 158, 11, 0.2);
        flex-shrink: 0;
      }

      .bubble-stat-icon {
        font-size: 36px;
      }

      .bubble-stat-info {
        flex: 1;
      }

      .bubble-stat-value {
        font-size: 32px;
        font-weight: 700;
        color: #f59e0b;
      }

      .bubble-stat-label {
        font-size: 14px;
        color: #888;
        display: block;
        margin-top: 4px;
      }

      .bubble-toggle-all {
        padding: 12px 24px;
        background: rgba(245, 158, 11, 0.2);
        border: 1px solid rgba(245, 158, 11, 0.3);
        border-radius: 16px;
        color: #f59e0b;
        font-size: 14px;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.2s;
      }

      .bubble-toggle-all:hover {
        background: rgba(245, 158, 11, 0.3);
      }

      .bubble-toggle-all.on {
        background: #f59e0b;
        color: #000;
      }

      /* Bubble Scenes */
      .bubble-scenes-grid {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 12px;
        flex: 1;
      }

      .bubble-scene-card {
        position: relative;
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 8px;
        padding: 16px 12px;
        background: rgba(40, 40, 40, 0.6);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 20px;
        color: #fff;
        cursor: pointer;
        transition: all 0.3s;
        overflow: hidden;
      }

      .bubble-scene-card:hover {
        transform: translateY(-4px);
        border-color: rgba(255, 255, 255, 0.2);
      }

      .scene-glow {
        position: absolute;
        top: -50%;
        left: 50%;
        transform: translateX(-50%);
        width: 100px;
        height: 100px;
        border-radius: 50%;
        filter: blur(40px);
        opacity: 0.4;
        transition: opacity 0.3s;
      }

      .bubble-scene-card:hover .scene-glow {
        opacity: 0.7;
      }

      .scene-glow.night { background: #6366f1; }
      .scene-glow.movie { background: #ef4444; }
      .scene-glow.party { background: #ec4899; }
      .scene-glow.bright { background: #f59e0b; }

      .scene-icon {
        font-size: 36px;
        position: relative;
        z-index: 1;
      }

      .scene-name {
        font-size: 14px;
        font-weight: 500;
        position: relative;
        z-index: 1;
      }

      /* Bubble Floor Section */
      .bubble-floor-section {
        margin-bottom: 24px;
      }

      .bubble-floor-header {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 12px 16px;
        margin-bottom: 16px;
      }

      .floor-icon {
        font-size: 20px;
      }

      .floor-name {
        font-size: 18px;
        font-weight: 600;
        flex: 1;
      }

      .floor-toggle-btn {
        font-size: 12px;
        padding: 6px 14px;
        border: 1px solid rgba(255,255,255,0.15);
        border-radius: 12px;
        background: transparent;
        color: #888;
        cursor: pointer;
        transition: all 0.15s;
      }

      .floor-toggle-btn.on {
        border-color: #f59e0b;
        color: #f59e0b;
      }

      .floor-toggle-btn:hover {
        background: rgba(255,255,255,0.05);
      }

      .floor-count {
        font-size: 14px;
        color: #888;
        padding: 4px 12px;
        background: rgba(255, 255, 255, 0.05);
        border-radius: 12px;
      }

      .bubble-rooms-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
        gap: 16px;
      }

      /* Bubble Room Card */
      .bubble-room-card {
        background: rgba(40, 40, 40, 0.6);
        border-radius: 24px;
        border: 1px solid rgba(255, 255, 255, 0.05);
        padding: 20px;
        transition: all 0.3s;
      }

      .bubble-room-card.active {
        border-color: rgba(245, 158, 11, 0.3);
        background: linear-gradient(135deg, rgba(40, 40, 40, 0.8), rgba(245, 158, 11, 0.05));
      }

      .bubble-room-header {
        display: flex;
        align-items: center;
        gap: 16px;
        margin-bottom: 16px;
      }

      .bubble-room-icon-wrap {
        width: 52px;
        height: 52px;
        border-radius: 16px;
        background: rgba(255, 255, 255, 0.05);
        display: flex;
        align-items: center;
        justify-content: center;
        transition: all 0.3s;
      }

      .bubble-room-icon-wrap.on {
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.3), rgba(251, 191, 36, 0.2));
        box-shadow: 0 0 20px rgba(245, 158, 11, 0.2);
      }

      .bubble-room-icon {
        font-size: 28px;
      }

      .bubble-room-info {
        flex: 1;
      }

      .bubble-room-name {
        font-size: 18px;
        font-weight: 600;
        display: block;
      }

      .bubble-room-status {
        font-size: 13px;
        color: #888;
      }

      .bubble-room-toggle {
        display: flex;
      }

      .bubble-power-btn {
        width: 44px;
        height: 44px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.08);
        border: 1px solid rgba(255, 255, 255, 0.1);
        color: #666;
        cursor: pointer;
        transition: all 0.2s;
        display: flex;
        align-items: center;
        justify-content: center;
      }

      .bubble-power-btn:hover {
        background: rgba(255, 255, 255, 0.15);
        color: #fff;
      }

      .bubble-power-btn.on {
        background: linear-gradient(135deg, #f59e0b, #d97706);
        border-color: #f59e0b;
        color: #fff;
        box-shadow: 0 0 20px rgba(245, 158, 11, 0.4);
      }

      /* Bubble Brightness Section */
      .bubble-brightness-section {
        margin-bottom: 16px;
      }

      .bubble-brightness-track {
        position: relative;
        height: 8px;
        background: rgba(255, 255, 255, 0.08);
        border-radius: 4px;
        overflow: visible;
      }

      .bubble-brightness-fill {
        position: absolute;
        top: 0;
        left: 0;
        height: 100%;
        background: linear-gradient(90deg, #f59e0b, #fbbf24);
        border-radius: 4px;
        transition: width 0.1s;
      }

      .bubble-brightness-slider {
        position: absolute;
        top: 0;
        left: 0;
        width: 100%;
        height: 100%;
        -webkit-appearance: none;
        background: transparent;
        cursor: pointer;
        margin: 0;
      }

      .bubble-brightness-slider::-webkit-slider-thumb {
        -webkit-appearance: none;
        width: 20px;
        height: 20px;
        background: #fff;
        border-radius: 50%;
        cursor: pointer;
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.3);
        margin-top: -6px;
      }

      /* Bubble Lights List */
      .bubble-lights-list {
        display: flex;
        flex-direction: column;
        gap: 8px;
      }

      .bubble-light-row {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 10px;
        background: rgba(255, 255, 255, 0.02);
        border-radius: 12px;
        transition: background 0.2s;
      }

      .bubble-light-row.on {
        background: rgba(245, 158, 11, 0.05);
      }

      .kitchen-light-row {
        flex-direction: column;
        align-items: stretch;
        gap: 8px;
      }

      .kitchen-zone-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
      }

      .kitchen-onoff-btns {
        display: flex;
        gap: 6px;
      }

      .kitchen-btn {
        font-size: 12px;
        padding: 4px 12px;
        border-radius: 10px;
        border: 1px solid rgba(255,255,255,0.15);
        background: transparent;
        color: #aaa;
        cursor: pointer;
        transition: all 0.15s;
      }

      .kitchen-btn.on-btn:hover { border-color: #f59e0b; color: #f59e0b; }
      .kitchen-btn.off-btn:hover { border-color: #888; color: #fff; }

      .kitchen-presets {
        display: flex;
        gap: 8px;
      }

      .kitchen-preset-btn {
        flex: 1;
        font-size: 12px;
        padding: 6px;
        border-radius: 8px;
        border: 1px solid rgba(255,255,255,0.1);
        background: rgba(255,255,255,0.04);
        color: #aaa;
        cursor: pointer;
        transition: all 0.15s;
      }

      .kitchen-preset-btn:hover {
        background: rgba(245, 158, 11, 0.15);
        border-color: #f59e0b;
        color: #f59e0b;
      }

      .bubble-light-toggle {
        width: 36px;
        height: 36px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.08);
        border: none;
        color: #666;
        cursor: pointer;
        transition: all 0.3s;
        display: flex;
        align-items: center;
        justify-content: center;
        flex-shrink: 0;
      }

      .bubble-light-toggle.on {
        color: #fff;
      }

      .bubble-light-toggle:hover {
        transform: scale(1.1);
      }

      .bubble-light-info {
        flex: 1;
        min-width: 0;
      }

      .bubble-light-name {
        font-size: 14px;
        font-weight: 500;
        display: block;
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
      }

      .bubble-mini-slider-wrap {
        margin-top: 6px;
      }

      .bubble-mini-track {
        position: relative;
        height: 4px;
        background: rgba(255, 255, 255, 0.08);
        border-radius: 2px;
      }

      .bubble-mini-fill {
        position: absolute;
        top: 0;
        left: 0;
        height: 100%;
        border-radius: 2px;
        transition: width 0.1s;
      }

      .bubble-mini-slider {
        position: absolute;
        top: -4px;
        left: 0;
        width: 100%;
        height: 12px;
        -webkit-appearance: none;
        background: transparent;
        cursor: pointer;
        margin: 0;
      }

      .bubble-mini-slider::-webkit-slider-thumb {
        -webkit-appearance: none;
        width: 14px;
        height: 14px;
        background: #fff;
        border-radius: 50%;
        cursor: pointer;
        box-shadow: 0 1px 4px rgba(0, 0, 0, 0.3);
      }

      .bubble-light-value {
        font-size: 13px;
        color: #888;
        min-width: 40px;
        text-align: right;
      }

      /* =====================
         LIGHTS TAB STYLES
         ===================== */

      .lights-tab {
        display: flex;
        flex-direction: column;
        gap: 24px;
        height: calc(100vh - 140px);
        overflow-y: auto;
      }

      .quick-controls-section {
        background: rgba(40, 40, 40, 0.6);
        backdrop-filter: blur(10px);
        border-radius: 20px;
        border: 1px solid rgba(255, 255, 255, 0.05);
        padding: 24px;
        flex-shrink: 0;
      }

      .quick-controls-title {
        font-size: 18px;
        font-weight: 600;
        margin: 0 0 16px 0;
        color: #f59e0b;
      }

      .quick-controls-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
        gap: 16px;
      }

      .quick-control-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 8px;
        padding: 20px;
        background: rgba(255, 255, 255, 0.05);
        border: 2px solid rgba(255, 255, 255, 0.1);
        border-radius: 16px;
        color: #fff;
        cursor: pointer;
        transition: all 0.3s;
      }

      .quick-control-btn:hover {
        background: rgba(255, 255, 255, 0.1);
        transform: translateY(-2px);
      }

      .quick-control-btn.active {
        background: rgba(245, 158, 11, 0.2);
        border-color: #f59e0b;
      }

      .qc-icon {
        font-size: 36px;
      }

      .qc-name {
        font-size: 16px;
        font-weight: 600;
      }

      .qc-status {
        font-size: 12px;
        color: #888;
      }

      .lights-rooms-list {
        display: flex;
        flex-direction: column;
        gap: 16px;
      }

      .lights-room-section {
        background: rgba(40, 40, 40, 0.6);
        backdrop-filter: blur(10px);
        border-radius: 16px;
        border: 1px solid rgba(255, 255, 255, 0.05);
        overflow: hidden;
      }

      .lights-room-header {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 16px 20px;
        background: rgba(255, 255, 255, 0.03);
        border-bottom: 1px solid rgba(255, 255, 255, 0.05);
      }

      .lights-room-icon {
        font-size: 24px;
      }

      .lights-room-name {
        font-size: 16px;
        font-weight: 600;
        flex: 1;
      }

      .lights-room-actions {
        display: flex;
        gap: 8px;
      }

      .room-light-btn {
        padding: 6px 14px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 8px;
        color: #aaa;
        font-size: 12px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .room-light-btn:hover {
        background: rgba(255, 255, 255, 0.1);
        color: #fff;
      }

      .lights-room-controls {
        padding: 16px 20px;
        display: flex;
        flex-direction: column;
        gap: 12px;
      }

      .light-slider-row {
        display: flex;
        align-items: center;
        gap: 16px;
        padding: 12px;
        background: rgba(255, 255, 255, 0.02);
        border-radius: 12px;
        transition: background 0.2s;
      }

      .light-slider-row.on {
        background: rgba(245, 158, 11, 0.08);
      }

      .light-slider-toggle {
        width: 40px;
        height: 40px;
        border-radius: 50%;
        background: rgba(255, 255, 255, 0.1);
        border: none;
        font-size: 18px;
        cursor: pointer;
        transition: all 0.2s;
        flex-shrink: 0;
      }

      .light-slider-toggle.on {
        background: #f59e0b;
      }

      .light-slider-toggle:hover {
        transform: scale(1.1);
      }

      .light-slider-info {
        flex: 1;
        display: flex;
        flex-direction: column;
        gap: 8px;
        min-width: 0;
      }

      .light-slider-name {
        font-size: 14px;
        font-weight: 500;
      }

      .slider-wrapper {
        width: 100%;
      }

      .brightness-slider {
        width: 100%;
        height: 6px;
        -webkit-appearance: none;
        background: rgba(255, 255, 255, 0.1);
        border-radius: 3px;
        outline: none;
        transition: background 0.2s;
      }

      .brightness-slider.on {
        background: linear-gradient(to right, #f59e0b 0%, rgba(255, 255, 255, 0.1) 100%);
      }

      .brightness-slider::-webkit-slider-thumb {
        -webkit-appearance: none;
        width: 18px;
        height: 18px;
        background: #f59e0b;
        border-radius: 50%;
        cursor: pointer;
        box-shadow: 0 2px 8px rgba(245, 158, 11, 0.4);
        transition: transform 0.2s;
      }

      .brightness-slider::-webkit-slider-thumb:hover {
        transform: scale(1.2);
      }

      .light-slider-value {
        font-size: 14px;
        color: #888;
        min-width: 50px;
        text-align: right;
      }

      /* Modal */
      .modal-overlay {
        position: fixed;
        inset: 0;
        background: rgba(0, 0, 0, 0.85);
        backdrop-filter: blur(8px);
        display: flex;
        align-items: center;
        justify-content: center;
        z-index: 1000;
        padding: 20px;
      }

      .modal {
        position: relative;
        background: #111827;
        border-radius: 20px;
        max-width: 860px;
        width: 100%;
        max-height: 90vh;
        overflow: hidden;
        display: flex;
        flex-direction: column;
        box-shadow: 0 24px 80px rgba(0, 0, 0, 0.7);
        border: 1px solid rgba(255, 255, 255, 0.08);
      }

      /* Hero section with backdrop art */
      .modal-hero {
        position: relative;
        background-size: cover;
        background-position: center top;
        flex-shrink: 0;
      }

      .modal-hero-gradient {
        position: absolute;
        inset: 0;
        background: linear-gradient(
          to bottom,
          rgba(17,24,39,0.55) 0%,
          rgba(17,24,39,0.85) 70%,
          rgba(17,24,39,1) 100%
        );
      }

      .modal-hero-content {
        position: relative;
        display: flex;
        gap: 24px;
        padding: 28px 24px 24px;
        align-items: flex-end;
      }

      .modal-poster {
        flex-shrink: 0;
        width: 160px;
        border-radius: 10px;
        overflow: hidden;
        box-shadow: 0 12px 40px rgba(0,0,0,0.6);
      }

      .modal-poster img {
        width: 100%;
        display: block;
      }

      .modal-hero-info {
        flex: 1;
        min-width: 0;
        padding-bottom: 4px;
      }

      .modal-close {
        position: absolute;
        top: 14px;
        right: 14px;
        background: rgba(0,0,0,0.55);
        border: 1px solid rgba(255,255,255,0.15);
        color: #fff;
        width: 34px;
        height: 34px;
        border-radius: 50%;
        cursor: pointer;
        font-size: 16px;
        z-index: 10;
        transition: background 0.2s;
        display: flex;
        align-items: center;
        justify-content: center;
      }

      .modal-close:hover {
        background: rgba(255, 255, 255, 0.2);
      }

      .modal-title {
        font-size: 26px;
        font-weight: 700;
        margin: 0 0 10px 0;
        line-height: 1.2;
      }

      .modal-meta {
        display: flex;
        gap: 8px;
        flex-wrap: wrap;
        margin-bottom: 10px;
      }

      .meta-chip {
        background: rgba(255,255,255,0.1);
        border: 1px solid rgba(255,255,255,0.15);
        color: rgba(255,255,255,0.8);
        font-size: 12px;
        padding: 3px 9px;
        border-radius: 20px;
      }

      .meta-rating-badge {
        background: rgba(239,68,68,0.2);
        border-color: rgba(239,68,68,0.4);
        color: #fca5a5;
      }

      .meta-star {
        background: rgba(245,158,11,0.2);
        border-color: rgba(245,158,11,0.4);
        color: #fcd34d;
      }

      .modal-genres {
        display: flex;
        gap: 6px;
        flex-wrap: wrap;
        margin-bottom: 10px;
      }

      .genre-tag {
        background: rgba(99,102,241,0.2);
        border: 1px solid rgba(99,102,241,0.4);
        color: #a5b4fc;
        font-size: 11px;
        padding: 2px 8px;
        border-radius: 12px;
        font-weight: 500;
      }

      .modal-progress-row {
        display: flex;
        align-items: center;
        gap: 10px;
        margin-top: 8px;
      }

      .modal-progress-bar {
        flex: 1;
        height: 4px;
        background: rgba(255,255,255,0.15);
        border-radius: 2px;
        overflow: hidden;
      }

      .modal-progress-fill {
        height: 100%;
        background: #f59e0b;
        border-radius: 2px;
      }

      .modal-progress-label {
        font-size: 12px;
        color: #f59e0b;
        white-space: nowrap;
      }

      /* Scrollable body */
      .modal-body {
        overflow-y: auto;
        padding: 0 24px 24px;
        scrollbar-width: thin;
        scrollbar-color: rgba(255,255,255,0.2) transparent;
      }

      .modal-body::-webkit-scrollbar { width: 6px; }
      .modal-body::-webkit-scrollbar-track { background: transparent; }
      .modal-body::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.2); border-radius: 3px; }

      .modal-summary {
        color: #9ca3af;
        font-size: 14px;
        line-height: 1.7;
        margin: 0 0 20px 0;
      }

      /* Credits */
      .modal-credits {
        display: flex;
        flex-direction: column;
        gap: 6px;
        margin-bottom: 20px;
        padding: 14px 16px;
        background: rgba(255,255,255,0.04);
        border-radius: 10px;
        border: 1px solid rgba(255,255,255,0.07);
      }

      .credit-row {
        display: flex;
        gap: 12px;
        font-size: 13px;
      }

      .credit-label {
        color: rgba(255,255,255,0.4);
        min-width: 60px;
        flex-shrink: 0;
        font-weight: 600;
        text-transform: uppercase;
        font-size: 11px;
        letter-spacing: 0.04em;
        padding-top: 1px;
      }

      .credit-value {
        color: rgba(255,255,255,0.85);
        line-height: 1.5;
      }

      /* Continue Watching (TV show modal) */
      .continue-watch-section {
        margin-bottom: 20px;
      }

      .continue-ep-card {
        display: flex;
        gap: 12px;
        align-items: center;
        background: rgba(229, 9, 20, 0.1);
        border: 1px solid rgba(229, 9, 20, 0.25);
        border-radius: 12px;
        padding: 12px;
        margin-bottom: 12px;
      }

      .continue-ep-thumb {
        position: relative;
        width: 96px;
        flex-shrink: 0;
        border-radius: 6px;
        overflow: hidden;
        aspect-ratio: 16 / 9;
        background: rgba(255,255,255,0.05);
      }

      .continue-ep-thumb img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
      }

      .continue-ep-thumb-bar {
        position: absolute;
        bottom: 0;
        left: 0;
        height: 3px;
        background: #e50914;
        border-radius: 0 0 0 6px;
      }

      .continue-ep-details {
        flex: 1;
        min-width: 0;
      }

      .continue-ep-header {
        display: flex;
        align-items: center;
        gap: 8px;
        margin-bottom: 4px;
        flex-wrap: wrap;
      }

      .continue-ep-badge {
        background: #e50914;
        color: white;
        font-size: 10px;
        font-weight: 700;
        padding: 2px 7px;
        border-radius: 5px;
        letter-spacing: 0.5px;
        white-space: nowrap;
        flex-shrink: 0;
      }

      .continue-ep-title {
        font-size: 14px;
        font-weight: 500;
        color: #e0e0e0;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      .continue-ep-time {
        display: block;
        font-size: 12px;
        color: #999;
      }

      /* Seasons */
      .seasons-list {
        display: flex;
        gap: 8px;
        flex-wrap: wrap;
      }

      .season-btn {
        padding: 8px 16px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 8px;
        color: #fff;
        cursor: pointer;
        transition: all 0.2s;
      }

      .season-btn:hover {
        background: rgba(255, 255, 255, 0.1);
      }

      .season-btn.active {
        background: #f59e0b;
        border-color: #f59e0b;
        color: #000;
      }

      .season-progress {
        display: inline-block;
        margin-left: 6px;
        font-size: 10px;
        opacity: 0.7;
      }

      /* Episodes */
      .episodes-list {
        display: flex;
        flex-direction: column;
        gap: 6px;
      }

      .episode-item {
        display: flex;
        align-items: flex-start;
        gap: 12px;
        padding: 10px 12px;
        background: rgba(255, 255, 255, 0.03);
        border-radius: 10px;
        border: 1px solid rgba(255,255,255,0.06);
        transition: background 0.2s;
      }

      .episode-item:hover {
        background: rgba(255, 255, 255, 0.08);
      }

      .episode-item.ep-watched {
        opacity: 0.6;
      }

      .episode-item.ep-inprogress {
        border-color: rgba(245,158,11,0.3);
        background: rgba(245,158,11,0.05);
      }

      /* Episode thumbnail */
      .episode-thumb {
        position: relative;
        flex-shrink: 0;
        width: 96px;
        height: 54px;
        border-radius: 6px;
        overflow: hidden;
        background: rgba(255,255,255,0.06);
      }

      .episode-thumb img {
        width: 100%;
        height: 100%;
        object-fit: cover;
        display: block;
      }

      .ep-thumb-placeholder {
        display: flex;
        align-items: center;
        justify-content: center;
        color: rgba(255,255,255,0.3);
        font-size: 18px;
        background: rgba(255,255,255,0.05);
      }

      .ep-thumb-progress {
        position: absolute;
        bottom: 0;
        left: 0;
        height: 3px;
        background: #f59e0b;
      }

      .ep-watched-badge {
        position: absolute;
        top: 4px;
        right: 4px;
        background: rgba(34,197,94,0.85);
        color: #fff;
        font-size: 10px;
        font-weight: 700;
        width: 18px;
        height: 18px;
        border-radius: 50%;
        display: flex;
        align-items: center;
        justify-content: center;
      }

      .ep-watched-badge-lg {
        font-size: 20px;
        color: rgba(34,197,94,0.7);
      }

      .episode-info {
        flex: 1;
        min-width: 0;
      }

      .episode-top-row {
        display: flex;
        align-items: baseline;
        gap: 8px;
        margin-bottom: 3px;
      }

      .episode-num {
        font-size: 11px;
        color: #f59e0b;
        font-weight: 700;
        flex-shrink: 0;
      }

      .episode-title {
        font-size: 13px;
        font-weight: 500;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }

      .episode-sub {
        display: flex;
        gap: 10px;
        font-size: 11px;
        color: rgba(255,255,255,0.4);
        margin-bottom: 4px;
      }

      .episode-summary {
        font-size: 12px;
        color: rgba(255,255,255,0.45);
        line-height: 1.5;
        display: -webkit-box;
        -webkit-line-clamp: 2;
        -webkit-box-orient: vertical;
        overflow: hidden;
      }

      .episode-play-targets {
        display: flex;
        flex-direction: column;
        gap: 4px;
        flex-shrink: 0;
      }

      .episode-play-btn {
        background: rgba(229, 160, 13, 0.15);
        border: 1px solid rgba(229, 160, 13, 0.3);
        border-radius: 6px;
        color: #fff;
        cursor: pointer;
        font-size: 15px;
        padding: 4px 8px;
        transition: background 0.2s;
      }

      .episode-play-btn:hover {
        background: rgba(229, 160, 13, 0.4);
      }

      /* Modal Targets */
      .modal-targets {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(130px, 1fr));
        gap: 12px;
      }

      .target-btn {
        display: flex;
        flex-direction: column;
        align-items: center;
        gap: 4px;
        padding: 16px 12px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.1);
        border-radius: 12px;
        color: #fff;
        cursor: pointer;
        transition: all 0.2s;
      }

      .target-btn:hover:not(:disabled) {
        background: rgba(245, 158, 11, 0.2);
        border-color: #f59e0b;
        transform: translateY(-2px);
      }

      .target-btn:disabled {
        opacity: 0.4;
        cursor: not-allowed;
      }

      .target-btn.on {
        border-color: #22c55e;
        background: rgba(34, 197, 94, 0.1);
      }

      /* Resume choice toggle */
      .resume-choice {
        display: flex;
        gap: 10px;
        margin-bottom: 16px;
      }

      .resume-choice-btn {
        flex: 1;
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 12px 14px;
        background: rgba(255, 255, 255, 0.05);
        border: 1px solid rgba(255, 255, 255, 0.12);
        border-radius: 12px;
        color: #ccc;
        cursor: pointer;
        transition: all 0.2s;
        text-align: left;
      }

      .resume-choice-btn:hover {
        background: rgba(245, 158, 11, 0.12);
        border-color: rgba(245, 158, 11, 0.4);
        color: #fff;
      }

      .resume-choice-btn.active {
        background: rgba(245, 158, 11, 0.2);
        border-color: #f59e0b;
        color: #fff;
      }

      .resume-choice-icon {
        font-size: 20px;
        flex-shrink: 0;
      }

      .resume-choice-text {
        display: flex;
        flex-direction: column;
        gap: 2px;
      }

      .resume-choice-label {
        font-size: 14px;
        font-weight: 600;
      }

      .resume-choice-sub {
        font-size: 11px;
        opacity: 0.7;
      }

      /* Toast */
      .toast {
        position: fixed;
        bottom: 24px;
        left: 50%;
        transform: translateX(-50%);
        background: rgba(0, 0, 0, 0.9);
        color: #fff;
        padding: 12px 24px;
        border-radius: 12px;
        font-size: 14px;
        box-shadow: 0 4px 20px rgba(0, 0, 0, 0.4);
        z-index: 1001;
        animation: slideUp 0.3s ease;
      }

      @keyframes slideUp {
        from {
          opacity: 0;
          transform: translateX(-50%) translateY(20px);
        }
        to {
          opacity: 1;
          transform: translateX(-50%) translateY(0);
        }
      }

      /* Offline Banner */
      .offline-banner {
        display: flex;
        align-items: center;
        justify-content: center;
        gap: 8px;
        padding: 10px 16px;
        background: linear-gradient(90deg, #dc2626, #b91c1c);
        color: white;
        font-size: 14px;
        font-weight: 500;
      }

      .offline-icon {
        font-size: 16px;
      }

      /* Error State */
      .error-state {
        display: flex;
        align-items: center;
        gap: 12px;
        padding: 16px 20px;
        background: rgba(220, 38, 38, 0.1);
        border: 1px solid rgba(220, 38, 38, 0.3);
        border-radius: 12px;
        color: #fca5a5;
      }

      .error-icon {
        font-size: 20px;
      }

      .error-message {
        flex: 1;
        font-size: 14px;
      }

      .retry-btn {
        display: flex;
        align-items: center;
        gap: 6px;
        padding: 8px 16px;
        background: rgba(255, 255, 255, 0.1);
        border: 1px solid rgba(255, 255, 255, 0.2);
        border-radius: 8px;
        color: white;
        font-size: 13px;
        cursor: pointer;
        transition: all 0.2s;
      }

      .retry-btn:hover {
        background: rgba(245, 158, 11, 0.2);
        border-color: #f59e0b;
      }

      .retry-icon {
        font-size: 14px;
      }

      .refresh-ondeck-btn {
        display: flex;
        align-items: center;
        gap: 14px;
        width: 100%;
        padding: 14px 18px;
        border-radius: 20px;
        background: rgba(40, 40, 40, 0.6);
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-left: 3px solid #f59e0b;
        color: #ccc;
        cursor: pointer;
        transition: all 0.25s ease;
        text-align: left;
        box-shadow: 0 4px 16px rgba(0, 0, 0, 0.3);
      }

      .refresh-ondeck-btn:hover:not(:disabled) {
        background: rgba(50, 50, 50, 0.75);
        border-color: rgba(255, 255, 255, 0.12);
        border-left-color: #f59e0b;
        box-shadow: 0 0 20px rgba(245, 158, 11, 0.2), 0 4px 16px rgba(0, 0, 0, 0.3);
        transform: translateY(-1px);
        color: #fff;
      }

      .refresh-ondeck-btn:active:not(:disabled) {
        transform: translateY(0);
      }

      .refresh-ondeck-btn:disabled {
        cursor: not-allowed;
        opacity: 0.45;
      }

      .refresh-ondeck-icon {
        font-size: 24px;
        color: #f59e0b;
        display: inline-block;
        line-height: 1;
        flex-shrink: 0;
      }

      .refresh-ondeck-text {
        display: flex;
        flex-direction: column;
        gap: 2px;
      }

      .refresh-ondeck-title {
        font-size: 14px;
        font-weight: 600;
        color: #e0e0e0;
        line-height: 1.2;
      }

      .refresh-ondeck-subtitle {
        font-size: 11px;
        color: #888;
        line-height: 1.2;
      }

      .refresh-ondeck-btn.loading .refresh-ondeck-icon {
        animation: spin 1s linear infinite;
      }

      .refresh-ondeck-btn.loading .refresh-ondeck-title {
        color: #f59e0b;
      }

      /* Loading */
      .loading {
        display: flex;
        align-items: center;
        justify-content: center;
        height: 100vh;
        font-size: 18px;
        color: #666;
      }

      .loading-overlay {
        position: fixed;
        inset: 0;
        background: rgba(15, 15, 15, 0.8);
        display: flex;
        align-items: center;
        justify-content: center;
        z-index: 500;
      }

      .spinner {
        width: 40px;
        height: 40px;
        border: 3px solid rgba(255, 255, 255, 0.1);
        border-top-color: #f59e0b;
        border-radius: 50%;
        animation: spin 1s linear infinite;
      }

      @keyframes spin {
        to { transform: rotate(360deg); }
      }

      /* Responsive */
      @media (max-width: 1200px) {
        .home-grid {
          grid-template-columns: 1fr;
          height: auto;
          overflow: visible;
        }

        .home-sidebar-left,
        .home-sidebar-right {
          display: grid;
          grid-template-columns: repeat(2, 1fr);
          gap: 16px;
        }

        .home-center {
          order: -1;
        }

        .rooms-grid {
          grid-template-columns: repeat(2, 1fr);
        }
      }

      /* Medium screens: remote spans full top row, lights + now-playing share bottom row */
      @media (max-width: 1100px) {
        .room-controls-panel.three-panel {
          grid-template-columns: 1fr 1fr;
          grid-template-rows: auto auto;
          overflow-y: auto;
        }

        .panel-center {
          grid-column: 1 / -1;
          grid-row: 1;
        }

        .panel-left {
          grid-column: 1;
          grid-row: 2;
        }

        .panel-right {
          grid-column: 2;
          grid-row: 2;
        }

        .rooms-tab {
          height: auto;
          overflow: visible;
        }
      }

      @media (max-width: 768px) {
        .header {
          flex-direction: column;
          gap: 16px;
          padding: 12px 16px;
        }

        .tabs {
          width: 100%;
          overflow-x: auto;
          justify-content: flex-start;
        }

        .tab {
          padding: 8px 12px;
        }

        .tab-label {
          display: none;
        }

        .main {
          padding: 16px;
        }

        .home-grid {
          grid-template-columns: 1fr;
        }

        .home-sidebar-left,
        .home-sidebar-right {
          grid-template-columns: 1fr;
        }

        .rooms-grid {
          grid-template-columns: repeat(2, 1fr);
        }

        .weather-popup {
          max-width: 95%;
          padding: 16px;
        }

        .forecast-grid {
          grid-template-columns: repeat(3, 1fr);
        }

        .current-temp {
          font-size: 40px;
        }

        .current-icon {
          font-size: 60px;
        }

        .modal-hero-content {
          flex-direction: column;
          align-items: center;
          text-align: center;
        }

        .modal-poster {
          width: 120px;
        }

        .modal-genres { justify-content: center; }
        .modal-meta   { justify-content: center; }

        .media-grid {
          grid-template-columns: repeat(auto-fill, minmax(120px, 1fr));
          gap: 12px;
        }

        .media-header {
          flex-direction: column;
          align-items: stretch;
        }

        .search-container {
          max-width: none;
        }

        /* Horizontal scroll cards - tablet size */
        .horizontal-scroll {
          gap: 12px;
          padding-bottom: 12px;
        }

        .horizontal-scroll .media-card {
          min-width: 130px;
        }

        /* Larger touch targets for room quick actions */
        .room-quick-actions {
          gap: 6px;
          padding: 10px 6px;
        }

        .room-action-btn {
          width: 40px;
          height: 40px;
          font-size: 16px;
        }

        /* Time remaining badge */
        .time-remaining {
          font-size: 11px;
          padding: 4px 8px;
        }

        /* Error state responsive */
        .error-state {
          flex-wrap: wrap;
        }

        .room-selector {
          width: 100%;
        }

        .room-select {
          flex: 1;
        }

        /* Rooms Tab Mobile */
        .room-select-btn {
          min-width: 100px;
          padding: 12px 16px;
        }

        .room-select-icon {
          font-size: 24px;
        }

        /* 3-Panel Layout Mobile - single column, reset explicit placement */
        .room-controls-panel.three-panel {
          grid-template-columns: 1fr;
          grid-template-rows: auto auto auto;
          overflow-y: auto;
        }

        .panel-center,
        .panel-left,
        .panel-right {
          grid-column: 1;
          grid-row: auto;
        }

        .panel {
          padding: 16px;
        }

        .panel-tiles-grid {
          grid-template-columns: repeat(4, 1fr);
        }

        .panel-tile {
          padding: 12px;
        }

        .panel-tile-icon {
          font-size: 22px;
        }

        .panel-tile-name {
          font-size: 11px;
        }

        .firemote-layout {
          flex-direction: column;
          align-items: center;
        }

        .firemote-dpad-wrap {
          margin-top: 16px;
        }

        .firemote-dpad {
          width: 120px;
          height: 120px;
        }

        .firemote-dpad-center {
          width: 40px;
          height: 40px;
        }

        /* Legacy styles */
        .room-controls-grid {
          grid-template-columns: 1fr;
        }

        .remote-container {
          padding: 16px;
        }

        .dpad-container {
          width: 160px;
          height: 160px;
        }

        .app-launcher-grid {
          grid-template-columns: repeat(2, 1fr);
        }

        .app-btn {
          padding: 12px 8px;
        }

        .app-icon {
          width: 36px;
          height: 36px;
          font-size: 24px;
        }

        /* Bubble Lights Mobile */
        .bubble-stat-card {
          flex-wrap: wrap;
        }

        .bubble-stat-value {
          font-size: 24px;
        }

        .bubble-scenes-grid {
          grid-template-columns: repeat(2, 1fr);
        }

        .bubble-scene-card {
          padding: 16px 12px;
        }

        .scene-icon {
          font-size: 28px;
        }

        .bubble-rooms-grid {
          grid-template-columns: 1fr;
        }

        .bubble-room-icon-wrap {
          width: 44px;
          height: 44px;
        }

        .bubble-room-icon {
          font-size: 22px;
        }

        .bubble-room-name {
          font-size: 16px;
        }

        .room-select-name {
          font-size: 12px;
        }

        .room-controls-header {
          flex-direction: column;
          text-align: center;
        }

        .room-controls-icon {
          font-size: 36px;
        }

        .room-controls-title {
          font-size: 22px;
        }

        .media-controls-grid {
          grid-template-columns: 1fr;
        }

        .quick-launch-grid {
          grid-template-columns: repeat(4, 1fr);
        }

        /* Lights Tab Mobile */
        .quick-controls-grid {
          grid-template-columns: repeat(3, 1fr);
        }

        .qc-icon {
          font-size: 28px;
        }

        .qc-name {
          font-size: 12px;
        }

        .light-slider-row {
          flex-wrap: wrap;
        }

        .light-slider-info {
          flex-basis: calc(100% - 60px);
        }

        .light-slider-value {
          margin-left: auto;
        }
      }

      @media (max-width: 480px) {
        .rooms-grid {
          grid-template-columns: 1fr;
        }

        .forecast-grid {
          grid-template-columns: repeat(2, 1fr);
        }

        .time-display {
          font-size: 36px;
        }

        /* Full screen modal on phone */
        .modal-overlay {
          padding: 0;
        }

        .modal {
          width: 100%;
          height: 100%;
          max-width: 100%;
          max-height: 100%;
          border-radius: 0;
        }

        .modal-close {
          top: 12px;
          right: 12px;
          width: 36px;
          height: 36px;
        }

        /* Smaller poster cards */
        .media-card {
          min-width: 110px;
        }

        .media-title {
          font-size: 12px;
        }

        .media-year {
          font-size: 10px;
        }

        /* Room quick actions - larger touch targets */
        .room-quick-actions {
          gap: 4px;
          padding: 10px 4px;
        }

        .room-action-btn {
          width: 38px;
          height: 38px;
          font-size: 15px;
        }

        /* Time remaining badge */
        .time-remaining {
          font-size: 9px;
          padding: 2px 5px;
          bottom: 6px;
          right: 4px;
        }

        /* Section titles */
        .section-title {
          font-size: 16px;
          margin-bottom: 12px;
        }

        /* Error state compact */
        .error-state {
          flex-direction: column;
          text-align: center;
          padding: 12px;
          gap: 8px;
        }

        .retry-btn {
          width: 100%;
          justify-content: center;
        }

        /* Offline banner compact */
        .offline-banner {
          font-size: 12px;
          padding: 8px 12px;
        }

        /* Now Playing compact */
        .now-playing-card {
          padding: 12px;
        }

        /* Panel tiles - 3 columns */
        .panel-tiles-grid {
          grid-template-columns: repeat(3, 1fr);
        }

        /* Media grid - 2 columns */
        .media-grid {
          grid-template-columns: repeat(2, 1fr);
          gap: 8px;
        }

        /* Horizontal scroll spacing */
        .horizontal-scroll {
          gap: 10px;
          padding-bottom: 8px;
        }
      }

      /* Touch device enhancements */
      @media (hover: none) and (pointer: coarse) {
        /* Always show room quick actions on touch devices */
        .room-quick-actions {
          opacity: 1;
          transform: translateY(0);
        }

        .time-remaining {
          opacity: 0;
        }

        /* Larger touch targets */
        .room-action-btn {
          width: 42px;
          height: 42px;
        }

        .tab {
          min-height: 44px;
        }

        .modal-close {
          width: 44px;
          height: 44px;
        }

        /* Better scrolling */
        .horizontal-scroll {
          -webkit-overflow-scrolling: touch;
          scroll-snap-type: x proximity;
        }

        .media-card {
          scroll-snap-align: start;
        }
      }
    `;
  }
}

customElements.define("titan-media-panel", TitanMediaPanel);
