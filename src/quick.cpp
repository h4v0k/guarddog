// Quick Scan: one press, ~30 s sweep of Bluetooth Classic, BLE and Wi-Fi, then a summary:
// verdict, alerts (skimmers, Flock, body cams, trackers, hacker gear, rogue Wi-Fi) and device mix.
//
// Gas-pump skimmers are mostly Bluetooth Classic serial modules (HC-05/HC-06/RN-42). NimBLE is
// BLE-only and releases the Classic controller memory when it starts, so Quick Scan drives the
// controller itself over raw HCI (VHCI) in dual mode. If another app already started NimBLE this
// boot, Quick Scan reboots straight back into itself. Receive/inquiry only: it never pairs or
// connects (the only Classic traffic it sends is the standard inquiry and remote-name query that
// every phone sends when you open its Bluetooth settings).
#include "common.h"
#include "esp_bt.h"
#include <algorithm>

RTC_NOINIT_ATTR static uint32_t rtcQuick;
static const uint32_t QUICK_MAGIC = 0x51C4B007u;

bool quick_boot_pending() {
  bool p = rtcQuick == QUICK_MAGIC;
  rtcQuick = 0;
  return p;
}

namespace {

// ================= results =================
struct CDev {  // Bluetooth Classic
  uint8_t raw[6];  // HCI order (little-endian)
  uint8_t a[6];    // display order
  uint32_t cod;
  int8_t rssi;
  uint8_t psrm;
  uint16_t clk;
  char name[32];
};
struct LDev {  // BLE
  uint8_t a[6];  // display order
  bool pub;
  int8_t rssi;
  char name[24];
  uint16_t mfg;
  bool hasMfg;
  uint8_t type, conf;
  const char* label;
};
struct ApRec {
  uint8_t bssid[6];
  uint32_t hash;
  bool priv;
};
struct Alert {
  uint8_t type, conf;
  char src;  // 'C' classic, 'B' BLE, 'W' Wi-Fi
  char label[20];
  char id[18];
  char name[33];
  int8_t rssi;
};

const int MAX_C = 40, MAX_L = 96, MAX_AP = 100, MAX_CL = 128, MAX_A = 32;
CDev* cdev = nullptr;
LDev* ldev = nullptr;
ApRec* aps = nullptr;
uint32_t* clients = nullptr;
Alert* alerts = nullptr;
volatile int cN = 0, lN = 0;
int apN = 0, clN = 0, aN = 0, openN = 0, hiddenN = 0;
uint32_t deauthN = 0;
bool btOk = false;

portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;

void addAlert(uint8_t t, uint8_t c, char src, const char* label, const char* id, const char* name, int8_t rssi) {
  if (t == DT_NONE || !type_enabled(t)) return;
  for (int i = 0; i < aN; i++)
    if (!strcmp(alerts[i].id, id) && alerts[i].src == src) {
      if (c > alerts[i].conf) {
        alerts[i].type = t;
        alerts[i].conf = c;
        strlcpy(alerts[i].label, label, sizeof alerts[i].label);
      }
      if (rssi > alerts[i].rssi) alerts[i].rssi = rssi;
      if (name && name[0]) strlcpy(alerts[i].name, name, sizeof alerts[i].name);
      return;
    }
  if (aN >= MAX_A) return;
  Alert& a = alerts[aN++];
  memset(&a, 0, sizeof a);
  a.type = t;
  a.conf = c;
  a.src = src;
  a.rssi = rssi;
  strlcpy(a.label, label, sizeof a.label);
  strlcpy(a.id, id, sizeof a.id);
  if (name) strlcpy(a.name, name, sizeof a.name);
}

// ================= raw HCI =================
volatile bool cmdDone = false, inqDone = false, nameDone = false;
volatile uint16_t cmdOp = 0;
volatile uint8_t cmdStatus = 0;

static const uint8_t FLOCK_GATT_LE[16] = {0x6f, 0x2e, 0x17, 0xdf, 0x14, 0x18, 0xe5, 0x9f,
                                          0xa8, 0x46, 0x95, 0x32, 0x38, 0xbb, 0xcc, 0xe8};

void rev6(const uint8_t* in, uint8_t* out) {
  for (int i = 0; i < 6; i++) out[i] = in[5 - i];
}

CDev* findC(const uint8_t* raw) {
  for (int i = 0; i < cN; i++)
    if (!memcmp(cdev[i].raw, raw, 6)) return &cdev[i];
  return nullptr;
}

void addC(const uint8_t* raw, uint8_t psrm, const uint8_t* cod, const uint8_t* clk, int8_t rssi, const uint8_t* eir,
          int eirLen) {
  portENTER_CRITICAL(&mux);
  CDev* c = findC(raw);
  if (!c && cN < MAX_C) {
    c = &cdev[cN];
    memset(c, 0, sizeof(CDev));
    memcpy(c->raw, raw, 6);
    rev6(raw, c->a);
    c->rssi = -127;
    cN = cN + 1;
  }
  if (c) {
    c->psrm = psrm;
    c->cod = cod[0] | (cod[1] << 8) | ((uint32_t)cod[2] << 16);
    c->clk = clk[0] | (clk[1] << 8);
    if (rssi != -127) c->rssi = rssi;
    for (int i = 0; eir && i + 1 < eirLen;) {
      int l = eir[i];
      if (!l || i + 1 + l > eirLen) break;
      uint8_t t = eir[i + 1];
      if ((t == 0x08 || t == 0x09) && (t == 0x09 || !c->name[0])) {
        int n = min(l - 1, (int)sizeof(c->name) - 1);
        memcpy(c->name, eir + i + 2, n);
        c->name[n] = 0;
      }
      i += 1 + l;
    }
  }
  portEXIT_CRITICAL(&mux);
}

void onLeReport(const uint8_t* p, int pl) {
  // p[0]=subevent 0x02, p[1]=num reports. The ESP32 controller sends one report per event.
  if (pl < 12 || p[1] != 1) return;
  uint8_t addrType = p[3];
  const uint8_t* raw = p + 4;
  int dl = p[10];
  if (11 + dl + 1 > pl) return;
  const uint8_t* d = p + 11;
  int8_t rssi = (int8_t)p[11 + dl];

  LDev n;
  memset(&n, 0, sizeof n);
  rev6(raw, n.a);
  n.pub = addrType == 0;
  n.rssi = rssi;
  n.label = "";
  SigHit h;
  RidInfo rid;
  memset(&rid, 0, sizeof rid);
  for (int i = 0; i + 1 < dl;) {
    int l = d[i];
    if (!l || i + 1 + l > dl) break;
    uint8_t t = d[i + 1];
    const uint8_t* v = d + i + 2;
    int vl = l - 1;
    if (t == 0x08 || t == 0x09) {
      int k = min(vl, (int)sizeof(n.name) - 1);
      memcpy(n.name, v, k);
      n.name[k] = 0;
      h = better(h, sig_ble_name(n.name));
    } else if (t == 0xFF && vl >= 2) {
      n.hasMfg = true;
      n.mfg = v[0] | (v[1] << 8);
      h = better(h, sig_mfg(n.mfg, v, vl));
    } else if (t == 0x02 || t == 0x03) {
      for (int j = 0; j + 1 < vl; j += 2) h = better(h, sig_uuid16(v[j] | (v[j + 1] << 8)));
    } else if ((t == 0x06 || t == 0x07) && vl >= 16) {
      for (int j = 0; j + 15 < vl; j += 16)
        if (!memcmp(v + j, FLOCK_GATT_LE, 16)) h = better(h, SigHit(DT_FLOCK, CF_HIGH, "Flock GATT"));
    } else if (t == 0x16 && vl >= 2) {
      uint16_t u = v[0] | (v[1] << 8);
      if (u == 0xFFFA && vl >= 4 + 25 && v[2] == 0x0D) {
        if (rid_decode(v + 4, vl - 4, rid)) h = better(h, SigHit(DT_DRONE, CF_HIGH, "Remote ID"));
      } else {
        h = better(h, sig_uuid16(u));
      }
    }
    i += 1 + l;
  }
  if (n.pub) h = better(h, sig_oui(n.a));
  n.type = h.type;
  n.conf = h.conf;
  n.label = h.label;

  portENTER_CRITICAL(&mux);
  int idx = -1;
  for (int i = 0; i < lN; i++)
    if (!memcmp(ldev[i].a, n.a, 6)) {
      idx = i;
      break;
    }
  if (idx < 0 && lN < MAX_L) {
    idx = lN;
    ldev[idx] = n;
    lN = lN + 1;
  } else if (idx >= 0) {
    LDev& o = ldev[idx];
    if (n.rssi > o.rssi) o.rssi = n.rssi;
    if (n.name[0]) strlcpy(o.name, n.name, sizeof o.name);
    if (n.hasMfg) o.hasMfg = true, o.mfg = n.mfg;
    if (n.conf > o.conf) o.type = n.type, o.conf = n.conf, o.label = n.label;
  }
  portEXIT_CRITICAL(&mux);
}

int onRecv(uint8_t* d, uint16_t len) {
  if (len < 3 || d[0] != 0x04) return 0;  // HCI event packets only
  uint8_t ev = d[1];
  int pl = d[2];
  if (pl + 3 > len) pl = len - 3;
  const uint8_t* p = d + 3;
  switch (ev) {
    case 0x0E:  // Command Complete
      if (pl >= 4) cmdOp = p[1] | (p[2] << 8), cmdStatus = p[3], cmdDone = true;
      break;
    case 0x0F:  // Command Status
      if (pl >= 4) cmdStatus = p[0], cmdOp = p[2] | (p[3] << 8), cmdDone = true;
      break;
    case 0x01:  // Inquiry Complete
      inqDone = true;
      break;
    case 0x02: {  // Inquiry Result (arrays grouped by field)
      int n = pl ? p[0] : 0;
      if (pl < 1 + 14 * n) break;
      for (int i = 0; i < n; i++)
        addC(p + 1 + 6 * i, p[1 + 6 * n + i], p + 1 + 9 * n + 3 * i, p + 1 + 12 * n + 2 * i, -127, nullptr, 0);
      break;
    }
    case 0x22: {  // Inquiry Result with RSSI
      int n = pl ? p[0] : 0;
      if (pl < 1 + 14 * n) break;
      for (int i = 0; i < n; i++)
        addC(p + 1 + 6 * i, p[1 + 6 * n + i], p + 1 + 8 * n + 3 * i, p + 1 + 11 * n + 2 * i,
             (int8_t)p[1 + 13 * n + i], nullptr, 0);
      break;
    }
    case 0x2F:  // Extended Inquiry Result (always one response)
      if (pl >= 15) addC(p + 1, p[7], p + 9, p + 12, (int8_t)p[14], p + 15, pl - 15);
      break;
    case 0x07:  // Remote Name Request Complete
      if (pl >= 7) {
        portENTER_CRITICAL(&mux);
        CDev* c = findC(p + 1);
        if (c && p[0] == 0 && pl > 7) {
          int k = 0;
          while (k < (int)sizeof(c->name) - 1 && 7 + k < pl && p[7 + k]) {
            c->name[k] = p[7 + k];
            k++;
          }
          c->name[k] = 0;
        }
        portEXIT_CRITICAL(&mux);
        nameDone = true;
      }
      break;
    case 0x3E:  // LE Meta
      if (pl >= 2 && p[0] == 0x02) onLeReport(p, pl);
      break;
  }
  return 0;
}

void onAvail() {}

bool hciCmd(uint16_t op, const uint8_t* prm = nullptr, uint8_t plen = 0, uint32_t waitMs = 1000) {
  uint8_t buf[4 + 32];
  buf[0] = 0x01;
  buf[1] = op & 0xFF;
  buf[2] = op >> 8;
  buf[3] = plen;
  if (plen) memcpy(buf + 4, prm, plen);
  uint32_t t0 = millis();
  while (!esp_vhci_host_check_send_available()) {
    if (millis() - t0 > 200) return false;
    delay(1);
  }
  cmdDone = false;
  esp_vhci_host_send_packet(buf, 4 + plen);
  t0 = millis();
  while (millis() - t0 < waitMs) {
    if (cmdDone && cmdOp == op) return cmdStatus == 0;
    delay(2);
  }
  return false;
}

bool btUp() {
  if (esp_bt_controller_get_status() == ESP_BT_CONTROLLER_STATUS_IDLE) {
    esp_bt_controller_config_t cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
    Serial.printf("[gd] bt cfg mode=%d\n", cfg.mode);
    if (!(cfg.mode & ESP_BT_MODE_CLASSIC_BT)) return false;
    esp_err_t e = esp_bt_controller_init(&cfg);
    Serial.printf("[gd] bt init -> %d\n", e);
    if (e != ESP_OK) return false;
    e = esp_bt_controller_enable((esp_bt_mode_t)cfg.mode);
    Serial.printf("[gd] bt enable -> %d\n", e);
    if (e != ESP_OK) {
      esp_bt_controller_deinit();
      return false;
    }
  } else if (esp_bt_controller_get_status() != ESP_BT_CONTROLLER_STATUS_ENABLED) {
    return false;
  }
  static esp_vhci_host_callback_t cb = {onAvail, onRecv};
  esp_vhci_host_register_callback(&cb);
  bool rst = hciCmd(0x0C03);
  Serial.printf("[gd] hci reset -> %d\n", rst);
  if (!rst) return false;  // Reset
  // event mask: spec default + Inquiry Result w/ RSSI (33) + Extended Inquiry Result (54) + LE Meta (61)
  uint64_t m = 0x00001FFFFFFFFFFFull | (1ull << 33) | (1ull << 54) | (1ull << 61);
  uint8_t em[8];
  for (int i = 0; i < 8; i++) em[i] = (m >> (8 * i)) & 0xFF;
  hciCmd(0x0C01, em, 8);
  uint8_t mode = 0x02;  // inquiry results with RSSI or EIR
  hciCmd(0x0C45, &mode, 1);
  uint8_t pto[2] = {0x80, 0x0C};  // page timeout 3200 slots = 2 s (for name requests)
  hciCmd(0x0C18, pto, 2);
  return true;
}

void btDown() {
  esp_bt_controller_disable();
  esp_bt_controller_deinit();
}

// ================= classification =================
const char* majorName(uint32_t cod) {
  switch ((cod >> 8) & 0x1F) {
    case 1: return "Computers";
    case 2: return "Phones";
    case 4: return "Audio/car";
    case 5: return "Peripherals";
    case 7: return "Wearables";
    default: return "Other";
  }
}

bool skimmerName(const char* n) {
  static const char* P[] = {"HC-0", "HC0", "HC-", "RNBT-", "linvor", "BT04", "JDY-", "SPP-", "BT05", "Serial Adaptor"};
  for (auto p : P)
    if (!strncasecmp(n, p, strlen(p))) return true;
  return false;
}

SigHit classifyC(const CDev& c) {
  SigHit h;
  uint8_t major = (c.cod >> 8) & 0x1F;
  bool generic = c.cod == 0 || major == 0x1F || major == 0;
  if (c.name[0] && skimmerName(c.name)) return {DT_SKIMMER, CF_HIGH, "Serial module name"};
  h = better(h, sig_oui(c.a));
  bool hc05Oui = c.a[0] == 0x98 && c.a[1] == 0xD3;
  bool yearAddr = c.a[0] == 0x20 && c.a[1] >= 0x10 && c.a[1] <= 0x26;  // HC-06 "2016:xx" style
  if (hc05Oui && h.type != DT_SKIMMER) h = better(h, SigHit(DT_SKIMMER, CF_LOW, "HC-05 OUI"));
  if (yearAddr && h.type != DT_SKIMMER) h = better(h, SigHit(DT_SKIMMER, CF_LOW, "HC-06 style addr"));
  if (h.type == DT_SKIMMER && h.conf < CF_MED && (generic || !c.name[0])) h.conf = CF_MED;
  if (h.type == DT_NONE && generic && !c.name[0]) h = SigHit(DT_SKIMMER, CF_LOW, "Unknown BT serial?");
  return h;
}

uint32_t fnv(const char* s) {
  uint32_t h = 2166136261u;
  while (*s) h = (h ^ (uint8_t)*s++) * 16777619u;
  return h;
}

// ---- Wi-Fi ----
bool wantW(const FrameInfo& f) {
  if (f.ridLen) return true;
  return f.type == 0 && (f.sub == 8 || f.sub == 5 || f.sub == 4);
}

void ingestW(const FrameInfo& f) {
  char id[18];
  fmt_mac(f.a2, id);
  SigHit h = sig_oui(f.a2);
  if (f.ssidLen > 0) h = better(h, sig_ssid(f.ssid));
  if (sig_is_pwnagotchi(f.a2)) h = better(h, SigHit(DT_HACKER, CF_HIGH, "Pwnagotchi"));
  if (f.ridLen) h = better(h, SigHit(DT_DRONE, CF_HIGH, "Remote ID"));
  if (h.type) addAlert(h.type, h.conf, 'W', h.label, id, f.ssidLen > 0 ? f.ssid : "", f.rssi);

  if (f.sub == 4) {  // probe request: a client
    uint32_t k = fnv(id);
    for (int i = 0; i < clN; i++)
      if (clients[i] == k) return;
    if (clN < MAX_CL) clients[clN++] = k;
    return;
  }
  if (f.sub != 8) return;  // beacons for the AP list
  for (int i = 0; i < apN; i++)
    if (!memcmp(aps[i].bssid, f.a3, 6)) return;
  if (apN >= MAX_AP) return;
  ApRec& a = aps[apN++];
  memcpy(a.bssid, f.a3, 6);
  a.priv = f.priv;
  a.hash = f.ssidLen > 0 ? fnv(f.ssid) : 0;
  if (!f.priv) openN++;
  if (f.ssidLen <= 0) hiddenN++;
  // evil twin: same SSID beaconing both open and secured from different BSSIDs
  if (a.hash)
    for (int i = 0; i < apN - 1; i++)
      if (aps[i].hash == a.hash && aps[i].priv != a.priv) {
        addAlert(DT_HACKER, CF_MED, 'W', "Evil twin?", id, f.ssid, f.rssi);
        break;
      }
}

// ================= UI =================
enum Phase { PH_WIFI, PH_CLASSIC, PH_NAMES, PH_BLE, PH_DONE };
const char* PH_NAME[] = {"Wi-Fi", "Bluetooth Classic", "Asking names", "Bluetooth LE", "Done"};

bool drawProgress(Phase ph, float frac, const char* note) {
  body.fillScreen(col::bg);
  body.setTextDatum(top_center);
  body.setFont(&fonts::FreeSansBold12pt7b);
  body.setTextColor(col::text);
  body.drawString(PH_NAME[ph], SCR_W / 2, 18);
  int w = SCR_W - 60;
  float total = ((int)ph + frac) / 4.0f;
  body.fillRoundRect(30, 58, w, 16, 6, col::line);
  body.fillRoundRect(30, 58, max(8, (int)(w * total)), 16, 6, col::accent);
  ui_smallfont();
  body.setTextColor(col::dim);
  body.drawString(note, SCR_W / 2, 90);
  char v[48];
  snprintf(v, sizeof v, "Classic %d   BLE %d   APs %d", (int)cN, (int)lN, apN);
  body.setTextColor(col::text);
  body.drawString(v, SCR_W / 2, 124);
  if (aN) {
    snprintf(v, sizeof v, "%d flagged so far", aN);
    body.setTextColor(col::warn);
    body.drawString(v, SCR_W / 2, 152);
  }
  ui_push();
  return ui_tick() == K_BACK;
}

struct Row {
  uint8_t kind;  // 0 verdict, 1 alert, 2 section, 3 stat
  int idx;
  char k[28];
  int v;
};
Row rows[MAX_A + 32];
int rowN = 0;

void addStat(const char* k, int v, bool section) {
  if (!section && v == 0) return;
  Row& r = rows[rowN++];
  r.kind = section ? 2 : 3;
  r.idx = -1;
  strlcpy(r.k, k, sizeof r.k);
  r.v = v;
}

int verdictLevel(int& skim, int& serious, int& low) {
  skim = serious = low = 0;
  for (int i = 0; i < aN; i++) {
    if (alerts[i].conf >= CF_MED) {
      serious++;
      if (alerts[i].type == DT_SKIMMER) skim++;
    } else {
      low++;
    }
  }
  return skim ? 2 : (serious ? 1 : 0);
}

void buildRows() {
  rowN = 0;
  memset(&rows[0], 0, sizeof(Row));
  rows[0].idx = -1;
  rowN = 1;
  std::sort(alerts, alerts + aN, [](const Alert& a, const Alert& b) {
    if ((a.type == DT_SKIMMER) != (b.type == DT_SKIMMER)) return a.type == DT_SKIMMER;
    if (a.conf != b.conf) return a.conf > b.conf;
    return a.rssi > b.rssi;
  });
  for (int i = 0; i < aN; i++) {
    Row& r = rows[rowN++];
    r.kind = 1;
    r.idx = i;
  }
  int maj[6] = {0};  // Computers, Phones, Audio/car, Peripherals, Wearables, Other
  for (int i = 0; i < cN; i++) {
    const char* m = majorName(cdev[i].cod);
    static const char* M[] = {"Computers", "Phones", "Audio/car", "Peripherals", "Wearables", "Other"};
    for (int j = 0; j < 6; j++)
      if (!strcmp(m, M[j])) maj[j]++;
  }
  if (btOk) {
    addStat("Bluetooth Classic", cN, true);
    addStat("  Phones", maj[1], false);
    addStat("  Audio / car", maj[2], false);
    addStat("  Computers", maj[0], false);
    addStat("  Wearables", maj[4], false);
    addStat("  Peripherals", maj[3], false);
    addStat("  Other", maj[5], false);
  }
  int apple = 0, sam = 0, goog = 0, ms = 0, other = 0;
  for (int i = 0; i < lN; i++) {
    if (!ldev[i].hasMfg) other++;
    else if (ldev[i].mfg == 0x004C) apple++;
    else if (ldev[i].mfg == 0x0075) sam++;
    else if (ldev[i].mfg == 0x00E0) goog++;
    else if (ldev[i].mfg == 0x0006) ms++;
    else other++;
  }
  if (btOk) {
    addStat("Bluetooth LE", lN, true);
    addStat("  Apple", apple, false);
    addStat("  Samsung", sam, false);
    addStat("  Google", goog, false);
    addStat("  Microsoft", ms, false);
    addStat("  Other / anon", other, false);
  }
  addStat("Wi-Fi", apN + clN, true);
  addStat("  Access points", apN, false);
  addStat("  Open APs", openN, false);
  addStat("  Hidden APs", hiddenN, false);
  addStat("  Phones probing", clN, false);
  addStat("  Deauth frames", (int)deauthN, false);
}

const char* confName(uint8_t c) { return c == CF_HIGH ? "High" : (c == CF_MED ? "Med" : "Low"); }

void drawSummary(int sel, int& top) {
  int skim, serious, low;
  int lvl = verdictLevel(skim, serious, low);
  ui_list(rowN, sel, top, [&](int i, int y, int h, bool s) {
    const Row& r = rows[i];
    int cy = y + h / 2;
    body.setTextDatum(middle_left);
    if (r.kind == 0) {
      uint32_t c = lvl == 2 ? col::bad : (lvl == 1 ? col::warn : col::good);
      char v[32];
      if (lvl == 2) snprintf(v, sizeof v, "SKIMMER? (%d)", skim);
      else if (lvl == 1) snprintf(v, sizeof v, "%d ALERT%s", serious, serious == 1 ? "" : "S");
      else strlcpy(v, low ? "CLEAN-ish" : "LOOKS CLEAN", sizeof v);
      body.setFont(&fonts::FreeSansBold12pt7b);
      body.setTextColor(c);
      body.drawString(v, 16, cy);
      if (!btOk) {
        ui_smallfont();
        body.setTextDatum(middle_right);
        body.setTextColor(col::dim);
        body.drawString("no BT", SCR_W - 14, cy);
      }
    } else if (r.kind == 1) {
      const Alert& a = alerts[r.idx];
      body.setFont(&fonts::Font2);
      const char* n = det_name(a.type);
      int w = body.textWidth(n) + 10;
      bool hot = a.conf >= CF_MED;
      body.fillRoundRect(14, cy - 9, w, 18, 4, hot ? det_color(a.type) : col::line);
      body.setTextDatum(middle_center);
      body.setTextColor(hot ? col::bg : col::dim);
      body.drawString(n, 14 + w / 2, cy);
      ui_rowfont();
      body.setTextDatum(middle_left);
      body.setTextColor(hot ? col::text : col::dim);
      draw_fit(a.name[0] ? a.name : a.label, 22 + w, cy, SCR_W - 22 - w - 54);
      char rs[8];
      snprintf(rs, sizeof rs, "%d", a.rssi);
      ui_smallfont();
      body.setTextDatum(middle_right);
      body.setTextColor(rssi_color(a.rssi));
      body.drawString(rs, SCR_W - 12, cy);
    } else {
      if (r.kind == 2) ui_rowfont();
      else ui_smallfont();
      body.setTextColor(r.kind == 2 ? col::info : col::text);
      body.drawString(r.k, 14, cy);
      char v[8];
      snprintf(v, sizeof v, "%d", r.v);
      body.setTextDatum(middle_right);
      body.drawString(v, SCR_W - 14, cy);
    }
  });
  ui_push();
}

void drawAlert(const Alert& a) {
  body.fillScreen(col::bg);
  ui_smallfont();
  int y = 6;
  char v[48];
  auto kv = [&](const char* k, const char* val, uint32_t c) {
    body.setTextDatum(top_left);
    body.setTextColor(col::dim);
    body.drawString(k, 10, y);
    body.setTextColor(c);
    draw_fit(val, 100, y, SCR_W - 110);
    y += 23;
  };
  snprintf(v, sizeof v, "%s (%s)", det_name(a.type), confName(a.conf));
  kv("Type", v, det_color(a.type));
  kv("Match", a.label, col::text);
  kv("Name", a.name[0] ? a.name : "-", col::text);
  kv("Address", a.id, col::text);
  kv("Radio", a.src == 'C' ? "Bluetooth Classic" : (a.src == 'B' ? "Bluetooth LE" : "Wi-Fi"), col::text);
  snprintf(v, sizeof v, "%d dBm", a.rssi);
  kv("Signal", v, rssi_color(a.rssi));
  draw_meter(200, y - 18, 100, 10, a.rssi);
  if (a.type == DT_SKIMMER) {
    body.setTextColor(col::warn);
    body.setTextDatum(top_left);
    draw_fit("Walk pump to pump: strongest = closest", 10, y + 4, SCR_W - 20);
  }
  ui_push();
}

bool runScan() {
  cN = lN = 0;
  apN = clN = aN = openN = hiddenN = 0;
  deauthN = 0;
  ui_header("Quick Scan", col::bad);
  ui_footer("", "hold: stop", "");
  leds_base(0x301000);

  // ---- Wi-Fi (passive, channel hopping) ----
  sniff_start(1, wantW);
  sniff_hop(true, 200);
  uint32_t t0 = millis();
  FrameInfo f;
  while (millis() - t0 < 9000) {
    while (sniff_pop(f)) ingestW(f);
    if (drawProgress(PH_WIFI, (millis() - t0) / 9000.0f, "Flock, Axon, rogue APs")) {
      sniff_stop();
      return false;
    }
    delay(100);
  }
  while (sniff_pop(f)) ingestW(f);
  deauthN = gStats.deauth + gStats.disassoc;
  Serial.printf("[gd] quick: wifi pkts=%u beacons=%u aps=%d\n", (unsigned)gStats.pkts, (unsigned)gStats.beacons, apN);
  sniff_stop();
  WiFi.mode(WIFI_OFF);  // free the Wi-Fi stack before starting Bluetooth
  if (deauthN >= 20) addAlert(DT_HACKER, CF_MED, 'W', "Deauth flood", "broadcast", "", 0);


  // ---- Bluetooth Classic + BLE over raw HCI ----
  Serial.printf("[gd] quick: bt status %d\n", (int)esp_bt_controller_get_status());
  btOk = btUp();
  Serial.printf("[gd] quick: btOk=%d\n", btOk);
  if (!btOk && esp_bt_controller_get_status() != ESP_BT_CONTROLLER_STATUS_IDLE) btDown();
  if (btOk) {
    inqDone = false;
    uint8_t inq[5] = {0x33, 0x8B, 0x9E, 0x08, 0x00};  // GIAC, 10.24 s, unlimited responses
    hciCmd(0x0401, inq, 5);
    uint32_t t0 = millis();
    while (!inqDone && millis() - t0 < 12000) {
      if (drawProgress(PH_CLASSIC, (millis() - t0) / 10240.0f, "Looking for skimmer modules")) {
        hciCmd(0x0402);
        btDown();
        return false;
      }
      delay(150);
    }
    // ask names only where it matters: unnamed devices that aren't obviously phones/computers/audio
    int todo[8], tn = 0;
    for (int i = 0; i < cN && tn < 8; i++) {
      uint8_t major = (cdev[i].cod >> 8) & 0x1F;
      if (!cdev[i].name[0] && major != 1 && major != 2 && major != 4) todo[tn++] = i;
    }
    for (int k = 0; k < tn; k++) {
      CDev& c = cdev[todo[k]];
      uint8_t prm[10];
      memcpy(prm, c.raw, 6);
      prm[6] = c.psrm;
      prm[7] = 0;
      uint16_t clk = c.clk | 0x8000;
      prm[8] = clk & 0xFF;
      prm[9] = clk >> 8;
      char note[32];
      snprintf(note, sizeof note, "Device %d of %d", k + 1, tn);
      if (drawProgress(PH_NAMES, (float)k / tn, note)) {
        btDown();
        return false;
      }
      nameDone = false;
      if (!hciCmd(0x0419, prm, 10)) continue;
      uint32_t t1 = millis();
      while (!nameDone && millis() - t1 < 3000) delay(20);
    }
    Serial.printf("[gd] quick: classic devices=%d\n", (int)cN);
    for (int i = 0; i < cN; i++) {
      SigHit h = classifyC(cdev[i]);
      char id[18];
      fmt_mac(cdev[i].a, id);
      addAlert(h.type, h.conf, 'C', h.label, id, cdev[i].name, cdev[i].rssi);
    }

    uint8_t sp[7] = {0x01, 0x60, 0x00, 0x30, 0x00, 0x00, 0x00};  // active, 60 ms / 30 ms, public, accept all
    hciCmd(0x200B, sp, 7);
    uint8_t se[2] = {0x01, 0x00};
    hciCmd(0x200C, se, 2);
    t0 = millis();
    while (millis() - t0 < 8000) {
      if (drawProgress(PH_BLE, (millis() - t0) / 8000.0f, "Trackers, Flock, Axon, gear")) {
        btDown();
        return false;
      }
      delay(150);
    }
    se[0] = 0;
    hciCmd(0x200C, se, 2);
    btDown();
    Serial.printf("[gd] quick: ble=%d heap=%u\n", (int)lN, ESP.getFreeHeap());
    for (int i = 0; i < lN; i++) {
      const LDev& d = ldev[i];
      if (!d.type) continue;
      char id[18];
      fmt_mac(d.a, id);
      addAlert(d.type, d.conf, 'B', d.label, id, d.name, d.rssi);
    }
  }

  // ---- log + signal ----
  int skim, serious, low;
  int lvl = verdictLevel(skim, serious, low);
  char line[96];
  snprintf(line, sizeof line, "%lu,classic=%d,ble=%d,aps=%d,clients=%d,alerts=%d,skimmers=%d",
           (unsigned long)(millis() / 1000), (int)cN, (int)lN, apN, clN, serious, skim);
  sd_append("/guarddog/quick.csv", line);
  for (int i = 0; i < aN; i++) {
    const Alert& a = alerts[i];
    snprintf(line, sizeof line, "  %c,%s,%s,%s,%s,%d,%s", a.src, det_name(a.type), confName(a.conf), a.label, a.id,
             a.rssi, a.name);
    sd_append("/guarddog/quick.csv", line);
  }
  if (lvl == 2) {
    leds_base(0x400000);
    leds_flash(0xFF0010, 2000);
    for (int i = 0; i < 3; i++) beep(880, 140), delay(60);
  } else if (lvl == 1) {
    leds_base(0x402000);
    beep(1200, 90);
    delay(60);
    beep(1200, 90);
  } else {
    leds_base(0x003010);
    beep(1800, 60);
    delay(40);
    beep(2400, 80);
  }
  return true;
}

}  // namespace

void app_quick() {
  if (ble_used()) {  // NimBLE released the Classic controller this boot: come back fresh
    ui_toast("Restarting for BT scan", col::info);
    rtcQuick = QUICK_MAGIC;
    ESP.restart();
  }
  if (!cdev) {
    cdev = (CDev*)calloc(MAX_C, sizeof(CDev));
    ldev = (LDev*)calloc(MAX_L, sizeof(LDev));
    aps = (ApRec*)calloc(MAX_AP, sizeof(ApRec));
    clients = (uint32_t*)calloc(MAX_CL, sizeof(uint32_t));
    alerts = (Alert*)calloc(MAX_A, sizeof(Alert));
    if (!cdev || !ldev || !aps || !clients || !alerts) {
      ui_toast("Out of memory", col::bad);
      return;
    }
  }
  auto release = [] {
    free(cdev), free(ldev), free(aps), free(clients), free(alerts);
    cdev = nullptr, ldev = nullptr, aps = nullptr, clients = nullptr, alerts = nullptr;
  };
  if (!runScan()) {
    leds_off();
    release();
    return;
  }
  buildRows();
  int sel = 0, top = 0;
  bool detail = false;
  ui_header("Quick Scan", col::bad);
  ui_footer("^", "Rescan", "v");
  drawSummary(sel, top);
  while (true) {
    Key k = ui_tick();
    if (k == K_NONE) {
      delay(10);
      continue;
    }
    if (k == K_BACK) {
      if (detail) detail = false;
      else break;
    } else if (k == K_OK) {
      if (detail) {
        detail = false;
      } else if (rows[sel].kind == 1) {
        detail = true;
      } else if (rows[sel].kind == 0) {
        if (!runScan()) break;
        buildRows();
        sel = top = 0;
        ui_header("Quick Scan", col::bad);
      }
    } else if (!detail && k == K_UP && sel > 0) {
      sel--;
    } else if (!detail && k == K_DOWN && sel + 1 < rowN) {
      sel++;
    }
    if (detail) {
      ui_footer("", "Back", "");
      drawAlert(alerts[rows[sel].idx]);
    } else {
      ui_footer("^", rows[sel].kind == 1 ? "Details" : (rows[sel].kind == 0 ? "Rescan" : ""), "v");
      drawSummary(sel, top);
    }
  }
  leds_off();
  release();
}
