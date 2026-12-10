#include <WiFi.h>
#include "esp_wifi.h"
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>

// ---------- Settings ----------
#define SDA_PIN       8
#define SCL_PIN       9
#define CHANNEL       1      // router fixed to 2.4 GHz channel 1
#define WINDOW_MS     1000   // 1-second capture window
#define MAX_MACS      64
#define DEAUTH_ALERT  10     // placeholder rule, ML model replaces this later

Adafruit_SSD1306 oled(128, 64, &Wire, -1);
portMUX_TYPE mux = portMUX_INITIALIZER_UNLOCKED;

// Window counters shared with the sniffer callback
volatile uint32_t cTotal, cMgmt, cCtrl, cData, cDeauth, cProbe, cBytes;
volatile int32_t  rssiSum;
volatile uint8_t  macCount;
uint8_t macs[MAX_MACS][6];

// ---------- Sniffer callback ----------
void sniffer(void *buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t *p = (wifi_promiscuous_pkt_t *)buf;
  const uint8_t *f = p->payload;
  uint16_t len = p->rx_ctrl.sig_len;
  if (len < 10) return;

  uint8_t ftype = (f[0] >> 2) & 0x03;   // 0 = mgmt, 1 = ctrl, 2 = data
  uint8_t sub   = (f[0] >> 4) & 0x0F;

  portENTER_CRITICAL(&mux);
  cTotal++;
  cBytes += len;
  rssiSum += p->rx_ctrl.rssi;

  if (ftype == 0) {
    cMgmt++;
    if (sub == 12) cDeauth++;   // deauthentication
    if (sub == 4)  cProbe++;    // probe request
  } else if (ftype == 1) {
    cCtrl++;
  } else if (ftype == 2) {
    cData++;
  }

  // Unique transmitter MACs (address 2); control frames may lack it
  if (len >= 16 && ftype != 1) {
    const uint8_t *src = f + 10;
    bool seen = false;
    for (uint8_t i = 0; i < macCount; i++) {
      if (memcmp(macs[i], src, 6) == 0) { seen = true; break; }
    }
    if (!seen && macCount < MAX_MACS) {
      memcpy(macs[macCount], src, 6);
      macCount++;
    }
  }
  portEXIT_CRITICAL(&mux);
}

// ---------- Setup ----------
void setup() {
  Serial.begin(115200);
  delay(500);

  Wire.begin(SDA_PIN, SCL_PIN);
  if (!oled.begin(SSD1306_SWITCHCAPVCC, 0x3C)) {
    Serial.println("OLED not found (try address 0x3D)");
  }
  oled.clearDisplay();
  oled.setTextColor(SSD1306_WHITE);
  oled.setTextSize(1);
  oled.setCursor(0, 0);
  oled.println("Traffic Anomaly");
  oled.println("Channel 1 sniffer");
  oled.println("Starting...");
  oled.display();

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);

  esp_wifi_set_promiscuous(false);
  esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE);

  wifi_promiscuous_filter_t filt = { .filter_mask = WIFI_PROMIS_FILTER_MASK_ALL };
  esp_wifi_set_promiscuous_filter(&filt);
  esp_wifi_set_promiscuous_rx_cb(&sniffer);
  esp_wifi_set_promiscuous(true);

  Serial.println("ts_ms,total,mgmt,ctrl,data,deauth,probe,uniq_mac,rssi_avg,bytes");
}

// ---------- Main loop ----------
void loop() {
  static uint32_t last = 0;
  if (millis() - last < WINDOW_MS) return;
  last = millis();

  // Snapshot and reset counters
  uint32_t total, mgmt, ctrl, data, deauth, probe, bytes;
  int32_t rs;
  uint8_t uniq;

  portENTER_CRITICAL(&mux);
  total = cTotal;  mgmt = cMgmt;   ctrl = cCtrl;   data = cData;
  deauth = cDeauth; probe = cProbe; bytes = cBytes;
  rs = rssiSum;    uniq = macCount;
  cTotal = cMgmt = cCtrl = cData = cDeauth = cProbe = cBytes = 0;
  rssiSum = 0;
  macCount = 0;
  portEXIT_CRITICAL(&mux);

  int rssiAvg = total ? (int)(rs / (int32_t)total) : 0;

  // Serial CSV line for the Python logger
  Serial.printf("%lu,%lu,%lu,%lu,%lu,%lu,%lu,%u,%d,%lu\n",
                millis(), total, mgmt, ctrl, data, deauth, probe, uniq, rssiAvg, bytes);

  // OLED display
  bool alert = (deauth >= DEAUTH_ALERT);
  oled.clearDisplay();
  oled.setCursor(0, 0);
  oled.printf("CH%d  Pkts/s: %lu\n", CHANNEL, total);
  oled.printf("Mgmt:%lu Data:%lu\n", mgmt, data);
  oled.printf("Deauth:%lu Probe:%lu\n", deauth, probe);
  oled.printf("MACs:%u RSSI:%d\n", uniq, rssiAvg);
  oled.printf("Bytes: %lu\n", bytes);
  oled.setCursor(0, 56);
  oled.print(alert ? "!! ANOMALY !!" : "Status: normal");
  oled.display();
}
