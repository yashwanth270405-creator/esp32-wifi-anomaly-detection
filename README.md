# ESP32-S3 Wi-Fi Traffic Anomaly Detection

A cheap, passive Wi-Fi monitor built on an ESP32-S3. It listens to 802.11 traffic on 2.4 GHz channel 1, counts frames once a second, and sends the counts to a laptop. A Python logger saves each capture as evidence, with a SHA-256 hash and a chain-of-custody record. A training script then compares an Isolation Forest and a Random Forest at spotting deauthentication and flooding tests.

Built for the Mobile Network Forensics internal assessment, MSc Digital Forensics and Information Security, Jain University.

## What's in here

```
firmware/firmware.ino       ESP32-S3 sniffer + SSD1306 OLED display
logger.py                   Reads the serial stream, writes evidence/ and the custody log
logger1.py                  Same logging as a web dashboard on localhost:8000
analysis/train_model.py     Cleans captures, trains and evaluates both models
analysis/*.png, *.csv       Output from the training run
evidence/                   The four captures and chain_of_custody.csv
docs/wiring_diagram.png     OLED wiring diagram
```

## Hardware

- ESP32-S3 development board
- SSD1306 128x64 OLED on I2C (SDA = GPIO 8, SCL = GPIO 9, address 0x3C)
- A test router locked to 2.4 GHz channel 1

### Wiring

![ESP32-S3 to SSD1306 OLED wiring](docs/wiring_diagram.png)

| OLED pin | ESP32-S3 pin |
|---|---|
| VCC | 3V3 |
| GND | GND |
| SCL | GPIO 9 |
| SDA | GPIO 8 |

## How to run

1. Open `firmware/firmware.ino` in the Arduino IDE (ESP32 board package, plus Adafruit GFX and Adafruit SSD1306 libraries) and flash it.
2. Close the Arduino Serial Monitor, then from the repo root:
   ```
   pip install -r requirements.txt
   python logger.py COM7
   ```
   Enter a label (`normal`, `deauthtest`, `floodtest`, ...) and your name. Press Ctrl+C to stop. The capture goes into `evidence/` and its hash into `evidence/chain_of_custody.csv`.
   **Or use the web dashboard** instead of the command line:
   ```
   python logger1.py
   ```
   Open http://localhost:8000 in a browser, pick the COM port, enter a label and your name, and click **Start capture**. It shows live packet and deauth charts, flags windows at 10 or more deauth frames per second, and saves, hashes and logs each capture exactly like `logger.py`. The **Verify all hashes** button re-checks every file against the custody log. Keep `logger1.py` next to `logger.py`, because it reuses that file's functions. It only listens on 127.0.0.1, so other machines on your network can't start captures.

3. Train and evaluate:
   ```
   python analysis/train_model.py
   ```
   This writes `cleaned_dataset.csv`, the two plots and `model.joblib` into `analysis/`.

## Each window's features

`total, mgmt, ctrl, data, deauth, probe, uniq_mac, rssi_avg, bytes`, counted per one-second window. Only counts are stored: no frame contents and no MAC addresses.

## Results (first three captures, 168 test windows)

| Model | Recall (anomaly) | False positive rate |
|---|---|---|
| Isolation Forest | 0.25 | 0.000 |
| Random Forest | 0.87 | 0.429 |

The Random Forest caught 61 of 62 flood windows but only 36 of 50 deauth windows, and it flagged 43% of normal windows too. The deauth test produced very few deauth frames at the sensor, so most of what the model learned was traffic volume.

## Checking the evidence

```
sha256sum evidence/capture_*.csv
```

Compare the output with the `sha256` column in `evidence/chain_of_custody.csv`. `.gitattributes` stops git from changing line endings in these files, so the hashes still match after cloning.

## Ethics

Only run deauthentication or flood tests against a network you own or have written permission to test. Disrupting someone else's network is illegal in most countries.
