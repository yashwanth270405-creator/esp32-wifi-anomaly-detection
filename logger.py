import serial
import csv
import hashlib
import os
import re
import sys
from datetime import datetime

# ---------- Settings ----------
PORT = sys.argv[1] if len(sys.argv) > 1 else "COM7"
BAUD = 115200
EVIDENCE_DIR = "evidence"
LOG_FILE = os.path.join(EVIDENCE_DIR, "chain_of_custody.csv")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def parse(line):
    """Return the 10 fields if the line is a clean numeric row, else None."""
    parts = line.split(",")
    if len(parts) != 10:
        return None
    try:
        for p in parts:
            float(p)
    except ValueError:
        return None  # header line, noise or a cut-off line
    return parts


def main():
    label = input("Scenario label (e.g. normal, deauth_test, flood_test): ").strip() or "unlabelled"
    label = re.sub(r"[^\w-]", "_", label)  # safe for filenames, stays inside evidence/
    operator = input("Operator name: ").strip() or "unknown"

    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    start = datetime.now().astimezone()
    fname = f"capture_{label}_{start.strftime('%Y%m%d_%H%M%S')}.csv"
    fpath = os.path.join(EVIDENCE_DIR, fname)

    try:
        ser = serial.Serial(PORT, BAUD, timeout=2)
    except serial.SerialException as e:
        sys.exit(f"Could not open {PORT}: {e}\nClose Arduino Serial Monitor and check the port.")

    print(f"Using {PORT}. Saving to {fpath}")
    print("Press Ctrl+C to stop.\n")

    rows = 0
    with open(fpath, "x", newline="") as f:  # "x": never overwrite existing evidence
        w = csv.writer(f)
        w.writerow(["laptop_time", "label", "ts_ms", "total", "mgmt", "ctrl", "data",
                    "deauth", "probe", "uniq_mac", "rssi_avg", "bytes"])
        try:
            while True:
                line = ser.readline().decode(errors="ignore").strip()
                parts = parse(line)
                if parts is None:
                    continue
                w.writerow([datetime.now().astimezone().isoformat(timespec="milliseconds"), label] + parts)
                f.flush()
                rows += 1
                print(line)
        except (KeyboardInterrupt, serial.SerialException) as e:
            # A dropped cable still ends here, so the file always gets hashed and logged
            print(f"\nStopped: {e!r}")

    ser.close()
    end = datetime.now().astimezone()

    # Hash the finished file and record it in the chain-of-custody log
    digest = sha256_of(fpath)
    new_log = not os.path.exists(LOG_FILE)
    with open(LOG_FILE, "a", newline="") as f:
        w = csv.writer(f)
        if new_log:
            w.writerow(["file", "label", "operator", "start_time", "end_time", "rows", "sha256"])
        w.writerow([fname, label, operator,
                    start.isoformat(timespec="seconds"),
                    end.isoformat(timespec="seconds"),
                    rows, digest])

    print(f"Saved {rows} rows to {fpath}")
    print(f"SHA-256: {digest}")


# Quick self-check of the line parser
assert parse("1200,40,30,5,5,0,3,7,-61.5,2048") is not None
assert parse("1,2,x,4,5,6,7,8,9,10") is None
assert parse("ts_ms,total,mgmt,ctrl,data,deauth,probe,uniq_mac,rssi_avg,bytes") is None
assert parse("") is None

if __name__ == "__main__":
    main()