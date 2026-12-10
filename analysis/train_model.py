import glob
import os
import sys
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# ---------- Paths (independent of where you run the script from) ----------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(SCRIPT_DIR)
EVIDENCE_DIR = os.path.join(PROJECT_DIR, "evidence")
OUT_DIR = SCRIPT_DIR

WARMUP_ROWS = 3          # drop first windows of each capture
TRAIN_FRACTION = 0.7     # time-ordered split inside each file
MIN_ROWS = 60            # warn if a capture is shorter than this
ALL_FEATURES = ["total", "mgmt", "ctrl", "data", "deauth", "probe",
                "uniq_mac", "rssi_avg", "bytes"]

print(f"Project folder : {PROJECT_DIR}")
print(f"Evidence folder: {EVIDENCE_DIR}")

# ---------- Step 6: load, clean, label ----------
files = sorted(glob.glob(os.path.join(EVIDENCE_DIR, "capture_*.csv")))
if not files:
    sys.exit(f"\nNo capture_*.csv files found in:\n  {EVIDENCE_DIR}\n"
             "Move your capture files into that folder and run again.")

train_parts, test_parts = [], []
print("\nCapture files found:")
for path in files:
    df = pd.read_csv(path)
    name = os.path.basename(path)
    raw_rows = len(df)
    df = df.iloc[WARMUP_ROWS:].dropna()
    if df.empty:
        print(f"  {name}: only {raw_rows} rows, skipped")
        continue
    df["is_anomaly"] = (df["label"] != "normal").astype(int)
    df["source_file"] = name
    cut = int(len(df) * TRAIN_FRACTION)
    train_parts.append(df.iloc[:cut])
    test_parts.append(df.iloc[cut:])
    warn = "   <-- too short, record longer" if raw_rows < MIN_ROWS else ""
    print(f"  {name}: {raw_rows} rows, label={df['label'].iloc[0]}{warn}")

train = pd.concat(train_parts, ignore_index=True)
test = pd.concat(test_parts, ignore_index=True)

print("\nTrain windows per label:\n", train["label"].value_counts().to_string())
print("Test windows per label:\n", test["label"].value_counts().to_string())

if train["is_anomaly"].nunique() < 2:
    sys.exit("\nNeed both 'normal' and anomalous captures (e.g. flood_test) "
             f"inside:\n  {EVIDENCE_DIR}\nLabels found: {sorted(train['label'].unique())}")
if test["is_anomaly"].nunique() < 2:
    print("\nWARNING: test set has only one class. Record longer captures "
          "so metrics are meaningful.")

# Drop features that never change (e.g. ctrl always 0)
FEATURES = [c for c in ALL_FEATURES if train[c].std() > 0]
dropped = sorted(set(ALL_FEATURES) - set(FEATURES))
if dropped:
    print(f"Dropped constant features: {dropped}")

pd.concat([train, test]).to_csv(os.path.join(OUT_DIR, "cleaned_dataset.csv"), index=False)
print("\nFeature means per label:\n", train.groupby("label")[FEATURES].mean().round(1).to_string())

# ---------- Step 7: models ----------
scaler = StandardScaler()
X_train = scaler.fit_transform(train[FEATURES])
X_test = scaler.transform(test[FEATURES])
y_test = test["is_anomaly"]
names = ["normal", "anomaly"]

# Model A: Isolation Forest, trained on normal windows only
normal_train = X_train[train["is_anomaly"].values == 0]
iso = IsolationForest(n_estimators=200, contamination=0.05, random_state=42)
iso.fit(normal_train)
iso_pred = (iso.predict(X_test) == -1).astype(int)

# Model B: Random Forest, supervised
rf = RandomForestClassifier(n_estimators=200, class_weight="balanced", random_state=42)
rf.fit(X_train, train["is_anomaly"])
rf_pred = rf.predict(X_test)

for title, pred in [("Isolation Forest (unsupervised)", iso_pred),
                    ("Random Forest (supervised)", rf_pred)]:
    print(f"\n===== {title} =====")
    print(confusion_matrix(y_test, pred, labels=[0, 1]))
    print(classification_report(y_test, pred, labels=[0, 1],
                                target_names=names, zero_division=0))
    tn = ((y_test == 0) & (pred == 0)).sum()
    fp = ((y_test == 0) & (pred == 1)).sum()
    print(f"False positive rate: {fp / (fp + tn) if (fp + tn) else 0:.3f}")

# ---------- Plots for the report ----------
importances = pd.Series(rf.feature_importances_, index=FEATURES).sort_values()
importances.plot(kind="barh", title="Random Forest feature importance")
plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, "feature_importance.png"), dpi=150)
plt.close()

plt.figure(figsize=(10, 4))
plt.plot(test["total"].values, label="packets/s")
flag = rf_pred == 1
plt.scatter(test.index[flag], test["total"].values[flag],
            color="red", s=12, label="flagged anomaly")
plt.title("Test windows with flagged anomalies (Random Forest)")
plt.xlabel("window")
plt.ylabel("packets/s")
plt.legend()
plt.tight_layout()
plt.savefig(os.path.join(OUT_DIR, "anomaly_timeline.png"), dpi=150)
plt.close()

# ---------- Save models for live detection ----------
joblib.dump({"scaler": scaler, "iso": iso, "rf": rf, "features": FEATURES},
            os.path.join(OUT_DIR, "model.joblib"))
print("\nSaved in analysis/: cleaned_dataset.csv, feature_importance.png, "
      "anomaly_timeline.png, model.joblib")