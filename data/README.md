# 📁 Data Directory

This directory contains dataset files for the IoT Anomaly Detection System.

> **⚠️ IMPORTANT:** Due to large file sizes, this directory is ignored by Git. All data files must be downloaded and generated locally.

---

# 📊 Dataset Requirements

The system requires the **CICIoT2023** dataset for training and evaluation.

## Dataset Statistics

| Property      | Value      |
| ------------- | ---------- |
| **Name**      | CICIoT2023 |
| **Samples**   | ~7 million |
| **Features**  | 5 (x1..x5) |
| **File Size** | ~2-3 GB    |
| **Format**    | CSV        |

---

# 📥 Download Instructions

## Option 1: Official Source (Recommended)

1. Visit the official CICIoT2023 website:

[https://www.unb.ca/cic/datasets/iotdataset-2023.html](https://www.unb.ca/cic/datasets/iotdataset-2023.html)

2. Download the **MERGED_CSV** files.

3. Extract files to:

```bash
data/CICIoT2023/MERGED_CSV/
```

---

## Option 2: Alternative Download

```bash
wget https://www.unb.ca/cic/datasets/iotdataset-2023.zip

unzip iotdataset-2023.zip -d data/CICIoT2023/
```

---

# 🔧 Dataset Processing

After downloading the raw dataset, run the training script to process and generate the final dataset:

```bash
python src/train_hybrid_system.py
```

The script will:

* Load all CSV files from `data/CICIoT2023/MERGED_CSV/`
* Balance the dataset
* Extract network traffic features
* Normalize the data
* Generate the final processed dataset

Output file:

```bash
data/ciciot2023_features_final.csv
```

---

# 📁 Directory Structure

After successful processing, the project structure should look like this:

```text
data/
├── README.md
├── CICIoT2023/
│   └── MERGED_CSV/
│       ├── Merged01.csv
│       ├── Merged02.csv
│       ├── Merged03.csv
│       └── ...
└── ciciot2023_features_final.csv
```

---

# 📊 Processed Dataset Format

## File

```text
ciciot2023_features_final.csv
```

## Columns

| Column          | Description                      | Type  |
| --------------- | -------------------------------- | ----- |
| x1_packet_count | Number of packets in time window | float |
| x2_data_volume  | Total transferred bytes          | float |
| x3_mean_iat     | Mean packet inter-arrival time   | float |
| x4_conn_count   | Number of unique connections     | float |
| x5_session_dur  | Network session duration         | float |
| label           | 0 = Normal, 1 = Attack           | int   |

---

# 📄 Sample Data

```csv
x1_packet_count,x2_data_volume,x3_mean_iat,x4_conn_count,x5_session_dur,label
0.523,0.891,1.234,0.456,0.789,0
1.234,2.567,0.089,1.234,0.456,1
```

---

# 🧪 Using a Smaller Dataset Subset

For quick testing and debugging, limit the number of processed rows:

```python
MAX_ROWS = 100000
```

Add this parameter inside:

```bash
src/train_hybrid_system.py
```

---

# 📈 Dataset Statistics Example

```python
import pandas as pd

df = pd.read_csv('data/ciciot2023_features_final.csv')

print(f"Total samples: {len(df)}")
print(f"Normal: {len(df[df['label']==0])}")
print(f"Attack: {len(df[df['label']==1])}")
print(f"Features: {df.columns.tolist()}")
```

Expected output:

```text
Total samples: 6,950,935
Normal: 158,326
Attack: 6,792,609
Features:
[
 'x1_packet_count',
 'x2_data_volume',
 'x3_mean_iat',
 'x4_conn_count',
 'x5_session_dur',
 'label'
]
```

---

# 🔄 Retraining with Custom Traffic Data

To retrain the IDS system using your own traffic:

1. Collect normal traffic using Zeek/Bro
2. Convert traffic into feature vectors
3. Append features to the dataset
4. Run retraining

```bash
python src/retrain_autoencoder.py
```

---

# ⚠️ Troubleshooting

## Problem:

```text
No such file or directory:
'data/ciciot2023_features_final.csv'
```

### Solution

Run the training script first:

```bash
python src/train_hybrid_system.py
```

---

## Problem:

```text
MemoryError when loading dataset
```

### Solution

Use chunk processing:

```python
chunk_size = 100000

for chunk in pd.read_csv(
    'data/CICIoT2023/MERGED_CSV/*.csv',
    chunksize=chunk_size
):
    # process chunk
```

---

## Problem:

```text
Permission denied
```

### Solution

```bash
mkdir -p data
chmod 755 data
```

---

# 📝 Notes

* The dataset is not included in the Git repository because of size limitations.
* Processed datasets are generated locally.
* You can safely delete generated CSV files and rebuild them at any time.
* Keeping the processed dataset improves startup and training performance.

---

# 🔗 References

* [https://www.unb.ca/cic/datasets/iotdataset-2023.html](https://www.unb.ca/cic/datasets/iotdataset-2023.html)
* [https://www.unb.ca/cic/research/applications.html#CICFlowMeter](https://www.unb.ca/cic/research/applications.html#CICFlowMeter)
* [https://zeek.org/](https://zeek.org/)

---

# 📧 Contact

For dataset access issues, please refer to the official CICIoT2023 documentation or contact the dataset maintainers.
