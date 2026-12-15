# Phase 2.1 Controlled ML Generalization Experiments Report

**Scope:** Isolated evaluation using **`KDDTrain+.txt` only** (`KDDTest+` untouched, `ml/schema.py`, `ml/train.py`, `ml/artifacts/`, `backend/`, `simulator/`, `dashboard/`, and `PROJECT_SPEC.md` unchanged).  
**Reproducibility:** `RANDOM_STATE = 42` across all splits, estimators, and internal `StratifiedKFold(n_splits=3, shuffle=True, random_state=42)` calibration folds.  
**Data source:** [experiment_metrics.json](./experiment_metrics.json)

---

## 1. Validation Tracks & Class Coverage

| Track | Train Total | Val Total | Train Class Counts (`Normal / DoS / Probe / R2L / U2R`) | Val Class Counts (`Normal / DoS / Probe / R2L / U2R`) | Held-Out Attack Subtypes |
|---|---:|---:|---|---|---|
| `iid_stratified` | 113,375 | 12,598 | `60,608 / 41,334 / 10,490 / 896 / 47` | `6,735 / 4,593 / 1,166 / 99 / 5` | None (90/10 IID stratified split) |
| `subtype_option_a` | 115,592 | 10,381 | `60,608 / 43,878 / 10,163 / 904 / 39` | `6,735 / 2,049 / 1,493 / 91 / 13` | `back, teardrop, pod, nmap, guess_passwd, warezmaster, imap, multihop, rootkit, perl` |
| `subtype_option_b` | 114,793 | 11,180 | `60,608 / 43,878 / 10,163 / 105 / 39` | `6,735 / 2,049 / 1,493 / 890 / 13` | `back, teardrop, pod, nmap, warezclient, rootkit, perl` |

- **Class Coverage Check:** All 5 classes (`Normal`, `DoS`, `Probe`, `R2L`, `U2R`) are present in both train and validation splits across all 3 tracks (`missing_in_train = []`, `missing_in_val = []`).
- **Validation Limitations:**
  - `Normal` contains only one raw label (`normal`), so Normal validation remains an IID 90/10 split and does not test shifted normal traffic.
  - `U2R` has only `52` total rows in `KDDTrain+` (`39` train / `13` val in Option A & B; `5` val in IID), giving high variance on `U2R` recall and precision.
  - `R2L` is `89.4%` `warezclient` (`890 / 995`), so Option A keeps `904` R2L train rows (`warezclient`-dominated) while Option B reduces R2L train support to `105` rows (`warezclient` held out).

---

## 2. Model Comparison Across Tracks

### Track 1: `iid_stratified` (90/10 Stratified Split)

| Model | 5-Class Acc | Bin Prec | Bin Rec | Bin F1 | FPR | Normal FP >=0.95 | Brier (MC) | Brier (Bin) | LogLoss (MC) | LogLoss (Bin) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline RF | **0.9994** | 0.9993 | **0.9993** | **0.9993** | 0.0006 | 0 | 0.001625 | 0.000815 | 0.005327 | 0.004842 |
| Regularized RF (`d=20, l=5`) | 0.9965 | 0.9934 | **0.9993** | 0.9963 | 0.0058 | 0 | 0.012543 | 0.006935 | 0.039386 | 0.034841 |
| ExtraTrees | 0.9989 | **0.9995** | 0.9981 | 0.9988 | **0.0004** | 0 | 0.001972 | 0.000979 | 0.006840 | 0.006505 |
| Calibrated RF (`sigmoid, cv=3`) | 0.9992 | 0.9993 | 0.9990 | 0.9991 | 0.0006 | 0 | **0.001076** | **0.000535** | **0.002888** | **0.002263** |

### Track 2: `subtype_option_a` (Primary Subtype Generalization)

| Model | 5-Class Acc | Bin Prec | Bin Rec | Bin F1 | FPR | Normal FP >=0.95 | Brier (MC) | Brier (Bin) | LogLoss (MC) | LogLoss (Bin) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline RF | 0.7509 | 0.9984 | 0.3513 | 0.5198 | 0.0003 | 0 | 0.391228 | 0.149660 | 3.696813 | 0.550750 |
| Regularized RF (`d=20, l=5`) | 0.7471 | 0.9760 | 0.4007 | 0.5682 | 0.0053 | 0 | **0.364517** | **0.128576** | **0.883811** | **0.377174** |
| ExtraTrees | **0.7532** | **0.9995** | **0.5395** | **0.7007** | **0.0001** | 0 | 0.402500 | 0.134379 | 4.726604 | 1.324530 |
| Calibrated RF (`sigmoid, cv=3`) | 0.7501 | 0.9967 | 0.4114 | 0.5824 | 0.0007 | 0 | 0.464749 | 0.188768 | 1.944697 | 1.129793 |

### Track 3: `subtype_option_b` (Severe R2L Distribution-Shift Stress Test)

| Model | 5-Class Acc | Bin Prec | Bin Rec | Bin F1 | FPR | Normal FP >=0.95 | Brier (MC) | Brier (Bin) | LogLoss (MC) | LogLoss (Bin) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline RF | 0.6970 | **1.0000** | 0.3336 | 0.5003 | **0.0000** | 0 | 0.498268 | 0.203805 | 4.370270 | 1.184517 |
| Regularized RF (`d=20, l=5`) | 0.6987 | 0.9862 | 0.3865 | 0.5554 | 0.0036 | 0 | **0.414942** | **0.146565** | **1.324007** | **0.414570** |
| ExtraTrees | **0.6992** | **1.0000** | **0.4427** | **0.6138** | **0.0000** | 0 | 0.510997 | 0.190377 | 5.513239 | 2.710345 |
| Calibrated RF (`sigmoid, cv=3`) | 0.6970 | **1.0000** | 0.3219 | 0.4871 | **0.0000** | 0 | 0.568798 | 0.254082 | 2.331770 | 1.611552 |

---

## 3. Key Findings & Conclusions

1. **IID validation masks subtype generalization failure:** All four models score `99.65%–99.94%` 5-class accuracy on `iid_stratified`, yet drop to `74.71%–75.32%` on `subtype_option_a` and `69.70%–69.92%` on `subtype_option_b`—closely mirroring the real `KDDTest+` drop (`74.57%`) without touching `KDDTest+`.
2. **Best binary attack detector under shift — `ExtraTreesClassifier`:** ExtraTrees achieves the highest binary recall and F1 on both `subtype_option_a` (`0.5395` recall / `0.7007` F1, `0.0001` FPR) and `subtype_option_b` (`0.4427` recall / `0.6138` F1, `0.0000` FPR), primarily by detecting `880–886` unseen `DoS` rows as `Probe` rather than missing them as `Normal`. However, its probability calibration is poor (`LogLossMC = 4.73 / 5.51`) and it scores `0%` recall on held-out `R2L` and `U2R`.
3. **Best probability quality & rare-class recall — `Regularized RF (max_depth=20, min_samples_leaf=5)`:** Regularized RF wins both **Multi-Class & Binary Brier Score** and **Multi-Class & Binary Log Loss** on **both** subtype-shift tracks (`LogLossMC`: `0.8838` vs `3.6968` Baseline RF on Option A; `1.3240` vs `4.3703` on Option B), keeps wrong-prediction median confidence substantially lower (`0.6353` vs `0.6933` Baseline and `0.9887` Calibrated RF on Option A), and is the **only** model to achieve non-zero recall on held-out `R2L` (`2.20%` Option A; `2.58%` Option B) and `U2R` (`7.69%` on both). Its trade-off is a modest FPR increase (`0.0036–0.0058`), though `0` Normal FPs reached the `0.95` auto-block threshold.
4. **Sigmoid calibration (`CalibratedClassifierCV, cv=3`) improves IID calibration but hurts OOD confidence reliability:** Because Platt/sigmoid scaling fits on internal IID folds where Baseline RF is ~99.9% accurate, it learns an aggressive slope that pushes misclassified unseen-subtype predictions to `0.989–0.999` median confidence (`BrierMC` worsens from `0.3912 → 0.4647` on Option A and `0.4983 → 0.5688` on Option B).
