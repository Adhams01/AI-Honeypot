"""Training pipeline — everything Member 3 owns, runnable end-to-end.

  python -m ml.train --logs data/logs/sessions.jsonl [--wild data/wild/sessions.jsonl]

Produces under artifacts/:
  model.joblib          RF pipeline + feature names + label encoder
  metrics.json          accuracy, macro-F1, per-class F1, CV scores, silhouette,
                        anomaly precision@k, wild-vs-lab score
  confusion_matrix.png  confusion matrix figure
  shap_summary.png      SHAP global feature importance
  clusters.csv          per-session cluster assignment + profile label
  shap_reasons.jsonl    top-3 SHAP reasons for a sample of sessions
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import shap
from sklearn.cluster import DBSCAN, KMeans
from sklearn.ensemble import GradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_score, silhouette_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

from ml.features import FEATURE_COLS, extract, load_jsonl, sessions_from_jsonl
from ml.attck import tag as attck_tag


# ---------------- classification ----------------
def train_classifier(df: pd.DataFrame, outdir: Path):
    X = df[FEATURE_COLS].fillna(0)
    le = LabelEncoder()
    y = le.fit_transform(df["label"])

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42)

    cands = {
        "random_forest": RandomForestClassifier(n_estimators=300, n_jobs=-1,
                                                class_weight="balanced_subsample",
                                                random_state=42),
        "gradient_boosting": GradientBoostingClassifier(random_state=42),
    }
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    results, best_name, best_score = {}, None, -1.0
    for name, clf in cands.items():
        scores = cross_val_score(clf, X_tr, y_tr, cv=cv, scoring="f1_macro", n_jobs=-1)
        results[name] = {"cv_f1_macro_mean": round(float(scores.mean()), 4),
                         "cv_f1_macro_std": round(float(scores.std()), 4)}
        if scores.mean() > best_score:
            best_name, best_score, best_clf = name, scores.mean(), clf

    best_clf.fit(X_tr, y_tr)
    pred = best_clf.predict(X_te)
    per_class = f1_score(y_te, pred, average=None, labels=range(len(le.classes_)))
    metrics = {
        "best_model": best_name,
        "candidates": results,
        "test_accuracy": round(float(accuracy_score(y_te, pred)), 4),
        "test_f1_macro": round(float(f1_score(y_te, pred, average="macro")), 4),
        "per_class_f1": {c: round(float(v), 4)
                         for c, v in zip(le.classes_, per_class)},
        "n_train": len(X_tr), "n_test": len(X_te),
    }

    cm = confusion_matrix(y_te, pred, labels=range(len(le.classes_)))
    fig, ax = plt.subplots(figsize=(8, 6.5))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(le.classes_)), le.classes_, rotation=45, ha="right", fontsize=8)
    ax.set_yticks(range(len(le.classes_)), le.classes_, fontsize=8)
    for i in range(len(cm)):
        for j in range(len(cm)):
            ax.text(j, i, cm[i, j], ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=8)
    ax.set_xlabel("Predicted"); ax.set_ylabel("True"); ax.set_title("Confusion matrix")
    fig.colorbar(im); fig.tight_layout()
    fig.savefig(outdir / "confusion_matrix.png", dpi=120)
    plt.close(fig)

    # SHAP — global importance + per-session top reasons.
    # TreeExplainer only supports binary GBM; for multiclass fall back to a
    # permutation explainer on a background sample (same (n, feats, classes)
    # layout downstream).
    bg = X_tr.sample(min(50, len(X_tr)), random_state=42)
    try:
        explainer = shap.TreeExplainer(best_clf)
        sv = explainer.shap_values(X_te)
        sv_arr = sv.values if hasattr(sv, "values") else np.asarray(sv)
    except Exception:
        perm = shap.PermutationExplainer(
            lambda d: best_clf.predict_proba(d), bg, max_evals=2 * len(FEATURE_COLS))
        sv_arr = np.asarray(perm(X_te.iloc[:200]).values)
    if sv_arr.ndim == 3:                      # (n, feats, classes)
        mean_abs = np.abs(sv_arr).mean(axis=(0, 2))
    else:
        mean_abs = np.abs(sv_arr).mean(axis=0)
    order = np.argsort(mean_abs)[::-1][:15]
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.barh([FEATURE_COLS[i] for i in order][::-1],
            mean_abs[order][::-1], color="#1f7a8c")
    ax.set_xlabel("mean |SHAP|"); ax.set_title("Global feature importance")
    fig.tight_layout(); fig.savefig(outdir / "shap_summary.png", dpi=120)
    plt.close(fig)

    with open(outdir / "shap_reasons.jsonl", "w") as f:
        for i in range(min(300, len(X_te))):
            if sv_arr.ndim == 3:
                per = sv_arr[i][:, pred[i]]
            else:
                per = sv_arr[i]
            top = np.argsort(np.abs(per))[::-1][:3]
            f.write(json.dumps({
                "i": int(i), "pred": le.classes_[pred[i]],
                "reasons": [{"feature": FEATURE_COLS[j],
                             "value": float(X_te.iloc[i, j]),
                             "shap": float(per[j])} for j in top]}) + "\n")

    joblib.dump({"model": best_clf, "feature_cols": FEATURE_COLS,
                 "label_encoder": le, "model_name": best_name,
                 "bg_sample": bg},
                outdir / "model.joblib")
    return metrics, best_clf, le, bg


def ablation_baseline(df: pd.DataFrame) -> dict:
    """Retrain without the keystroke-dynamics (biometric) features.

    Proves the Lecture-2-inspired behavioral features carry signal: if
    macro-F1 drops, typing rhythm is doing real work, not decoration.
    """
    drop = [c for c in FEATURE_COLS if c.startswith("ks_")]
    keep = [c for c in FEATURE_COLS if c not in drop]
    X = df[keep].fillna(0)
    le = LabelEncoder()
    y = le.fit_transform(df["label"])
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42)
    clf = RandomForestClassifier(n_estimators=300, n_jobs=-1,
                                 class_weight="balanced_subsample",
                                 random_state=42)
    clf.fit(X_tr, y_tr)
    pred = clf.predict(X_te)
    return {"dropped_features": drop, "n_features": len(keep),
            "test_f1_macro": round(float(f1_score(y_te, pred, average="macro")), 4),
            "test_accuracy": round(float(accuracy_score(y_te, pred)), 4)}


# ---------------- clustering ----------------
def cluster(df: pd.DataFrame, outdir: Path) -> dict:
    X = StandardScaler().fit_transform(df[FEATURE_COLS].fillna(0))
    best, best_k, best_sil = None, None, -1
    for k in range(3, 9):
        lab = KMeans(n_clusters=k, n_init=10, random_state=42).fit_predict(X)
        sil = silhouette_score(X, lab)
        if sil > best_sil:
            best, best_k, best_sil = lab, k, sil
    df2 = df.copy()
    df2["cluster"] = best
    # profile clusters by their dominant characteristics
    prof = df2.groupby("cluster").agg(
        n=("duration_s", "size"),
        creds=("n_creds", "mean"),
        cmds=("n_commands", "mean"),
        reqs=("n_http_reqs", "mean"),
        paste=("ks_paste_ratio", "mean"),
        flight=("ks_flight_mean", "mean")).round(2)

    def name_cluster(r):
        if r.creds > 10:
            return "credential-stuffer (bot)"
        if r.reqs > 10 and r.cmds < 1:
            return "web scanner"
        if r.flight > 200 and r.paste < 0.2:
            return "human operator"
        if r.cmds > 3 and r.paste > 0.5:
            return "scripted intruder"
        return "probe/bot"

    prof["profile"] = prof.apply(name_cluster, axis=1)
    df2["profile"] = df2["cluster"].map(prof["profile"])
    df2.to_csv(outdir / "clusters.csv", index=False)
    prof.to_csv(outdir / "cluster_profiles.csv")

    # DBSCAN comparison — density-based, labels outliers as noise (-1).
    # K-Means is the primary profile model; DBSCAN shows whether the same
    # structure is recoverable without fixing k, and how much traffic is noise.
    # Select by silhouette penalised by noise coverage so we don't prefer a tiny
    # dense core that labels most of the data as outliers.
    db_lab, db_score, db_eps = None, -1.0, None
    for eps in (0.6, 0.9, 1.2, 1.6, 2.0, 2.5, 3.0):
        lab = DBSCAN(eps=eps, min_samples=8).fit_predict(X)
        ncl = len(set(lab)) - (1 if -1 in lab else 0)
        core = lab != -1
        if ncl < 2 or core.sum() < 20:
            continue
        sil = silhouette_score(X[core], lab[core])
        noise = float((lab == -1).mean())
        score = sil * (1.0 - noise)
        if score > db_score:
            db_lab, db_score, db_eps = lab, score, eps
    if db_lab is not None:
        ncl = len(set(db_lab)) - (1 if -1 in db_lab else 0)
        core = db_lab != -1
        dbscan = {"eps": db_eps, "n_clusters": int(ncl),
                  "noise_frac": round(float((db_lab == -1).mean()), 3),
                  "silhouette": round(float(silhouette_score(X[core], db_lab[core])), 4)}
    else:
        dbscan = {"status": "no stable density clusters at tested eps"}

    return {"kmeans_k": int(best_k), "silhouette": round(float(best_sil), 4),
            "dbscan": dbscan,
            "cluster_profiles": prof[["n", "profile"]].to_dict()}


# ---------------- anomaly detection ----------------
def anomaly(df: pd.DataFrame):
    """Isolation Forest trained on 'normal attack' traffic; evaluated on a
    held-out attack class (novel-attack simulation). Returns (metrics, model)."""
    labels = df["label"].unique()
    hold = "malware_delivery" if "malware_delivery" in labels else labels[-1]
    known = df[df["label"] != hold]
    novel = df[df["label"] == hold]
    if len(novel) < 10:
        return {"status": "skipped", "reason": f"too few '{hold}' sessions"}, None
    iso = IsolationForest(contamination=0.05, random_state=42, n_jobs=-1)
    Xk, Xn = known[FEATURE_COLS].fillna(0), novel[FEATURE_COLS].fillna(0)
    iso.fit(Xk)
    flagged_novel = (iso.predict(Xn) == -1).mean()
    flagged_known = (iso.predict(Xk) == -1).mean()
    # precision@k: rank every session by anomaly score (lower = more anomalous),
    # then measure how many of the top-k truly are the held-out novel class.
    scores = np.concatenate([iso.decision_function(Xk), iso.decision_function(Xn)])
    is_novel = np.concatenate([np.zeros(len(Xk)), np.ones(len(Xn))])
    k = len(Xn)
    prec_at_k = float(is_novel[np.argsort(scores)[:k]].mean())
    return {"held_out_class": hold,
            "novel_flag_rate": round(float(flagged_novel), 3),
            "known_flag_rate": round(float(flagged_known), 3),
            "precision_at_k": round(prec_at_k, 3), "k": int(k),
            "model_saved": "isolation_forest inside model.joblib bundle"}, iso


# ---------------- wild-vs-lab ----------------
def wild_eval(clf, le, wild_path: str, outdir: Path) -> dict:
    if not os.path.exists(wild_path):
        return {"status": "skipped", "reason": "no wild file"}
    wdf = load_jsonl(wild_path)
    if wdf.empty:
        return {"status": "skipped", "reason": "empty wild file"}
    Xw = wdf[FEATURE_COLS].fillna(0)
    preds = le.inverse_transform(clf.predict(Xw))
    dist = pd.Series(preds).value_counts(normalize=True).round(3).to_dict()
    # rule-based pseudo-labels for the wild set → agreement score
    def pseudo(s_feat):
        if s_feat["n_creds"] >= 5:
            if s_feat["svc_ssh"]:
                return "brute_force_ssh"
            if s_feat["svc_ftp"]:
                return "brute_force_ftp"
            return "brute_force_http"
        if s_feat["n_http_reqs"] >= 8:
            return "web_recon"
        if s_feat["n_download_cmds"] > 0 or s_feat["n_uploads"] > 0:
            return "malware_delivery"
        if s_feat["n_connections"] >= 20:
            return "dos_attempt"
        if s_feat["n_commands"] <= 1 and s_feat["n_http_reqs"] <= 4:
            return "recon"
        return "human_intruder"
    agree = float((wdf.apply(pseudo, axis=1) == preds).mean())
    out = {"n_wild": int(len(wdf)), "pred_distribution": dist,
           "rule_agreement": round(agree, 3)}
    with open(outdir / "wild_eval.json", "w") as f:
        json.dump(out, f, indent=2)
    return out


# ---------------- ATT&CK tagging ----------------
def tag_all(sessions_path: str, outdir: Path) -> dict:
    sessions = sessions_from_jsonl(sessions_path)
    tagged = [{"session_id": s.get("session_id"), "src_ip": s.get("src_ip"),
               "attck": attck_tag(s)} for s in sessions]
    freq = pd.Series([t for x in tagged for t in x["attck"]]) \
        .value_counts().to_dict()
    with open(outdir / "attck_tags.jsonl", "w") as f:
        for t in tagged:
            f.write(json.dumps(t) + "\n")
    return {"sessions_tagged": len(tagged), "tactic_freq": freq}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--logs", default="data/logs/sessions.jsonl")
    ap.add_argument("--wild", default="data/wild/sessions.jsonl")
    ap.add_argument("--out", default="artifacts")
    a = ap.parse_args()
    outdir = Path(a.out)
    outdir.mkdir(parents=True, exist_ok=True)

    df = load_jsonl(a.logs)
    df = df.dropna(subset=["label"])   # live-captured sessions have no label
    assert not df.empty and "label" in df.columns, "no labeled sessions — run simulator first"
    print(f"[train] {len(df)} sessions, {df['label'].nunique()} classes")

    print("[train] classifier…")
    metrics, clf, le, bg = train_classifier(df, outdir)
    print(f"        best={metrics['best_model']} acc={metrics['test_accuracy']} "
          f"macroF1={metrics['test_f1_macro']}")

    print("[train] ablation (no keystroke features)…")
    metrics["ablation_no_keystroke"] = ablation_baseline(df)
    delta = (metrics["test_f1_macro"]
             - metrics["ablation_no_keystroke"]["test_f1_macro"])
    print(f"        baseline macroF1={metrics['ablation_no_keystroke']['test_f1_macro']}"
          f"  delta={delta:+.4f}")

    print("[train] clustering…")
    metrics["clustering"] = cluster(df, outdir)
    print(f"        k={metrics['clustering']['kmeans_k']} "
          f"silhouette={metrics['clustering']['silhouette']}")

    print("[train] anomaly…")
    metrics["anomaly"], iso = anomaly(df)
    print("       ", metrics["anomaly"])
    if iso is not None:
        # Rebuild the bundle in memory and write once. Loading the freshly
        # written model.joblib and re-dumping to the same path can fail on
        # Windows with EINVAL while the file handle is still being released.
        bundle = {"model": clf, "feature_cols": FEATURE_COLS,
                  "label_encoder": le, "model_name": metrics["best_model"],
                  "bg_sample": bg, "isolation_forest": iso}
        # Write to a temp file and atomically replace the target: dumping
        # directly over the freshly written model.joblib can fail on Windows
        # with EINVAL while the old file handle is still being released.
        tmp = outdir / "model.joblib.tmp"
        joblib.dump(bundle, tmp)
        os.replace(tmp, outdir / "model.joblib")

    print("[train] ATT&CK tagging…")
    metrics["attck"] = tag_all(a.logs, outdir)
    print(f"        {metrics['attck']['sessions_tagged']} tagged")

    print("[train] wild-vs-lab…")
    metrics["wild_eval"] = wild_eval(clf, le, a.wild, outdir)
    print("       ", metrics["wild_eval"])

    with open(outdir / "metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"[train] done -> {outdir}/")


if __name__ == "__main__":
    main()
