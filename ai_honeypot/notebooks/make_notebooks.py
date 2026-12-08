"""Generate the Member-3 analysis notebooks (01–05) — run once:
   python notebooks/make_notebooks.py
Then execute them (embeds outputs):
   python notebooks/run_notebooks.py
Each notebook assumes:  python run_demo.py prep  has been run (data + model exist).
"""
import json
import os

NB = lambda *cells: {"cells": cells, "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
md = lambda s: {"cell_type": "markdown", "metadata": {}, "source": s.splitlines(keepends=True)}
code = lambda s: {"cell_type": "code", "metadata": {}, "execution_count": None,
                  "outputs": [], "source": s.splitlines(keepends=True)}

BOOT = ("import sys, os, json\n"
        "sys.path.insert(0, os.path.abspath('..'))\n"
        "import numpy as np, pandas as pd\n"
        "import matplotlib.pyplot as plt, seaborn as sns\n"
        "sns.set_theme(style='darkgrid')\n"
        "from ml.features import load_jsonl, FEATURE_COLS\n")

nbs = {
 "01_eda.ipynb": NB(
    md("# 01 · Exploratory Data Analysis\n"
       "Labeled honeypot sessions — class balance, service split, feature distributions, "
       "correlations, and the keystroke signal that separates humans from scripts.\n\n"
       "Run `python run_demo.py prep` first so `../data/logs/sessions.jsonl` exists."),
    code(BOOT + "df = load_jsonl('../data/logs/sessions.jsonl')\n"
         "print('sessions:', df.shape[0], ' features:', len(FEATURE_COLS))\n"
         "df['label'].value_counts()"),
    md("## Class balance & service split\n"
       "Eight supervised classes. The mix is deliberately uneven (brute force dominates, as it does "
       "on the real internet); class weights compensate during training."),
    code("fig, ax = plt.subplots(1, 2, figsize=(13, 4))\n"
         "df['label'].value_counts().plot.bar(ax=ax[0], color='#1f7a8c')\n"
         "ax[0].set_title('Class balance'); ax[0].tick_params(axis='x', rotation=45)\n"
         "svc = df[['svc_ssh','svc_ftp','svc_http']].sum()\n"
         "svc.index = ['ssh','ftp','http']\n"
         "svc.plot.bar(ax=ax[1], color='#e88d2a'); ax[1].set_title('Service split')\n"
         "plt.tight_layout(); plt.show()"),
    md("## Feature distributions by class\n"
       "Boxplots show how each behavioral feature varies across attack types — and where classes "
       "overlap (e.g. credential count for low-and-slow brute force vs human)."),
    code("fig, ax = plt.subplots(2, 3, figsize=(15, 8))\n"
         "for a, c in zip(ax.ravel(), ['duration_s','n_creds','n_commands','n_http_reqs','ks_flight_mean','events_per_sec']):\n"
         "    df.boxplot(c, by='label', ax=a)\n"
         "    a.set_title(c); a.tick_params(axis='x', rotation=45)\n"
         "plt.suptitle(''); plt.tight_layout(); plt.show()"),
    md("## Keystroke dynamics — the human-vs-script biometric (Lecture 2, inverted)\n"
       "Human typists have high, variable inter-keystroke flight times and rarely paste; scripts "
       "paste with near-zero flight time. This is the signal the clustering uses to profile attackers."),
    code("fig, ax = plt.subplots(1, 2, figsize=(13, 4))\n"
         "for lab, col in [('human_intruder','#3fa45b'), ('brute_force_ssh','#c25555'), ('malware_delivery','#e88d2a')]:\n"
         "    sub = df[df.label == lab]\n"
         "    ax[0].hist(sub['ks_flight_mean'], bins=30, alpha=0.55, label=lab, color=col)\n"
         "    ax[1].hist(sub['ks_paste_ratio'], bins=20, alpha=0.55, label=lab, color=col)\n"
         "ax[0].set_title('Mean keystroke flight (ms)'); ax[0].set_xlabel('ms'); ax[0].legend()\n"
         "ax[1].set_title('Paste ratio'); ax[1].set_xlabel('fraction pasted'); ax[1].legend()\n"
         "plt.tight_layout(); plt.show()"),
    md("## Feature correlations\n"
       "Redundant features (e.g. n_creds / unique_users) are expected; the heatmap informs which "
       "signals carry independent information."),
    code("plt.figure(figsize=(13, 10))\n"
         "sns.heatmap(df[FEATURE_COLS].corr(), cmap='coolwarm', center=0, square=True)\n"
         "plt.title('Feature correlations'); plt.tight_layout(); plt.show()"),
 ),
 "02_classification.ipynb": NB(
    md("# 02 · Classification + SHAP\n"
       "Random Forest vs Gradient Boosting, per-class F1, confusion matrix, and SHAP explanations. "
       "Numbers are read live from `../artifacts/metrics.json` (produced by `ml/train.py`)."),
    code(BOOT + "m = json.load(open('../artifacts/metrics.json'))\n"
         "print('best model :', m['best_model'])\n"
         "print('accuracy   :', m['test_accuracy'])\n"
         "print('macro-F1   :', m['test_f1_macro'])\n"
         "print('train/test :', m['n_train'], '/', m['n_test'])\n"
         "pd.DataFrame(m['candidates']).T"),
    md("## Per-class F1\n"
       "The hardest class is `malware_delivery`: a typed, human-like drop overlaps `human_intruder`, "
       "and a drop with no recorded upload is hard to distinguish from interactive exploration. "
       "These are genuine, designed ambiguities — not labeling errors."),
    code("pc = pd.Series(m['per_class_f1']).sort_values()\n"
         "pc.plot.barh(color='#e88d2a', figsize=(8, 4.5))\n"
         "plt.axvline(0.85, color='#3fa45b', ls='--', label='target 0.85')\n"
         "plt.title('Per-class F1 (held-out split)'); plt.xlabel('F1'); plt.legend()\n"
         "plt.tight_layout(); plt.show()"),
    md("## Confusion matrix\n"
       "Off-diagonal mass concentrates on the brute-force / scanner / human boundaries — exactly the "
       "behavioral overlap built into the dataset."),
    code("from IPython.display import Image\n"
         "Image('../artifacts/confusion_matrix.png')"),
    md("## Global explainability (SHAP)\n"
       "Mean |SHAP| across the held-out set shows which features drive the model overall."),
    code("Image('../artifacts/shap_summary.png')"),
    md("## Per-session reasons\n"
       "Every prediction carries its top-3 SHAP reasons; these are surfaced live on the dashboard so "
       "each verdict is auditable."),
    code("reasons = pd.read_json('../artifacts/shap_reasons.jsonl', lines=True)\n"
         "rows = []\n"
         "for _, r in reasons.head(8).iterrows():\n"
         "    top = ', '.join(f\"{x['feature']}={x['value']:.0f} ({x['shap']:+.3f})\" for x in r['reasons'])\n"
         "    rows.append({'pred': r['pred'], 'top-3 SHAP reasons': top})\n"
         "pd.DataFrame(rows)"),
 ),
 "03_clustering.ipynb": NB(
    md("# 03 · Attacker-profile clustering\n"
       "K-Means profiles (bot / script / human via keystroke rhythm) with a DBSCAN density comparison. "
       "Assignments come from `../artifacts/clusters.csv`."),
    code(BOOT + "c = pd.read_csv('../artifacts/clusters.csv')\n"
         "p = pd.read_csv('../artifacts/cluster_profiles.csv', index_col=0)\n"
         "m = json.load(open('../artifacts/metrics.json'))\n"
         "print('K-Means k =', m['clustering']['kmeans_k'], ' silhouette =', m['clustering']['silhouette'])\n"
         "print('DBSCAN    =', m['clustering']['dbscan'])\n"
         "p[['n','profile']]"),
    md("## Cluster structure\n"
       "Left: keystroke flight vs credential count separates human operators (high flight, few creds) "
       "from credential-stuffer bots (low flight, many creds). Right: commands vs HTTP requests "
       "separates SSH intruders from web scanners."),
    code("fig, ax = plt.subplots(1, 2, figsize=(13, 4.8))\n"
         "c.plot.scatter('ks_flight_mean','n_creds', c='cluster', cmap='tab10', ax=ax[0], colorbar=False)\n"
         "ax[0].set_title('Keystroke flight vs credentials')\n"
         "c.plot.scatter('n_commands','n_http_reqs', c='cluster', cmap='tab10', ax=ax[1], colorbar=False)\n"
         "ax[1].set_title('Commands vs HTTP requests')\n"
         "plt.tight_layout(); plt.show()"),
    md("## K-Means vs DBSCAN\n"
       "DBSCAN recovers finer-grained density structure without fixing k, but fragments the data and "
       "labels a substantial fraction as noise. K-Means gives the cleaner, interpretable attacker "
       "profiles we report. The keystroke features are what isolate the human-operator cluster."),
    code("db = m['clustering']['dbscan']\n"
         "summary = pd.DataFrame([\n"
         "    {'method':'K-Means','k':m['clustering']['kmeans_k'],'silhouette':m['clustering']['silhouette'],'noise_frac':0.0},\n"
         "    {'method':'DBSCAN','k':db.get('n_clusters'),'silhouette':db.get('silhouette'),'noise_frac':db.get('noise_frac')},\n"
         "])\n"
         "summary"),
 ),
 "04_anomaly.ipynb": NB(
    md("# 04 · Anomaly detection\n"
       "Isolation Forest trained on 'known' attack traffic; the held-out class (`malware_delivery`) "
       "simulates a novel attack. We reload the persisted forest and score known vs novel sessions."),
    code(BOOT + "import joblib\n"
         "m = json.load(open('../artifacts/metrics.json'))\n"
         "m['anomaly']"),
    code("b = joblib.load('../artifacts/model.joblib')\n"
         "iso = b['isolation_forest']\n"
         "df = load_jsonl('../data/logs/sessions.jsonl')\n"
         "hold = m['anomaly']['held_out_class']\n"
         "known = df[df.label != hold]; novel = df[df.label == hold]\n"
         "sk = iso.decision_function(known[FEATURE_COLS].fillna(0))\n"
         "sn = iso.decision_function(novel[FEATURE_COLS].fillna(0))\n"
         "print('known sessions:', len(known), ' novel (held-out):', len(novel))\n"
         "print('novel flag rate:', m['anomaly']['novel_flag_rate'], ' known flag rate:', m['anomaly']['known_flag_rate'])\n"
         "print('precision@k    :', m['anomaly']['precision_at_k'], ' (k =', m['anomaly']['k'], ')')"),
    md("## Anomaly score distribution\n"
       "Lower score = more anomalous. The held-out novel class shifts left (more anomalous) relative "
       "to known traffic, but the overlap with human-like behavior keeps the detector from being "
       "perfect — an honest result."),
    code("plt.figure(figsize=(9, 4.5))\n"
         "plt.hist(sk, bins=45, alpha=0.6, label='known traffic', color='#1f7a8c')\n"
         "plt.hist(sn, bins=45, alpha=0.6, label=f'novel ({hold})', color='#c25555')\n"
         "plt.axvline(0, color='k', ls='--', lw=1, label='decision boundary')\n"
         "plt.title('Isolation Forest anomaly scores'); plt.xlabel('decision_function (lower = more anomalous)')\n"
         "plt.legend(); plt.tight_layout(); plt.show()"),
 ),
 "05_attck_wild.ipynb": NB(
    md("# 05 · ATT&CK tagging + wild-vs-lab evaluation\n"
       "Rule-based MITRE ATT&CK tactic tags, and whether a lab-trained model transfers to a simulated "
       "internet-style 'wild' mix. The wild set is synthetic (not a live VPS capture) — a domain-shift "
       "stress test, discussed honestly in the report."),
    code(BOOT + "m = json.load(open('../artifacts/metrics.json'))\n"
         "tags = pd.read_json('../artifacts/attck_tags.jsonl', lines=True)\n"
         "print('sessions tagged:', m['attck']['sessions_tagged'])\n"
         "tags.head(5)"),
    md("## Tactic frequency\n"
       "Initial Access and Credential Access dominate (every session has credentials); Discovery and "
       "Reconnaissance follow. This is the SOC-standard vocabulary layered on top of the ML verdict."),
    code("from collections import Counter\n"
         "freq = Counter(t for ts in tags['attck'] for t in ts)\n"
         "pd.Series(freq).sort_values().plot.barh(color='#1f7a8c', figsize=(8, 4.5))\n"
         "plt.title('ATT&CK tactics observed'); plt.xlabel('sessions'); plt.tight_layout(); plt.show()"),
    md("## Lab → wild generalization\n"
       "The model trained on lab sessions predicts the wild mix. Agreement with rule-based "
       "pseudo-labels measures how well the lab-trained decision boundary transfers."),
    code("we = json.load(open('../artifacts/wild_eval.json'))\n"
         "print('wild sessions :', we['n_wild'])\n"
         "print('rule agreement:', we['rule_agreement'])\n"
         "fig, ax = plt.subplots(1, 2, figsize=(13, 4))\n"
         "pd.Series(we['pred_distribution']).sort_values().plot.barh(ax=ax[0], color='#3fa45b')\n"
         "ax[0].set_title('Wild predicted distribution')\n"
         "wd = load_jsonl('../data/wild/sessions.jsonl')\n"
         "ax[1].hist(wd['n_creds'], bins=40, color='#e88d2a')\n"
         "ax[1].set_title('Wild credential-count distribution'); ax[1].set_xlabel('n_creds')\n"
         "plt.tight_layout(); plt.show()"),
    md("## Takeaway\n"
       "The wild mix is dominated by SSH brute force and scanners, mirroring real internet background "
       "radiation. The model transfers sensibly; residual disagreement concentrates on the same "
       "ambiguous brute/scanner boundary seen in the lab. Because the wild set is simulated, this is "
       "a stress test, not a claim about real-VPS accuracy."),
 ),
}

here = os.path.dirname(os.path.abspath(__file__))
for name, nb in nbs.items():
    with open(os.path.join(here, name), "w", encoding="utf-8") as f:
        json.dump(nb, f, indent=1)
    print("wrote", name)