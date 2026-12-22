"""Inference API — used live by the response engine and the dashboard.

  from ml.predict import Predictor
  p = Predictor("artifacts/model.joblib")
  verdict = p.predict(session_dict)
  → {label, confidence, top3, shap_reasons, attck}
"""
from __future__ import annotations

import os

import joblib
import numpy as np
import pandas as pd

from .attck import tag as attck_tag
from .features import FEATURE_COLS, extract

import shap


class Predictor:
    def __init__(self, bundle_path: str = "artifacts/model.joblib"):
        if not os.path.exists(bundle_path):
            raise FileNotFoundError(f"no model bundle at {bundle_path} — run ml.train first")
        b = joblib.load(bundle_path)
        self.model = b["model"]
        self.cols = b["feature_cols"]
        self.le = b["label_encoder"]
        self.name = b.get("model_name", "model")
        self.iso = b.get("isolation_forest")
        self._explainer = None
        self._perm = None
        try:
            self._explainer = shap.TreeExplainer(self.model)
        except Exception:
            # multiclass GBM etc. — permutation explainer on the stored
            # background sample (added to the bundle at train time)
            bg = b.get("bg_sample")
            if bg is not None:
                self._perm = shap.PermutationExplainer(
                    lambda d: self.model.predict_proba(d), bg)

    def predict(self, session: dict) -> dict:
        feat = extract(session)
        x_arr = np.array([[feat.get(c, 0) or 0 for c in self.cols]], dtype=float)
        x = pd.DataFrame(x_arr, columns=self.cols)
        proba = self.model.predict_proba(x)[0]
        idx = int(proba.argmax())
        label = self.le.classes_[idx]

        out = {
            "label": label,
            "confidence": round(float(proba[idx]), 4),
            "top3": sorted(
                {self.le.classes_[i]: round(float(p), 4)
                 for i, p in enumerate(proba)}.items(),
                key=lambda kv: -kv[1])[:3],
            "attck": attck_tag(session),
            "model": self.name,
        }
        try:
            if self._explainer is not None:
                sv = self._explainer.shap_values(x)
                sv = sv.values if hasattr(sv, "values") else np.asarray(sv)
                if sv.ndim == 3:
                    per = sv[0][:, idx]
                elif sv.ndim == 2 and sv.shape[0] == len(self.le.classes_):
                    per = sv[idx]
                else:
                    per = sv[0]
            elif self._perm is not None:
                arr = np.asarray(self._perm(x).values)
                per = arr[0][:, idx] if arr.ndim == 3 else arr[0]
            else:
                per = None
            if per is not None:
                top = np.argsort(np.abs(per))[::-1][:3]
                out["shap_reasons"] = [
                    {"feature": self.cols[i], "value": float(x_arr[0, i]),
                     "shap": float(per[i])} for i in top]
        except Exception:
            out["shap_reasons"] = []
        if self.iso is not None:
            try:
                out["anomaly_score"] = round(float(self.iso.decision_function(x)[0]), 4)
                out["anomaly"] = bool(self.iso.predict(x)[0] == -1)
            except Exception:
                pass
        return out


if __name__ == "__main__":
    import json, sys
    s = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {
        "service": "ssh", "credentials": [{"user": "root", "pass": "123456"}] * 30,
        "duration_s": 12.0}
    print(json.dumps(Predictor().predict(s), indent=2))
