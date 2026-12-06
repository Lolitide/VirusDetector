"""导出 model2 TF-IDF 为浏览器可加载的紧凑 JSON。

运行（用带 sklearn 的 venv）：
    .venv/Scripts/python.exe tools/export_model2.py

输出：background/model2-tfidf-data.json
结构：
{
  "version": "1.0",
  "ngram_range": [2, 5],
  "sublinear_tf": true,
  "vocab": ["term", ...],          # 按 index 顺序，与 idf/coef 对齐
  "idf": [float, ...],
  "coef": [float, ...],            # LR 权重
  "intercept": float,
  "decision_threshold": 0.5        # sigmoid 判定阈值
}

注意：token_pattern 固定 (?u)\\b\\w\\w+\\b，lowercase=true，norm=l2。
JS 侧必须严格复现这些参数，否则分数对不上。
"""
import json
import os
import sys

import joblib
import numpy as np

MODEL = r"C:\Users\Administrator\.qwenworkcn\workspace\2026-11-28\mx0gqblskwaiorpl\outputs\silverfox-guard\models\model2_tfidf.joblib"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "background", "model2-tfidf-data.json")

pack = joblib.load(MODEL)
vec, clf = pack["vectorizer"], pack["clf"]

inv = {i: t for t, i in vec.vocabulary_.items()}
vocab = [inv[i] for i in range(len(inv))]
idf = [round(float(x), 6) for x in vec.idf_]
coef = [round(float(x), 6) for x in clf.coef_[0]]
intercept = round(float(clf.intercept_[0]), 6)

# 裁剪：权重为 0 的项对结果无贡献，可整体去掉以减小体积
kept = [i for i, c in enumerate(coef) if c != 0.0]
print("vocab total:", len(vocab), "nonzero coef:", len(kept),
      "dropped:", len(vocab) - len(kept))

data = {
    "version": "1.0",
    "source": "model2_tfidf.joblib",
    "analyzer": vec.analyzer,
    "ngram_range": list(vec.ngram_range),
    "sublinear_tf": bool(vec.sublinear_tf),
    "lowercase": bool(vec.lowercase),
    "norm": vec.norm,
    "token_pattern": vec.token_pattern,
    "vocab": [vocab[i] for i in kept],
    "idf": [idf[i] for i in kept],
    "coef": [coef[i] for i in kept],
    "intercept": intercept,
    "decision_threshold": 0.5,
}

with open(OUT, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, separators=(",", ":"))

size = os.path.getsize(OUT)
print("written:", os.path.abspath(OUT), "size: %.2f MB" % (size / 1024 / 1024))

# 导出一批校验样本：文本 + Python 分数，供 JS 对照
SAMPLES = [
    ("mal1", r"C:\Users\Administrator\WorkBuddy\2026-11-22-15-02-48\fresh_test\g01_sites\114best-tool.com.cn.html"),
    ("mal2", r"C:\Users\Administrator\WorkBuddy\2026-11-22-15-02-48\fresh_test\g01_sites\114phone-app.com.cn.html"),
    ("ben1", r"C:\Users\Administrator\WorkBuddy\2026-11-22-15-02-48\fresh_test\legit\sunlogin.html"),
    ("ben2", r"C:\Users\Administrator\WorkBuddy\2026-11-22-15-02-48\fresh_test\legit\wps.html"),
]
import html as htmlmod
checks = []
for name, path in SAMPLES:
    text = htmlmod.unescape(open(path, encoding="utf-8", errors="ignore").read()[:60000])
    vecx = vec.transform([text])
    score = float(clf.predict_proba(vecx)[0][1])
    checks.append({"name": name, "text": text, "score": round(score, 6)})
    print("check %s: %.6f" % (name, score))

CHECK_OUT = os.path.join(os.path.dirname(__file__), "model2-tfidf-checks.json")
with open(CHECK_OUT, "w", encoding="utf-8") as f:
    json.dump(checks, f, ensure_ascii=False, separators=(",", ":"))
print("checks written:", CHECK_OUT)
