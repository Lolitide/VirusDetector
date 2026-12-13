/**
 * Virus Detector — Model 2 TF-IDF 推理（浏览器端）
 *
 * 从 silverfox-guard 的 model2_tfidf.joblib 完整导出。
 * 严格复现 sklearn TfidfVectorizer 参数：
 *   analyzer      = char_wb       → 每个词前后补空格，在词内取字符 ngram
 *   ngram_range   = (2, 5)
 *   sublinear_tf  = true           → tf' = 1 + ln(tf)
 *   norm          = l2
 *   lowercase     = true
 * 训练预处理含 html.unescape(text[:60000])（等价于 Python html.unescape），JS 侧必须复现。
 * 分类：LogisticRegression → sigmoid(dot(x, coef) + intercept)
 *
 * @module model2-tfidf
 * @version 1.0
 */

/** 延迟取 URL：Node 测试环境无 chrome，不能在模块顶层访问 */
function dataUrl() {
  return chrome.runtime.getURL('background/model2-tfidf-data.json');
}

let _cache = null;
let _loading = null;

/** 加载模型数据（首次调用时加载，之后走缓存） */
export async function loadModelData() {
  if (_cache) return _cache;
  if (_loading) return _loading;
  _loading = (async () => {
    const resp = await fetch(dataUrl());
    if (!resp.ok) throw new Error('model data fetch failed: ' + resp.status);
    const raw = await resp.json();
    // vocab → Map，加速查询
    const index = new Map();
    for (let i = 0; i < raw.vocab.length; i++) index.set(raw.vocab[i], i);
    _cache = {
      index,
      vocab: raw.vocab,
      idf: raw.idf,
      coef: raw.coef,
      intercept: raw.intercept,
      analyzer: raw.analyzer,
      ngramMin: raw.ngram_range[0],
      ngramMax: raw.ngram_range[1],
      sublinearTf: raw.sublinear_tf,
      threshold: raw.decision_threshold ?? 0.5,
    };
    return _cache;
  })();
  try {
    return await _loading;
  } finally {
    _loading = null;
  }
}

/** HTML 实体解码：复现 Python html.unescape（命名实体 + 数字实体），多次直到稳定 */
function htmlUnescape(text) {
  const named = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', copy: '©', reg: '®', trade: '™', hellip: '…', mdash: '—', ndash: '–', laquo: '«', raquo: '»' };
  let s = String(text || '');
  for (let pass = 0; pass < 3; pass++) {
    const before = s;
    s = s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, code) => {
      if (code[0] === '#') {
        const n = code[1] === 'x' || code[1] === 'X'
          ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
        return Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : m;
      }
      return named[code.toLowerCase()] ?? m;
    });
    if (s === before) break;
  }
  return s;
}

/**
 * sklearn char_wb：先把所有空白折叠为单个空格，再按空白 split 成"词"，
 * 每个词前后补空格，在 padded 串上取字符 ngram。
 * 注意：这里的"词"是空白分隔的 token，不是 \w+。
 */
function paddedWords(text) {
  const lower = String(text || '').toLowerCase();
  const collapsed = lower.replace(/\s+/g, ' ').trim();
  return collapsed ? collapsed.split(' ').map(w => ' ' + w + ' ') : [];
}

/** 提取 ngram 词频（char_wb），只保留词表内的项 */
function extractTf(text, m, words) {
  const tf = new Map();
  for (const word of words) {
    const len = word.length;
    for (let n = m.ngramMin; n <= m.ngramMax; n++) {
      for (let i = 0; i + n <= len; i++) {
        const gram = word.slice(i, i + n);
        if (m.index.has(gram)) {
          tf.set(gram, (tf.get(gram) || 0) + 1);
        }
      }
      // sklearn: 词长 < n 时该 n 只取一次（offset 仍为 0 时 break）
      if (len < n) break;
    }
  }
  return tf;
}

/**
 * 计算 TF-IDF 向量并打分，返回正类概率（银狐概率）。
 * @param {string} htmlText - 页面 HTML 源码（未做实体解码，与训练一致）
 * @returns {Promise<{score: number, threshold: number, hit: boolean, tokens: number, matched: number}>}
 */
export async function scoreHtml(htmlText) {
  const m = await loadModelData();
  const decoded = htmlUnescape(String(htmlText || '').substring(0, 60000));
  const words = paddedWords(decoded);
  const tf = extractTf(htmlText, m, words);

  // 计算 TF-IDF 并做 L2 归一化，同时累加 LR 决策值
  let norm2 = 0;
  const vals = [];
  for (const [term, count] of tf) {
    const idx = m.index.get(term);
    const tfval = m.sublinearTf ? 1 + Math.log(count) : count;
    const value = tfval * m.idf[idx];
    norm2 += value * value;
    vals.push([idx, value]);
  }
  const norm = Math.sqrt(norm2) || 1;

  let decision = m.intercept;
  for (const [idx, value] of vals) {
    decision += (value / norm) * m.coef[idx];
  }
  const score = 1 / (1 + Math.exp(-decision));

  return {
    score,
    threshold: m.threshold,
    hit: score >= m.threshold,
    tokens: words.length,
    matched: tf.size,
  };
}
