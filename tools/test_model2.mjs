// 验证 JS TF-IDF 实现与 Python 导出分数一致
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const raw = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'background', 'model2-tfidf-data.json'), 'utf8'));
const checks = [
  { name: 'mal1', score: 0.838465, text: null },
  { name: 'mal2', score: 0.816558, text: null },
  { name: 'ben1', score: 0.295151, text: null },
  { name: 'ben2', score: 0.234099, text: null },
];
// 样本目录：默认用包内 regression_samples，可用 VD_SAMPLES 环境变量覆盖
const SAMPLES = process.env.VD_SAMPLES || path.join(__dirname, '..', 'regression_samples');
const paths = [
  path.join(SAMPLES, 'g01_sites', '114best-tool.com.cn.html'),
  path.join(SAMPLES, 'g01_sites', '114phone-app.com.cn.html'),
  path.join(SAMPLES, 'legit', 'sunlogin.html'),
  path.join(SAMPLES, 'legit', 'wps.html'),
];
checks.forEach((c, i) => { c.text = fs.readFileSync(paths[i], 'utf8'); });

globalThis.chrome = {
  runtime: {
    getURL: (p) => pathToFileURL(path.join(__dirname, '..', p)).href,
  },
};
globalThis.fetch = async (url) => ({
  ok: true,
  status: 200,
  json: async () => raw,
});

const { scoreHtml } = await import(pathToFileURL(path.join(__dirname, '..', 'background', 'model2-tfidf.js')).href);

console.log('vocab:', raw.vocab.length, 'ngram:', raw.ngram_range, 'sublinear:', raw.sublinear_tf);
let maxDiff = 0;
for (const c of checks) {
  const r = await scoreHtml(c.text);
  const diff = Math.abs(r.score - c.score);
  maxDiff = Math.max(maxDiff, diff);
  console.log(`${c.name}: python=${c.score.toFixed(6)} js=${r.score.toFixed(6)} diff=${diff.toFixed(6)} hit=${r.hit} tokens=${r.tokens} matched=${r.matched}`);
}
console.log('MAX DIFF:', maxDiff.toFixed(6), maxDiff < 0.001 ? 'PASS' : 'FAIL');
