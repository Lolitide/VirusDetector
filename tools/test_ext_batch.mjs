/**
 * V3 扩展端到端回归：98 恶意 + 13 良性
 * 用法：node tools/test_ext_batch.mjs
 *       VD_SAMPLES=/path/to/regression_samples node tools/test_ext_batch.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PROJ = path.resolve(HERE, '..');
const SAMPLES = process.env.VD_SAMPLES || path.join(PROJ, 'regression_samples');

const noop = () => {};
const stub = () => ({ addListener: noop, removeListener: noop });
const store = {};
globalThis.chrome = {
  runtime: { onMessage: stub(), onInstalled: stub(), getURL: (p) => 'mock/' + p, sendMessage: async () => ({}), lastError: undefined },
  storage: {
    local: {
      get: async (keys) => typeof keys === 'string' ? { [keys]: store[keys] } : Array.isArray(keys) ? Object.fromEntries(keys.map(k => [k, store[k]])) : { ...store },
      set: async (o) => Object.assign(store, o), remove: async () => {},
    },
    session: {
      get: async (keys) => typeof keys === 'string' ? { [keys]: store[keys] } : Array.isArray(keys) ? Object.fromEntries(keys.map(k => [k, store[k]])) : { ...store },
      set: async (o) => Object.assign(store, o), remove: async () => {},
    },
    onChanged: stub()
  },
  action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
  webNavigation: { onCompleted: stub(), onCommitted: stub() },
  downloads: { onCreated: stub(), onCanceled: stub(), onChanged: stub(), cancel: async () => {}, search: async () => [] },
  tabs: { query: async () => [], create: async () => {}, remove: async () => {}, onRemoved: stub(), onReplaced: stub(), onUpdated: stub(), get: async () => ({}) },
  windows: { create: async () => {} },
  notifications: { create: async () => {}, onButtonClicked: stub(), onClicked: stub(), onClosed: stub() },
  scripting: { executeScript: async () => {} },
  alarms: { onAlarm: stub(), create: async () => {}, clear: async () => {} },
};

// 本地读取模型数据；其他 URL 一律失败，确保不联网
globalThis.fetch = async (url) => {
  const p = String(url).replace('mock/', PROJ + '/');
  if (p.startsWith(PROJ) && fs.existsSync(p)) {
    return { ok: true, status: 200, json: async () => JSON.parse(fs.readFileSync(p, 'utf8')), text: async () => fs.readFileSync(p, 'utf8') };
  }
  return { ok: false, status: 404, json: async () => ({}), text: async () => '' };
};

const { ScoringEngine } = await import('file:///' + PROJ.replace(/\\/g, '/') + '/background/scoring-engine.js');

function ctxOf(file) {
  const html = fs.readFileSync(file, 'utf8');
  const domain = path.basename(file, '.html');
  const body = html.replace(/<[^>]*>/g, ' ');
  const cjk = (body.match(/[\u4e00-\u9fa5]/g) || []).length;
  return {
    url: 'https://' + domain, domain, title: (html.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [])[1] || '',
    brandSignals: { downloadIntentWords: 0, downloadIntentDensity: 0, trustedExternalLinks: 0 },
    icpStrings: [], hasIcpGovLink: false,
    textSignals: { textLength: body.length, cjkCount: cjk, cjkRatio: body.length ? cjk / body.length : 0, hasCJK: cjk >= 20, promoKeywordMatchCount: 0, emojiCount: 0, emojiDensity: 0 },
    linkMetrics: { totalLinks: 0, samePageLinks: 0, deadLinks: 0, duplicateLinks: [], externalDownloadLinks: [], externalWithDownloadText: 0, externalFileLinks: 0, externalArchiveLinks: 0, allLinks: [] },
    downloadState: { hasDownloadedArchive: false },
    pageMetrics: { domNodeCount: (html.match(/<[^>]+>/g) || []).length, totalExternalResources: 0, hasFrameworkMarkers: /react|vue|jquery/i.test(html), textLength: html.length, htmlLines: html.split('\n').length },
    htmlSource: html.substring(0, 60000),
  };
}

function list(dir) {
  const d = path.join(SAMPLES, dir);
  return fs.existsSync(d) ? fs.readdirSync(d).filter(f => f.endsWith('.html')).map(f => path.join(d, f)) : [];
}

const mal = list('g01_sites');
const ben = [
  ...list('legit'),
  ...list('heldout'),
  ...list('ai'),
];

async function run(files, expectSuspicious) {
  let det = 0, modelHit = 0;
  const wrong = [];
  for (const f of files) {
    const r = await ScoringEngine.evaluateSync(ctxOf(f));
    if (r.isSuspicious) det++;
    const m = r.breakdown && r.breakdown.model;
    if (m && m.triggered) modelHit++;
    if (r.isSuspicious !== expectSuspicious) {
      wrong.push(`${path.basename(f)}(${r.totalScore},model=${m && m.modelScore !== undefined ? m.modelScore.toFixed(3) : 'n/a'},hit=${m ? m.triggered : '-'})`);
    }
  }
  return { det, modelHit, wrong };
}

console.log(`样本目录: ${SAMPLES}`);
console.log(`恶意 ${mal.length} / 良性 ${ben.length}`);
const t0 = Date.now();
const m = await run(mal, true);
const b = await run(ben, false);
console.log(`\n恶意检出: ${m.det}/${mal.length} (${(m.det / mal.length * 100).toFixed(1)}%)  模型命中 ${m.modelHit}  漏检: ${m.wrong.join(' ')}`);
console.log(`良性误报: ${b.det}/${ben.length} (${(ben.length ? b.det / ben.length * 100 : 0).toFixed(1)}%)  ${b.wrong.join(' ')}`);
console.log(`耗时: ${((Date.now() - t0) / 1000).toFixed(1)}s`);
