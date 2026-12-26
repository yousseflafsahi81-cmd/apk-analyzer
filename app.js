'use strict';
/* ============================================================
   محلّل APK — APK Analyzer
   Pure client-side APK/ZIP analysis. No server, no uploads.
   ZIP central-directory parsing + DecompressionStream.
   ============================================================ */

/* ---------- ZIP parsing (pure JS) ---------- */

function findEocd(view) {
  const len = view.byteLength;
  const minPos = Math.max(0, len - 22 - 65536);
  for (let i = len - 22; i >= minPos; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      const commentLen = view.getUint16(i + 20, true);
      if (i + 22 + commentLen === len) return i;
    }
  }
  throw new Error('لم يتم العثور على بنية ZIP صالحة. تأكد أن الملف APK صحيح.');
}

function parseZip(buffer) {
  const view = new DataView(buffer);
  const bytes = new Uint8Array(buffer);
  const eocd = findEocd(view);
  let total = view.getUint16(eocd + 10, true);
  let cdSize = view.getUint32(eocd + 12, true);
  let cdOffset = view.getUint32(eocd + 16, true);

  // ZIP64: values saturated at 0xFFFF / 0xFFFFFFFF → read ZIP64 EOCD
  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    const locPos = eocd - 20;
    if (locPos >= 0 && view.getUint32(locPos, true) === 0x07064b50) {
      const z64 = Number(view.getBigUint64(locPos + 8, true));
      if (view.getUint32(z64, true) === 0x06064b50) {
        total = Number(view.getBigUint64(z64 + 32, true));
        cdSize = Number(view.getBigUint64(z64 + 40, true));
        cdOffset = Number(view.getBigUint64(z64 + 48, true));
      }
    }
  }

  const entries = [];
  let p = cdOffset;
  const decoder = new TextDecoder('utf-8');
  for (let i = 0; i < total; i++) {
    if (p + 46 > view.byteLength || view.getUint32(p, true) !== 0x02014b50) break;
    const flags = view.getUint16(p + 8, true);
    const method = view.getUint16(p + 10, true);
    let compressedSize = view.getUint32(p + 20, true);
    let size = view.getUint32(p + 24, true);
    const nameLen = view.getUint16(p + 28, true);
    const extraLen = view.getUint16(p + 30, true);
    const commentLen = view.getUint16(p + 32, true);
    let localOffset = view.getUint32(p + 42, true);
    const nameBytes = bytes.subarray(p + 46, p + 46 + nameLen);
    const name = decoder.decode(nameBytes);

    // ZIP64 extra field (0x0001): 8-byte values in order size, compressed, offset
    let ep = p + 46 + nameLen;
    const extraEnd = ep + extraLen;
    while (ep + 4 <= extraEnd) {
      const tag = view.getUint16(ep, true);
      const len = view.getUint16(ep + 2, true);
      if (tag === 0x0001) {
        let q = ep + 4;
        if (size === 0xffffffff) { size = Number(view.getBigUint64(q, true)); q += 8; }
        if (compressedSize === 0xffffffff) { compressedSize = Number(view.getBigUint64(q, true)); q += 8; }
        if (localOffset === 0xffffffff) { localOffset = Number(view.getBigUint64(q, true)); q += 8; }
      }
      ep += 4 + len;
    }

    entries.push({
      name, method, flags, size, compressedSize, localOffset,
      isDir: name.endsWith('/'),
    });
    p += 46 + nameLen + extraLen + commentLen;
  }
  if (!entries.length) throw new Error('الأرشيف فارغ أو تالف: لم يتم العثور على أي ملف داخلي.');
  return entries;
}

function entryDataRange(buffer, entry) {
  const view = new DataView(buffer);
  const p = entry.localOffset;
  if (view.getUint32(p, true) !== 0x04034b50) throw new Error('ترويسة محلية تالفة للملف: ' + entry.name);
  const nameLen = view.getUint16(p + 26, true);
  const extraLen = view.getUint16(p + 28, true);
  const start = p + 30 + nameLen + extraLen;
  return { start, end: start + entry.compressedSize };
}

async function extractEntry(buffer, entry) {
  const { start, end } = entryDataRange(buffer, entry);
  const slice = buffer.slice(start, end);
  if (entry.method === 0) return new Uint8Array(slice); // stored
  if (entry.method === 8) { // deflate
    if (typeof DecompressionStream !== 'undefined') {
      const stream = new Blob([slice]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
      return new Uint8Array(await new Response(stream).arrayBuffer());
    }
    if (typeof require === 'function') { // Node test harness fallback
      return new Uint8Array(require('zlib').inflateRawSync(Buffer.from(slice)));
    }
    throw new Error('المتصفح لا يدعم فك الضغط (DecompressionStream). جرّب متصفحًا أحدث.');
  }
  throw new Error('طريقة ضغط غير مدعومة (' + entry.method + ') للملف: ' + entry.name);
}

/* ---------- Classification & analysis ---------- */

const GROUPS = [
  { id: 'dex',      label: 'كود DEX',            color: '#00e676' },
  { id: 'native',   label: 'مكتبات أصلية .so',  color: '#ffc107' },
  { id: 'res',      label: 'موارد res/',         color: '#26c6da' },
  { id: 'assets',   label: 'أصول assets/',       color: '#ab47bc' },
  { id: 'meta',     label: 'توقيعات META-INF',   color: '#ef5350' },
  { id: 'manifest', label: 'البيان والموارد المترجمة', color: '#ff9800' },
  { id: 'other',    label: 'ملفات أخرى',         color: '#90a4ae' },
];

function categorize(name) {
  const n = name.toLowerCase();
  if (/(^|\/)classes\d*\.dex$/.test(n)) return 'dex';
  if (n.startsWith('lib/') && n.endsWith('.so')) return 'native';
  if (n.startsWith('res/')) return 'res';
  if (n.startsWith('assets/')) return 'assets';
  if (n.startsWith('meta-inf/')) return 'meta';
  if (n === 'androidmanifest.xml' || n === 'resources.arsc') return 'manifest';
  return 'other';
}

function detectFrameworks(entries) {
  const names = entries.map(e => e.name.toLowerCase());
  const has = re => names.some(n => re.test(n));
  const found = [];
  const checks = [
    ['Flutter', /libflutter\.so$|flutter_assets\//],
    ['React Native', /libreactnative(js)?\.so$|libhermes\.so$|index\.android\.bundle$/],
    ['Unity', /libunity\.so$|assets\/bin\/data\//],
    ['Cordova / PhoneGap', /assets\/www\/cordova\.js$|assets\/www\/cordova_plugins\.js$/],
    ['Capacitor', /assets\/capacitor\.config\.json$|assets\/public\/.*capacitor/],
    ['Xamarin / .NET MAUI', /libmonodroid\.so$|assemblies\/.*\.dll$/],
    ['Kotlin', /kotlin\/.*\.kotlin_builtins$|meta-inf\/.*\.kotlin_module$/],
    ['Jetpack Compose', /androidx\.compose/],
    ['Godot', /libgodot.*\.so$|assets\/.*\.pck$/],
    ['Unreal Engine', /libue4\.so$|libunreal\.so$/],
    ['Cocos2d', /libcocos2d.*\.so$/],
    ['Ionic', /assets\/www\/.*ionic/],
    ['WebView / HTML5', /assets\/.*\.(html|htm)$/],
    ['Native (Java/Kotlin)', /(^|\/)classes\d*\.dex$/],
  ];
  for (const [label, re] of checks) if (has(re)) found.push(label);
  return found;
}

function detectAbis(entries) {
  const set = new Set();
  for (const e of entries) {
    const m = e.name.match(/^lib\/([^/]+)\//i);
    if (m) set.add(m[1]);
  }
  return [...set].sort();
}

/* Best-effort permission scan: binary AXML stores strings as UTF-16LE
   (and sometimes UTF-8), so scan both encodings for android.permission.* */
function extractPermissions(bytes) {
  const found = new Set();
  const re = /android\.permission\.[A-Z0-9_]+/g;
  const utf8 = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  let m;
  while ((m = re.exec(utf8))) found.add(m[0]);
  const utf16 = new TextDecoder('utf-16le', { fatal: false }).decode(bytes);
  re.lastIndex = 0;
  while ((m = re.exec(utf16))) found.add(m[0]);
  return [...found].sort();
}

const DANGEROUS = new Set([
  'android.permission.CAMERA','android.permission.RECORD_AUDIO','android.permission.ACCESS_FINE_LOCATION',
  'android.permission.ACCESS_COARSE_LOCATION','android.permission.READ_CONTACTS','android.permission.WRITE_CONTACTS',
  'android.permission.READ_SMS','android.permission.SEND_SMS','android.permission.READ_CALL_LOG',
  'android.permission.CALL_PHONE','android.permission.READ_EXTERNAL_STORAGE','android.permission.WRITE_EXTERNAL_STORAGE',
  'android.permission.READ_MEDIA_IMAGES','android.permission.POST_NOTIFICATIONS','android.permission.BODY_SENSORS',
  'android.permission.GET_ACCOUNTS','android.permission.READ_PHONE_STATE',
]);

const PERM_AR = {
  'android.permission.INTERNET': 'الوصول إلى الإنترنت',
  'android.permission.CAMERA': 'الكاميرا',
  'android.permission.RECORD_AUDIO': 'الميكروفون',
  'android.permission.ACCESS_FINE_LOCATION': 'الموقع الدقيق GPS',
  'android.permission.ACCESS_COARSE_LOCATION': 'الموقع التقريبي',
  'android.permission.READ_CONTACTS': 'قراءة جهات الاتصال',
  'android.permission.READ_EXTERNAL_STORAGE': 'قراءة التخزين',
  'android.permission.WRITE_EXTERNAL_STORAGE': 'الكتابة في التخزين',
  'android.permission.POST_NOTIFICATIONS': 'الإشعارات',
  'android.permission.VIBRATE': 'الاهتزاز',
  'android.permission.WAKE_LOCK': 'منع نوم الجهاز',
  'android.permission.ACCESS_NETWORK_STATE': 'حالة الشبكة',
  'android.permission.ACCESS_WIFI_STATE': 'حالة الواي فاي',
  'android.permission.FOREGROUND_SERVICE': 'خدمة في المقدمة',
  'android.permission.RECEIVE_BOOT_COMPLETED': 'التشغيل عند إقلاع الجهاز',
  'android.permission.BLUETOOTH': 'البلوتوث',
  'android.permission.NFC': 'NFC',
  'android.permission.FLASHLIGHT': 'المصباح',
  'android.permission.MODIFY_AUDIO_SETTINGS': 'إعدادات الصوت',
  'android.permission.SEND_SMS': 'إرسال SMS',
  'android.permission.READ_SMS': 'قراءة SMS',
  'android.permission.CALL_PHONE': 'إجراء مكالمات',
};

function analyze(entries) {
  const files = entries.filter(e => !e.isDir);
  const groups = {};
  for (const g of GROUPS) groups[g.id] = { ...g, count: 0, size: 0, compressed: 0 };
  for (const e of files) {
    e.group = categorize(e.name);
    const g = groups[e.group];
    g.count++; g.size += e.size; g.compressed += e.compressedSize;
  }
  return {
    files,
    groups: Object.values(groups).filter(g => g.count > 0),
    totalSize: files.reduce((s, e) => s + e.size, 0),
    totalCompressed: files.reduce((s, e) => s + e.compressedSize, 0),
    dex: files.filter(e => e.group === 'dex'),
    native: files.filter(e => e.group === 'native'),
    frameworks: detectFrameworks(files),
    abis: detectAbis(files),
    hasManifest: files.some(e => e.name.toLowerCase() === 'androidmanifest.xml'),
    hasArsc: files.some(e => e.name.toLowerCase() === 'resources.arsc'),
    signatures: files.filter(e => e.group === 'meta').map(e => e.name),
  };
}

/* Readable-strings preview for binary-ish files */
function extractStrings(bytes, minLen = 4, limit = 400) {
  const out = [];
  let cur = '';
  const flush = () => { if (cur.length >= minLen) out.push(cur); cur = ''; };
  for (let i = 0; i < bytes.length && out.length < limit; i++) {
    const b = bytes[i];
    if (b >= 0x20 && b < 0x7f) cur += String.fromCharCode(b);
    else flush();
  }
  flush();
  return out;
}

const TEXT_EXT = /\.(txt|json|html?|js|css|xml|properties|md|csv|svg|ini|cfg|conf|ya?ml|gradle|kt|java|smali)$/i;
function isTextLike(name) { return TEXT_EXT.test(name); }

function formatSize(n) {
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(v >= 100 ? 0 : 1) + ' ' + units[i];
}

/* Node export for testing the parser outside the browser */
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { parseZip, extractEntry, analyze, categorize, detectFrameworks, detectAbis, extractPermissions, extractStrings, formatSize };
}

/* ---------- Browser UI ---------- */
if (typeof document !== 'undefined') {
  const $ = id => document.getElementById(id);
  let current = null; // { fileName, fileSize, buffer, entries, analysis, permissions, sha256 }

  const dropzone = $('dropzone'), fileInput = $('fileInput');

  dropzone.addEventListener('click', () => fileInput.click());
  dropzone.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.click(); } });
  ['dragenter', 'dragover'].forEach(ev => dropzone.addEventListener(ev, e => { e.preventDefault(); dropzone.classList.add('dragging'); }));
  ['dragleave', 'drop'].forEach(ev => dropzone.addEventListener(ev, e => { e.preventDefault(); dropzone.classList.remove('dragging'); }));
  dropzone.addEventListener('drop', e => { const f = e.dataTransfer.files[0]; if (f) handleFile(f); });
  fileInput.addEventListener('change', () => { if (fileInput.files[0]) handleFile(fileInput.files[0]); });

  function showError(msg) {
    const box = $('errorBox');
    box.textContent = '⚠️ ' + msg;
    box.hidden = false;
  }

  async function handleFile(file) {
    $('errorBox').hidden = true;
    $('dzStatus').textContent = 'جارٍ تحليل «' + file.name + '» …';
    try {
      const buffer = await file.arrayBuffer();
      const entries = parseZip(buffer);
      const analysis = analyze(entries);
      current = { fileName: file.name, fileSize: file.size, buffer, entries, analysis, permissions: [], sha256: '' };
      render();
      $('dzStatus').textContent = '✅ اكتمل تحليل «' + file.name + '»';
      // SHA-256 (async, non-blocking)
      if (crypto && crypto.subtle) {
        const digest = await crypto.subtle.digest('SHA-256', buffer);
        current.sha256 = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
        $('sha256').textContent = current.sha256;
      } else {
        $('sha256').textContent = 'غير متاح في هذا المتصفح (يتطلب سياقًا آمنًا HTTPS)';
      }
      // Permissions: best-effort scan of binary manifest
      const manifest = analysis.files.find(e => e.name.toLowerCase() === 'androidmanifest.xml');
      if (manifest) {
        try {
          const bytes = await extractEntry(buffer, manifest);
          current.permissions = extractPermissions(bytes);
          renderPermissions();
        } catch (_) { /* keep empty state */ }
      }
    } catch (err) {
      $('dzStatus').textContent = '';
      showError(err.message || 'حدث خطأ أثناء قراءة الملف.');
    }
  }

  function card(num, lbl) {
    return '<div class="card"><div class="num">' + num + '</div><div class="lbl">' + lbl + '</div></div>';
  }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  function render() {
    const a = current.analysis;
    $('results').hidden = false;
    $('overviewCards').innerHTML =
      card(esc(current.fileName), 'اسم الملف') +
      card(formatSize(current.fileSize), 'حجم APK') +
      card(a.files.length.toLocaleString('ar'), 'ملف داخلي') +
      card(formatSize(a.totalSize), 'الحجم بعد فك الضغط') +
      card(a.dex.length, 'ملف DEX') +
      card(a.native.length, 'مكتبة أصلية .so');
    $('sha256').textContent = 'جارٍ الحساب…';

    // Breakdown bars (by uncompressed size)
    const max = Math.max(...a.groups.map(g => g.size), 1);
    $('breakdown').innerHTML = a.groups
      .slice().sort((x, y) => y.size - x.size)
      .map(g => {
        const pct = a.totalSize ? (g.size / a.totalSize * 100) : 0;
        return '<div class="bar-row"><span>' + esc(g.label) + ' (' + g.count + ')</span>' +
          '<div class="bar-track"><div class="bar-fill" style="width:' + Math.max(1, g.size / max * 100) + '%;background:linear-gradient(90deg,' + g.color + ',' + g.color + 'cc)"></div></div>' +
          '<span class="size">' + formatSize(g.size) + ' · ' + pct.toFixed(1) + '٪</span></div>';
      }).join('');

    $('frameworks').innerHTML = a.frameworks.length
      ? a.frameworks.map(f => '<span class="chip">' + esc(f) + '</span>').join('')
      : '<span class="chip none">لم يتم اكتشاف إطار معروف</span>';
    $('abis').innerHTML = a.abis.length
      ? a.abis.map(x => '<span class="chip abi" dir="ltr">' + esc(x) + '</span>').join('')
      : '<span class="chip none">لا مكتبات أصلية (يعمل على كل المعماريات)</span>';

    renderPermissions();

    const dexTotal = a.dex.reduce((s, e) => s + e.size, 0);
    const nativeTotal = a.native.reduce((s, e) => s + e.size, 0);
    let code = '<div class="code-line"><span>ملفات DEX: ' + a.dex.length + '</span><span>' + formatSize(dexTotal) + '</span></div>';
    code += a.dex.map(e => '<div class="code-line"><code dir="ltr">' + esc(e.name) + '</code><span>' + formatSize(e.size) + '</span></div>').join('');
    code += '<div class="code-line"><span>مكتبات .so: ' + a.native.length + '</span><span>' + formatSize(nativeTotal) + '</span></div>';
    code += a.native.slice(0, 12).map(e => '<div class="code-line"><code dir="ltr">' + esc(e.name) + '</code><span>' + formatSize(e.size) + '</span></div>').join('');
    if (a.native.length > 12) code += '<div class="code-line"><span class="hint">…و' + (a.native.length - 12) + ' مكتبة أخرى في القائمة أسفل</span></div>';
    code += '<div class="code-line"><span>AndroidManifest.xml</span><span>' + (a.hasManifest ? '✅ موجود' : '❌ غير موجود') + '</span></div>';
    code += '<div class="code-line"><span>resources.arsc</span><span>' + (a.hasArsc ? '✅ موجود' : '❌ غير موجود') + '</span></div>';
    code += '<div class="code-line"><span>ملفات التوقيع META-INF</span><span>' + a.signatures.length + '</span></div>';
    $('codeInfo').innerHTML = code;

    const sel = $('groupFilter');
    sel.innerHTML = '<option value="">كل الأنواع</option>' +
      a.groups.map(g => '<option value="' + g.id + '">' + esc(g.label) + ' (' + g.count + ')</option>').join('');
    $('searchInput').value = '';
    renderTable();
    $('viewerPanel').hidden = true;
    $('results').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderPermissions() {
    const list = $('permissions');
    if (!current || !current.permissions.length) {
      list.innerHTML = '<li><span class="hint">لم يتم العثور على أذونات مقروءة في البيان (قد يكون التطبيق بلا أذونات، أو البيان مضغوط بصيغة مختلفة).</span></li>';
      return;
    }
    list.innerHTML = current.permissions.map(p =>
      '<li><span>' + esc(PERM_AR[p] || p.replace('android.permission.', '')) +
      (DANGEROUS.has(p) ? ' <span class="perm-danger">⚠ حسّاس</span>' : '') +
      '</span><code dir="ltr">' + esc(p) + '</code></li>'
    ).join('');
  }

  const MAX_ROWS = 500;
  function renderTable() {
    const a = current.analysis;
    const q = $('searchInput').value.trim().toLowerCase();
    const grp = $('groupFilter').value;
    const filtered = a.files.filter(e =>
      (!grp || e.group === grp) && (!q || e.name.toLowerCase().includes(q)));
    const groupLabel = id => (GROUPS.find(g => g.id === id) || {}).label || id;
    $('fileCount').textContent = '(' + filtered.length.toLocaleString('ar') + ' من ' + a.files.length.toLocaleString('ar') + ')';
    $('fileTable').innerHTML = filtered.slice(0, MAX_ROWS).map(e => {
      const idx = a.files.indexOf(e);
      const canView = e.size <= 2 * 1024 * 1024;
      return '<tr><td class="fname">' + esc(e.name) + '</td>' +
        '<td><span class="tag">' + esc(groupLabel(e.group)) + '</span></td>' +
        '<td>' + formatSize(e.size) + '</td><td>' + formatSize(e.compressedSize) + '</td>' +
        '<td><div class="row-actions">' +
        '<button class="btn btn-small" data-view="' + idx + '"' + (canView ? '' : ' disabled title="الملف كبير للمعاينة"') + '>معاينة</button>' +
        '<button class="btn btn-small" data-dl="' + idx + '">تنزيل</button>' +
        '</div></td></tr>';
    }).join('');
    $('tableNote').textContent = filtered.length > MAX_ROWS
      ? 'يتم عرض أول ' + MAX_ROWS + ' ملف فقط. استعمل البحث أو التصفية لتضييق النتائج.'
      : '';
  }

  $('searchInput').addEventListener('input', renderTable);
  $('groupFilter').addEventListener('change', renderTable);
  $('btnCloseViewer').addEventListener('click', () => { $('viewerPanel').hidden = true; });

  $('fileTable').addEventListener('click', async e => {
    const viewBtn = e.target.closest('[data-view]');
    const dlBtn = e.target.closest('[data-dl]');
    try {
      if (viewBtn) await viewFile(current.analysis.files[Number(viewBtn.dataset.view)]);
      if (dlBtn) await downloadFile(current.analysis.files[Number(dlBtn.dataset.dl)]);
    } catch (err) { showError(err.message); }
  });

  async function viewFile(entry) {
    const bytes = await extractEntry(current.buffer, entry);
    let text;
    if (isTextLike(entry.name) && entry.name.toLowerCase() !== 'androidmanifest.xml') {
      text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      if (text.length > 30000) text = text.slice(0, 30000) + '\n\n… [تم اقتطاع المعاينة، نزّل الملف لرؤيته كاملًا]';
    } else {
      const strings = extractStrings(bytes);
      text = '— هذا ملف ثنائي. إليك النصوص المقروءة المستخرجة منه (' + strings.length + ') —\n\n' +
        (strings.join('\n') || 'لا نصوص مقروءة.');
    }
    $('viewerName').textContent = entry.name;
    $('viewerContent').textContent = text;
    $('viewerPanel').hidden = false;
    $('viewerPanel').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function saveBlob(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }

  async function downloadFile(entry) {
    const bytes = await extractEntry(current.buffer, entry);
    saveBlob(new Blob([bytes], { type: 'application/octet-stream' }), entry.name.split('/').pop() || 'file');
  }

  function buildReport() {
    const a = current.analysis;
    return {
      tool: 'APK Analyzer — محلّل APK',
      analyzedAt: new Date().toISOString(),
      file: { name: current.fileName, size: current.fileSize, sha256: current.sha256 || null },
      summary: {
        internalFiles: a.files.length,
        uncompressedSize: a.totalSize,
        compressedSize: a.totalCompressed,
        dexFiles: a.dex.map(e => ({ name: e.name, size: e.size })),
        nativeLibraries: a.native.map(e => ({ name: e.name, size: e.size })),
        abis: a.abis,
        frameworks: a.frameworks,
        hasAndroidManifest: a.hasManifest,
        hasResourcesArsc: a.hasArsc,
        signatureFiles: a.signatures,
      },
      permissions: current.permissions,
      groups: a.groups.map(g => ({ id: g.id, label: g.label, count: g.count, size: g.size, compressed: g.compressed })),
      files: a.files.map(e => ({ name: e.name, group: e.group, size: e.size, compressedSize: e.compressedSize, method: e.method })),
    };
  }

  $('btnReportJson').addEventListener('click', () => {
    if (!current) return;
    saveBlob(new Blob([JSON.stringify(buildReport(), null, 2)], { type: 'application/json' }),
      current.fileName.replace(/\.apk$/i, '') + '-report.json');
  });

  $('btnReportTxt').addEventListener('click', () => {
    if (!current) return;
    const r = buildReport();
    const lines = [
      'تقرير تحليل APK — APK Analyzer',
      'التاريخ: ' + r.analyzedAt,
      'الملف: ' + r.file.name + ' (' + formatSize(r.file.size) + ')',
      'SHA-256: ' + (r.file.sha256 || 'غير متاح'),
      '',
      'الملفات الداخلية: ' + r.summary.internalFiles,
      'الحجم بعد فك الضغط: ' + formatSize(r.summary.uncompressedSize),
      'إطار العمل: ' + (r.summary.frameworks.join('، ') || 'غير معروف'),
      'المعماريات: ' + (r.summary.abis.join('، ') || 'الكل'),
      '',
      'الأذونات (' + r.permissions.length + '):',
      ...r.permissions.map(p => '  - ' + p),
      '',
      'التوزيع حسب النوع:',
      ...r.groups.map(g => '  - ' + g.label + ': ' + g.count + ' ملف، ' + formatSize(g.size)),
      '',
      'الملفات:',
      ...r.files.map(f => '  ' + f.name + '  (' + formatSize(f.size) + ')'),
    ];
    saveBlob(new Blob(['\ufeff' + lines.join('\n')], { type: 'text/plain;charset=utf-8' }),
      current.fileName.replace(/\.apk$/i, '') + '-report.txt');
  });

  $('btnCopySha').addEventListener('click', async () => {
    if (current && current.sha256 && navigator.clipboard) {
      await navigator.clipboard.writeText(current.sha256);
      $('btnCopySha').textContent = 'تم النسخ ✓';
      setTimeout(() => { $('btnCopySha').textContent = 'نسخ'; }, 1600);
    }
  });

  $('btnReset').addEventListener('click', () => {
    current = null;
    $('results').hidden = true;
    $('dzStatus').textContent = '';
    fileInput.value = '';
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });
}
