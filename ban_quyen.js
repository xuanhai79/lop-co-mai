// LOP CUA CO MAI - lop BAN BAN (21/12). Nap TRUOC ma goc: gia lap window.claude.use('sample') bang Gemini (key cua khach),
// khoa key CM- (SELLER_ONLY san pham comai) + dung thu 3 ngay luu trong trinh duyet. Trang chi co KHOA CONG KHAI.
// Kiem tra nam o trinh duyet nen nguoi ranh ma van go duoc (giong ban web Thay AI).
(function () {
  const PUB = "96522b2cdd1f0db4eb62dfd10a238b5db02f4612ca27a61ef7d798a19c63b8d9", PHIEN_BAN = "1.0.0", THU_NGAY = 3;
  // ---------- ed25519 (chi kiem chu ky) ----------
  const q = 2n ** 255n - 19n, l = 2n ** 252n + 27742317777372353535851937790883648493n;
  const mod = a => ((a % q) + q) % q;
  const pw = (b, e) => { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = r * b % q; b = b * b % q; e >>= 1n; } return r; };
  const inv = x => pw(x, q - 2n);
  const d = mod(-121665n * inv(121666n)), I = pw(2n, (q - 1n) / 4n);
  function xrec(y) {
    const xx = mod((y * y - 1n) * inv(d * y * y + 1n));
    let x = pw(xx, (q + 3n) / 8n);
    if (mod(x * x - xx) !== 0n) x = mod(x * I);
    return (x & 1n) ? q - x : x;
  }
  const By = mod(4n * inv(5n)), B = [mod(xrec(By)), By];
  function add(P, Q) {
    const [x1, y1] = P, [x2, y2] = Q, t = mod(d * x1 % q * x2 % q * y1 % q * y2);
    return [mod((x1 * y2 + x2 * y1) * inv(1n + t)), mod((y1 * y2 + x1 * x2) * inv(1n - t))];
  }
  function mul(P, e) { let R = [0n, 1n]; while (e > 0n) { if (e & 1n) R = add(R, P); P = add(P, P); e >>= 1n; } return R; }
  const le = b => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
  function dec(s) {
    let y = le(s); const sign = y >> 255n; y &= (1n << 255n) - 1n;
    let x = xrec(y); if ((x & 1n) !== sign) x = q - x;
    if (mod(-x * x + y * y - 1n - d * x % q * x % q * y % q * y) !== 0n) throw new Error("diem");
    return [x, y];
  }
  const hex = h => new Uint8Array(h.match(/../g).map(x => parseInt(x, 16)));
  async function verify(pk, msg, sig) {
    try {
      const R = dec(sig.slice(0, 32)), A = dec(pk), S = le(sig.slice(32));
      if (S >= l) return false;
      const m = new Uint8Array(64 + msg.length); m.set(sig.slice(0, 32)); m.set(pk, 32); m.set(msg, 64);
      const h = le(new Uint8Array(await crypto.subtle.digest("SHA-512", m))) % l;
      const trai = mul(B, S), phai = add(R, mul(A, h));
      return trai[0] === phai[0] && trai[1] === phai[1];
    } catch (e) { return false; }
  }
  function b32(s) {
    const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; let bits = 0, val = 0; const out = [];
    for (const ch of s) {
      const i = A.indexOf(ch); if (i < 0) throw new Error("kytu");
      val = ((val << 5) | i) & 0xfff; bits += 5;
      if (bits >= 8) { bits -= 8; out.push((val >> bits) & 255); }
    }
    return new Uint8Array(out);
  }

  // ---------- ban quyen ----------
  const LS = k => { try { return localStorage.getItem(k) || ""; } catch (e) { return ""; } };
  const GHI = (k, v) => { try { localStorage.setItem(k, v); } catch (e) {} };
  const gio = t => new Date(t * 1000).toLocaleString("vi-VN");
  const now = () => Math.floor(Date.now() / 1000);
  function maMay() {
    let m = LS("comai_may");
    if (!/^[0-9A-F]{16}$/.test(m)) {
      m = [...crypto.getRandomValues(new Uint8Array(8))].map(x => x.toString(16).padStart(2, "0")).join("").toUpperCase();
      GHI("comai_may", m);
    }
    return m.match(/.{4}/g).join("-");
  }
  function moc() {  // luc bat dau dung thu
    let t = Number(LS("comai_t") || 0);
    if (!t) { t = now(); GHI("comai_t", String(t)); }
    return t;
  }
  function seen() {
    const s = Number(LS("comai_seen") || 0), n = now();
    if (n < s - 3600) throw new Error("Đồng hồ máy đang bị chỉnh lùi. Hãy chỉnh lại ngày giờ đúng.");
    GHI("comai_seen", String(Math.max(s, n)));
  }
  const nho = {};
  async function check(key) {
    let raw;
    try { const s = key.toUpperCase().replace(/[\s-]/g, ""); if (!s.startsWith("CM")) throw 0; raw = b32(s.slice(2)); }
    catch (e) { throw new Error("Key không đúng định dạng (key bắt đầu bằng CM-)."); }
    if (raw.length !== 78 || raw[0] !== 2) throw new Error("Key không đúng định dạng.");
    if (nho[key] === undefined) nho[key] = await verify(hex(PUB), raw.slice(0, 14), raw.slice(14));
    if (!nho[key]) throw new Error("Key không hợp lệ (sai chữ ký).");
    const exp = ((raw[2] << 24) | (raw[3] << 16) | (raw[4] << 8) | raw[5]) >>> 0;
    const may = [...raw.slice(6, 14)].map(x => x.toString(16).padStart(2, "0")).join("").toUpperCase();
    if (may !== maMay().replace(/-/g, "")) throw new Error("Key này được cấp cho máy khác. Gửi Mã máy của bạn cho người bán để lấy key mới.");
    seen();
    if (exp && exp <= now()) throw new Error("Key đã hết hạn lúc " + gio(exp) + ". Gửi Mã máy cho người bán để gia hạn.");
    return { exp };
  }
  async function status() {
    const out = { activated: false, trial: false, machine_id: maMay(), msg: "" };
    const key = LS("comai_key");
    if (key) {
      try { const k = await check(key); return Object.assign(out, { activated: true, msg: k.exp ? "Đã kích hoạt, hạn dùng đến " + gio(k.exp) + "." : "Đã kích hoạt, dùng vĩnh viễn." }); }
      catch (e) { out.msg = e.message; }
    }
    try { seen(); } catch (e) { out.msg = e.message; return out; }
    const het = moc() + THU_NGAY * 86400;
    if (now() < het) return Object.assign(out, { activated: true, trial: true, msg: (out.msg ? out.msg + " " : "") + "Đang dùng thử, hết hạn lúc " + gio(het) + "." });
    out.msg = out.msg || "Đã hết " + THU_NGAY + " ngày dùng thử. Gửi Mã máy cho người bán để mua key bản quyền.";
    return out;
  }

  // ---------- Gemini (key cua khach) ----------
  const GEM = "https://generativelanguage.googleapis.com/v1beta/models/";
  const cfg = () => { try { return Object.assign({ model: "gemini-flash-lite-latest", key: "" }, JSON.parse(LS("comai_cfg") || "{}")); } catch (e) { return { model: "gemini-flash-lite-latest", key: "" }; } };
  const loi = (code, msg) => Object.assign(new Error(msg || code), { code });
  const ngu = ms => new Promise(r => setTimeout(r, ms));
  async function sample(prompt, opt) {
    const s = await status();
    if (!s.activated) { moCaiDat(); throw loi("not_granted", s.msg); }
    const c = cfg();
    if (!c.key) { moCaiDat(); throw loi("not_granted", "Chưa có key Gemini."); }
    const gen = { temperature: 0.7 };
    if (!/lite/.test(c.model)) gen.thinkingConfig = { thinkingBudget: 0 };
    const body = JSON.stringify({ contents: [{ role: "user", parts: [{ text: String(prompt) }] }], generationConfig: gen });
    const onText = opt && opt.onText;
    let cuoi = "";
    for (let i = 0; i < 4; i++) {
      let r;
      try {
        r = await fetch(GEM + encodeURIComponent(c.model) + ":streamGenerateContent?alt=sse", { method: "POST",
          headers: { "Content-Type": "application/json", "x-goog-api-key": c.key }, body });
      } catch (e) { cuoi = String(e); await ngu(1500 * (i + 1)); continue; }
      if (!r.ok) {
        const t = await r.text(); cuoi = r.status + " " + t.slice(0, 160);
        if (r.status === 400 && /API key/i.test(t) || r.status === 403) { moCaiDat(); throw loi("not_granted", "Key Gemini không đúng."); }
        if ([429, 500, 502, 503, 504].includes(r.status)) { if (r.status === 429 && i >= 1) throw loi("rate_limited"); await ngu(2000 * (i + 1)); continue; }
        throw loi("loi", cuoi);
      }
      const rd = r.body.getReader(), td = new TextDecoder(); let buf = "", text = "";
      for (;;) {
        const { done, value } = await rd.read(); if (done) break;
        buf += td.decode(value, { stream: true });
        let k;
        while ((k = buf.indexOf("\n")) >= 0) {
          const dong = buf.slice(0, k).trim(); buf = buf.slice(k + 1);
          if (!dong.startsWith("data:")) continue;
          try {
            const dd = JSON.parse(dong.slice(5));
            const them = ((dd.candidates || [])[0]?.content?.parts || []).map(p => p.text || "").join("");
            if (them) { text += them; if (onText) onText({ text }); }
          } catch (e) {}
        }
      }
      if (text) return { text };
      cuoi = "Gemini không trả lời"; await ngu(1500);
    }
    throw loi("loi", cuoi);
  }
  window.claude = { use: async n => { if (n === "sample") return sample; throw loi("not_granted"); } };

  // ---------- giao dien: nut ⚙ + man cai dat / khoa ----------
  const css = `#cmNut{position:fixed;right:14px;bottom:14px;z-index:50;width:48px;height:48px;border-radius:50%;border:0;background:#173a2e;color:#ffe58a;font-size:24px;box-shadow:0 4px 14px rgba(0,0,0,.3);cursor:pointer}
#cmNen{position:fixed;inset:0;z-index:60;background:rgba(10,20,15,.72);display:flex;align-items:center;justify-content:center;padding:14px}
#cmNen[hidden]{display:none}
#cmHop{background:#fffaf0;color:#2a1f12;border-radius:16px;max-width:460px;width:100%;max-height:92vh;overflow:auto;padding:20px 20px 16px;font:15px/1.45 "Be Vietnam Pro",system-ui,sans-serif;box-shadow:0 12px 40px rgba(0,0,0,.4)}
#cmHop h2{margin:0 0 6px;font:800 22px "Baloo 2",system-ui;color:#173a2e}#cmHop h3{margin:14px 0 4px;font:800 16px "Baloo 2",system-ui;color:#173a2e}
#cmHop input,#cmHop select{width:100%;box-sizing:border-box;padding:9px 10px;border:1.5px solid #e3c98d;border-radius:10px;font:14px Consolas,monospace;background:#fff;color:#2a1f12}
#cmHop button{border:0;border-radius:10px;padding:9px 14px;font:700 14px "Be Vietnam Pro",system-ui;cursor:pointer;background:#1f4a3b;color:#fff;margin-top:6px}
#cmHop .phu{background:#e3c98d;color:#2a1f12}#cmHop .bao{font-size:13px;color:#6b5434;margin:4px 0}#cmHop .do{color:#c0392b}#cmHop .xanh{color:#1e7b3c}
#cmHop .may{font:700 17px Consolas,monospace;letter-spacing:1px}#cmHop a{color:#1565c0}`;
  function dung() {
    const st = document.createElement("style"); st.textContent = css; document.head.append(st);
    const nut = document.createElement("button"); nut.id = "cmNut"; nut.title = "Cài đặt / Bản quyền"; nut.textContent = "⚙"; nut.onclick = moCaiDat;
    const nen = document.createElement("div"); nen.id = "cmNen"; nen.hidden = true;
    nen.innerHTML = `<div id="cmHop" role="dialog" aria-label="Cài đặt">
<h2>⚙ Lớp của Cô Mai</h2><p class="bao" id="cmBan"></p>
<h3>🔑 Bản quyền</h3><p id="cmTT" class="bao"></p>
<div id="cmKhoa"><p class="bao">Mã máy: <span class="may" id="cmMay"></span> <button class="phu" id="cmChep">Chép Mã máy</button></p>
<input id="cmKey" placeholder="Dán key CM-... vào đây" autocomplete="off"><button id="cmKH">Kích hoạt</button><p class="bao" id="cmKB"></p></div>
<h3>🤖 Key Gemini (cho Cô Mai trả lời)</h3>
<p class="bao">Miễn phí: vào <a href="https://aistudio.google.com/apikey" target="_blank" rel="noopener">aistudio.google.com/apikey</a>, đăng nhập Gmail, bấm "Create API key", chép key dán vào đây.</p>
<input id="cmGem" placeholder="AIza..." autocomplete="off"><select id="cmMo"><option value="gemini-flash-lite-latest">Nhanh (Gemini Flash Lite)</option><option value="gemini-flash-latest">Giỏi hơn, chậm hơn (Gemini Flash)</option></select>
<button id="cmLuu">Lưu key</button><p class="bao" id="cmGB"></p>
<p style="text-align:right;margin:10px 0 0"><button class="phu" id="cmDong">Đóng</button></p></div>`;
    document.body.append(nut, nen);
    const $ = s => document.getElementById(s);
    $("cmBan").textContent = "Bản " + PHIEN_BAN + " · XUÂN HẢI";
    $("cmChep").onclick = () => { navigator.clipboard?.writeText(maMay()); $("cmChep").textContent = "Đã chép ✓"; };
    $("cmKH").onclick = async () => {
      const key = $("cmKey").value.replace(/\s/g, "");
      try { await check(key); GHI("comai_key", key); $("cmKB").className = "bao xanh"; $("cmKB").textContent = "Kích hoạt thành công!"; await veLai(); }
      catch (e) { $("cmKB").className = "bao do"; $("cmKB").textContent = e.message; }
    };
    $("cmLuu").onclick = () => {
      const c = cfg(), k = $("cmGem").value.trim();
      if (k && !k.startsWith("•")) c.key = k;
      c.model = $("cmMo").value; GHI("comai_cfg", JSON.stringify(c));
      $("cmGB").className = "bao xanh"; $("cmGB").textContent = "Đã lưu. Tải lại trang để Cô Mai dùng key mới."; setTimeout(() => location.reload(), 900);
    };
    $("cmDong").onclick = async () => { if ((await status()).activated) nen.hidden = true; };
  }
  async function veLai() {
    const $ = s => document.getElementById(s), s = await status(), c = cfg();
    $("cmTT").className = "bao " + (s.activated && !s.trial ? "xanh" : s.activated ? "" : "do"); $("cmTT").textContent = s.msg;
    $("cmKhoa").hidden = s.activated && !s.trial; $("cmMay").textContent = s.machine_id;
    $("cmGem").value = c.key ? "•".repeat(8) + c.key.slice(-4) : ""; $("cmMo").value = c.model;
    $("cmDong").hidden = !s.activated;
    return s;
  }
  async function moCaiDat() { if (!document.getElementById("cmNen")) return; document.getElementById("cmNen").hidden = false; await veLai(); }
  document.addEventListener("DOMContentLoaded", async () => {
    dung(); const s = await veLai();
    if (!s.activated) moCaiDat();  // het dung thu / het han: chan man hinh, chi con o nhap key
    else if (!cfg().key) moCaiDat();  // lan dau: dan key Gemini
  });
})();
