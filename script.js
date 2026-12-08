'use strict';
// ---------- Detection engine (pure functions, no network) ----------
const MAX_CHARS = 100000;
const RULES = {
  card:     {label:'Possible card number', risk:'high',   tag:'[CARD REDACTED]',     why:'A payment card number could be used for fraudulent purchases.', fix:'Remove the card number before sharing.'},
  otp:      {label:'Possible one-time code', risk:'high', tag:'[CODE REDACTED]',     why:'Verification codes can let someone take over an account. A number near a word like "code" is not always an OTP.', fix:'Never share verification codes. Remove it.'},
  password: {label:'Possible exposed password', risk:'high', tag:'[PASSWORD REDACTED]', why:'A shared password gives direct access to an account.', fix:'Remove it and change the password if it was real.'},
  phone:    {label:'Phone number', risk:'medium', tag:'[PHONE REDACTED]',    why:'Your phone number could be used for unwanted contact or social engineering.', fix:'Hide the number before sharing publicly.'},
  email:    {label:'Email address', risk:'medium', tag:'[EMAIL REDACTED]',    why:'Email addresses can attract spam and phishing.', fix:'Remove it unless you want to be contacted there.'},
  ip:       {label:'IP address', risk:'medium', tag:'[IP REDACTED]',       why:'An IP address can reveal approximate location or network details.', fix:'Remove it if it is yours or belongs to a private system.'},
  address:  {label:'Possible address detail', risk:'medium', tag:'[ADDRESS REDACTED]', why:'Home or work address details can reveal where you are.', fix:'Remove or generalise the location.'},
  url:      {label:'Link (URL)', risk:'review', tag:'[LINK REDACTED]',       why:'Links may contain private tokens or identifiers. A URL is not automatically malicious.', fix:'Check the link and any codes inside it.'}
};
const PRIORITY = ['card','email','url','ip','password','otp','phone','address'];

function luhn(digits){
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--){
    let d = +digits[i];
    if (alt){ d *= 2; if (d > 9) d -= 9; }
    sum += d; alt = !alt;
  }
  return sum % 10 === 0;
}
function validIp(s){ return s.split('.').every(p => +p <= 255 && String(+p) === p || p === '0'); }

function findRaw(text){
  const out = [];
  const add = (type, m, group) => {
    let start = m.index, val = m[0];
    if (group){ start += m[0].indexOf(m[group]); val = m[group]; }
    out.push({type, start, end: start + val.length, value: val});
  };
  let m, re;
  re = /\b\d(?:[ -]?\d){12,18}\b/g;
  while ((m = re.exec(text))){ const d = m[0].replace(/\D/g,''); if (d.length>=13 && d.length<=19 && luhn(d)) add('card', m); }
  re = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
  while ((m = re.exec(text))) add('email', m);
  re = /\b(?:https?:\/\/|www\.)[^\s<>"']+/gi;
  while ((m = re.exec(text))) add('url', {index:m.index, 0:m[0].replace(/[.,;:!?)]+$/,'')});
  re = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  while ((m = re.exec(text))) if (validIp(m[0])) add('ip', m);
  re = /\b(?:password|passwd|pwd|pass)\b\s*(?:is|:|=)\s*(\S+)/gi;
  while ((m = re.exec(text))) add('password', m, 1);
  re = /\b(?:otp|code|pin|passcode|one[- ]time)\b[^\n\d]{0,25}(\d{4,8})\b/gi;
  while ((m = re.exec(text))) add('otp', m, 1);
  re = /(?<![\w@.])\+?\d[\d\s().-]{7,16}\d(?!\w)/g;
  while ((m = re.exec(text))){ const n = m[0].replace(/\D/g,'').length; if (n>=10 && n<=13) add('phone', m); }
  re = /\b(?:house|flat|apt|apartment|plot|street|road|block|sector|phase)\b\s*(?:no\.?|#)?\s*[\w-]+(?:[ ,]+[\w-]+){0,3}/gi;
  while ((m = re.exec(text))) if (/\d/.test(m[0])) add('address', m);
  return out;
}

function scan(text){
  const raw = findRaw(text).sort((a,b) => PRIORITY.indexOf(a.type) - PRIORITY.indexOf(b.type) || a.start - b.start);
  const kept = [];
  for (const f of raw) if (!kept.some(k => f.start < k.end && k.start < f.end)) kept.push(f);
  return kept.sort((a,b) => a.start - b.start);
}
function redact(text, findings){
  let out = '', pos = 0;
  for (const f of findings){ out += text.slice(pos, f.start) + RULES[f.type].tag; pos = f.end; }
  return out + text.slice(pos);
}
function summarize(findings){
  const c = {high:0, medium:0, review:0};
  findings.forEach(f => c[RULES[f.type].risk]++);
  return {total: findings.length, ...c};
}
if (typeof module !== 'undefined') module.exports = {scan, redact, summarize, luhn, RULES};

// ---------- UI ----------
if (typeof document !== 'undefined'){
  const $ = id => document.getElementById(id);
  const DEMO = 'Hello, this is Ahmed.\nMy phone number is 03001234567.\nMy email is ahmed.demo@example.com.\nMy verification code is 483921.\n\nPlease contact me if you need help.';
  let current = [], busy = false;

  const say = (t, cls='') => { const m = $('msg'); m.textContent = t; m.className = 'msg ' + cls; };
  const resetResults = () => { current = []; $('report').hidden = true; $('empty').hidden = false; $('compare').hidden = true; };

  function render(text){
    const s = summarize(current);
    $('sTotal').textContent = s.total; $('sHigh').textContent = s.high; $('sMed').textContent = s.medium; $('sRev').textContent = s.review;
    const ul = $('findings'); ul.replaceChildren();
    $('empty').hidden = true; $('report').hidden = false; $('compare').hidden = true;
    if (!s.total){
      const li = document.createElement('li'); li.className = 'review';
      li.textContent = 'No obvious sensitive patterns found. This does not guarantee the text is safe, so please read it yourself.';
      ul.append(li); $('protect').hidden = true; return;
    }
    current.forEach(f => {
      const r = RULES[f.type], li = document.createElement('li'); li.className = r.risk;
      const tag = document.createElement('span'); tag.className = 'tag'; tag.textContent = r.risk === 'review' ? 'REVIEW' : r.risk.toUpperCase();
      const t = document.createElement('strong'); t.textContent = r.label + ' detected ';
      const c = document.createElement('code'); c.textContent = f.value.length > 40 ? f.value.slice(0,40) + '...' : f.value;
      const p1 = document.createElement('p'); p1.textContent = 'Why it matters: ' + r.why;
      const p2 = document.createElement('p'); p2.textContent = 'Recommendation: ' + r.fix;
      li.append(tag, t, c, p1, p2); ul.append(li);
    });
    $('protect').hidden = false;
  }

  $('scan').onclick = () => {
    if (busy) return;
    const text = $('input').value;
    if (!text.trim()){ resetResults(); say('Nothing to scan yet. Paste some text or try the demo.', 'err'); return; }
    if (text.length > MAX_CHARS){ resetResults(); say('This text is very long (over ' + MAX_CHARS.toLocaleString() + ' characters). Please scan it in smaller parts.', 'err'); return; }
    busy = true; $('scan').disabled = true; say('Scanning locally...');
    setTimeout(() => {
      try { current = scan(text); render(text); say('Scan complete. Results are possible risks, not certainties.', 'ok'); }
      catch (e) { resetResults(); say('Something went wrong while scanning. Please try again.', 'err'); }
      busy = false; $('scan').disabled = false;
    }, 150);
  };
  $('protect').onclick = () => {
    const text = $('input').value;
    $('orig').textContent = text; $('prot').textContent = redact(text, scan(text));
    $('compare').hidden = false; $('compare').scrollIntoView({behavior:'smooth', block:'nearest'});
  };
  $('copy').onclick = async () => {
    const t = $('prot').textContent;
    try { await navigator.clipboard.writeText(t); say('Protected text copied.', 'ok'); }
    catch (e) {
      const r = document.createRange(); r.selectNodeContents($('prot'));
      const sel = getSelection(); sel.removeAllRanges(); sel.addRange(r);
      say('Copy is not available here. The protected text is selected: press Ctrl+C (or Cmd+C).', 'err');
    }
  };
  $('demo').onclick = () => { $('input').value = DEMO; resetResults(); say('Demo loaded with fictional data. Select Scan for Risks.'); };
  $('clear').onclick = () => {
    $('input').value = ''; resetResults(); say('Cleared.');
    $('orig').textContent = ''; $('prot').textContent = '';
    document.querySelectorAll('.checks input').forEach(i => i.checked = false); $('checkDone').hidden = true;
  };
  document.querySelectorAll('.checks input').forEach(i => i.onchange = () => {
    $('checkDone').hidden = !Array.from(document.querySelectorAll('.checks input')).every(x => x.checked);
  });
}
