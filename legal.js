'use strict';
const UPDATED = 'December 14, 2026';
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

const DOCS = {
  privacy: {
    title: 'Privacy Policy',
    intro: 'PiSplit is an independent community expense-splitting application for Pioneers. This policy explains what data is processed, where it lives and what you control.',
    sections: [
      ['On-Device Data', ['Your group member names, shared expense items, language choice and non-exportable ECDSA P-256 signing key remain inside your browser storage. Share links encode bill data directly in the URL hash with a SHA-256 integrity checksum.']],
      ['Server Processing', ['When you record a Pi settlement receipt, the server validates the payment identifier, transaction hash and settlement digest, returning an HMAC-SHA256 verification certificate. It does not sell, rent or share user data.']],
      ['Pi Network Sign-In and Payments', ['Inside Pi Browser, the app asks Pi Network for your username and payment permission via the official Pi SDK. Your access token is verified once against the Pi Platform API to issue a 12-hour signed session token and is never stored. Payments are approved and completed server-side. PiSplit never asks for, sees or stores your 24-word wallet passphrase.']],
      ['Security and No Tracking', ['The app enforces a strict Content Security Policy, dual-tier rate limits, prototype-pollution filtering and input sanitization. No advertising, analytics or third-party tracking scripts are loaded.']]
    ]
  },
  terms: {
    title: 'Terms of Service',
    intro: 'These terms govern your use of PiSplit. By using the app, you agree to these conditions.',
    sections: [
      ['Service Scope', ['PiSplit calculates exact 6-decimal integer micro-Pi balances and finds the minimum set of transfers to settle group expenses. It is not a bank, custodian or escrow institution.']],
      ['Payments and Sandbox Mode', ['Inside Pi Browser, clicking "Settle Now with Pi" initiates a Pi SDK payment approved and completed via the Pi Platform API. Outside Pi Browser, the app runs in Sandbox Demo mode where settlements are simulated and no real Pi moves.']],
      ['No Warranty', ['The software is provided as is under the MIT License without warranties. To the extent permitted by law, contributors are not liable for losses arising from its use.']]
    ]
  },
  trademark: {
    title: 'Pi Trademark Notice',
    intro: 'PiSplit is an independent open-source community application built for the Pi Ecosystem.',
    sections: [
      ['Trademarks', ['Pi, Pi Network and the Pi logo are trademarks of their respective owners.']],
      ['Independence', ['This application is not endorsed by, sponsored by or affiliated with the Pi Core Team. All emblems and graphics are original.']]
    ]
  }
};

const CSS = 'html,body{margin:0;background:#07090E;color:#efe6d2;font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}main{max-width:720px;margin:0 auto;padding:20px 16px 48px}a{color:#F3C64F}h1{font:700 28px Georgia,serif;color:#F3C64F;margin:8px 0}h2{font:700 20px Georgia,serif;color:#f6edd8;margin:28px 0 6px}p{color:#cfc6b0;margin:6px 0 12px}header{border-bottom:1px solid #3a3322;background:#0B0E14}header div{max-width:720px;margin:0 auto;padding:6px 16px;display:flex;align-items:center;justify-content:space-between;gap:12px}header b{font:700 18px Georgia,serif;color:#F3C64F}.nav a{display:inline-flex;align-items:center;min-height:44px;padding:0 10px}small{color:#9a917c}';

function page(key) {
  const d = DOCS[key]; if (!d) return '';
  const body = d.sections.map(s => '<section><h2>' + esc(s[0]) + '</h2>' + s[1].map(p => '<p>' + esc(p) + '</p>').join('') + '</section>').join('');
  const nav = [['privacy', 'Privacy'], ['terms', 'Terms'], ['trademark', 'Trademark']].map(x => '<a href="/' + x[0] + '">' + x[1] + '</a>').join('');
  return '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><meta name="theme-color" content="#07090E"><title>' + esc(d.title) + ' - PiSplit</title><meta name="description" content="' + esc(d.title) + ' for PiSplit, an independent Pi Network community expense app."><link rel="icon" href="/favicon.ico" type="image/svg+xml"><style>' + CSS + '</style></head><body><header><div><b>PiSplit</b><span class="nav"><a href="/">App</a>' + nav + '</span></div></header><main><h1>' + esc(d.title) + '</h1><small>Last updated: ' + UPDATED + '</small><p>' + esc(d.intro) + '</p>' + body + '<p><small>&copy; 2026 PiSplit Contributors &middot; MIT License</small></p></main></body></html>';
}
module.exports = { page, DOCS };
