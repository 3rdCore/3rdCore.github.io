#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = ["cryptography"]
# ///
"""
Encrypts guide-recherche.src.html into a password-protected guide-recherche.html
using AES-256-GCM with a key derived via PBKDF2-HMAC-SHA256 (600,000 iterations).

Usage:
    uv run encrypt_guide.py
    uv run encrypt_guide.py --password "VotreMotDePasse"
"""

from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DEFAULT_SOURCE = Path("guide-recherche.src.html")
DEFAULT_OUTPUT = Path("guide-recherche.html")
DEFAULT_ITERATIONS = 600_000

START_MARKER = "<!-- GUIDE-CONTENT-START -->"
END_MARKER = "<!-- GUIDE-CONTENT-END -->"


def extract_head(source_html: str) -> str:
    match = re.search(r"<head\b[^>]*>(.*?)</head>", source_html, flags=re.IGNORECASE | re.DOTALL)
    if not match:
        raise ValueError("Impossible de trouver la balise <head> dans le fichier source.")
    return match.group(1).strip()


def extract_guide_content(source_html: str) -> str:
    start_idx = source_html.find(START_MARKER)
    end_idx = source_html.find(END_MARKER)
    if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
        return source_html[start_idx + len(START_MARKER) : end_idx].strip()

    # Fallback: locate the main <div style="padding: 2.5%"> container
    open_match = re.search(r'<div\s+style="padding:\s*2\.5%"\s*>', source_html, flags=re.IGNORECASE)
    if not open_match:
        raise ValueError(
            f"Impossible de trouver les marqueurs {START_MARKER}/{END_MARKER} "
            'ni <div style="padding: 2.5%"> dans le fichier source.'
        )

    pos = open_match.end()
    depth = 1
    token_re = re.compile(r"<(/?)div\b[^>]*>", flags=re.IGNORECASE)
    for token in token_re.finditer(source_html, pos):
        if token.group(1) == "/":
            depth -= 1
            if depth == 0:
                return source_html[pos : token.start()].strip()
        else:
            depth += 1

    raise ValueError('Balise fermante </div> introuvable pour <div style="padding: 2.5%">.')


def encrypt_html(plaintext_html: str, password: str, iterations: int) -> dict[str, object]:
    salt = os.urandom(16)
    iv = os.urandom(12)

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    key = kdf.derive(password.encode("utf-8"))
    ciphertext = AESGCM(key).encrypt(iv, plaintext_html.encode("utf-8"), None)

    return {
        "v": 1,
        "iter": iterations,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "data": base64.b64encode(ciphertext).decode("ascii"),
    }


def build_protected_html(head_inner: str, payload: dict[str, object]) -> str:
    payload_json = json.dumps(payload, separators=(",", ":"))

    return f"""<!doctype html>
<html lang="fr">
  <head>
{head_inner}
    <style>
      .lock-wrapper {{
        max-width: 440px;
        margin: 48px auto 64px auto;
        padding: 32px 28px;
        background: #ffffff;
        border: 1px solid #e6dcef;
        border-radius: 14px;
        box-shadow: 0 8px 28px rgba(102, 46, 125, 0.1);
        text-align: center;
      }}
      .lock-icon {{
        width: 54px;
        height: 54px;
        margin: 0 auto 16px auto;
        border-radius: 50%;
        background: #f5f0f7;
        color: #662e7d;
        display: flex;
        align-items: center;
        justify-content: center;
      }}
      .lock-title {{
        margin: 0 0 8px 0;
        font-size: 22px;
        font-weight: 700;
        color: #2c1e33;
      }}
      .lock-subtitle {{
        margin: 0 0 22px 0;
        font-size: 14px;
        line-height: 1.5;
        color: #5a5260;
      }}
      .lock-form {{
        display: flex;
        flex-direction: column;
        gap: 12px;
      }}
      .lock-input-group {{
        position: relative;
        display: flex;
        align-items: center;
      }}
      .lock-input {{
        width: 100%;
        padding: 11px 42px 11px 14px;
        font-family: "Lato", Verdana, Helvetica, sans-serif;
        font-size: 15px;
        color: #222;
        background: #fbf9fc;
        border: 1.5px solid #d5c5df;
        border-radius: 8px;
        outline: none;
        transition: border-color 0.2s ease, box-shadow 0.2s ease;
      }}
      .lock-input:focus {{
        border-color: #662e7d;
        background: #ffffff;
        box-shadow: 0 0 0 3px rgba(102, 46, 125, 0.14);
      }}
      .lock-toggle-btn {{
        position: absolute;
        right: 8px;
        background: transparent;
        border: none;
        padding: 6px;
        cursor: pointer;
        color: #662e7d;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        border-radius: 6px;
        opacity: 0.75;
      }}
      .lock-toggle-btn:hover {{
        opacity: 1;
        background: #f5f0f7;
      }}
      .lock-submit {{
        padding: 11px 18px;
        font-family: "Lato", Verdana, Helvetica, sans-serif;
        font-size: 15px;
        font-weight: 700;
        color: #ffffff;
        background: #662e7d;
        border: none;
        border-radius: 8px;
        cursor: pointer;
        transition: background 0.2s ease, transform 0.1s ease, opacity 0.2s ease;
      }}
      .lock-submit:hover:not(:disabled) {{
        background: #522366;
      }}
      .lock-submit:active:not(:disabled) {{
        transform: translateY(1px);
      }}
      .lock-submit:disabled {{
        opacity: 0.65;
        cursor: wait;
      }}
      .lock-error {{
        display: none;
        margin: 4px 0 0 0;
        padding: 9px 12px;
        font-size: 13.5px;
        color: #8b1e24;
        background: #fdf0f1;
        border: 1px solid #f2c6c9;
        border-radius: 8px;
      }}
      .lock-error.visible {{
        display: block;
      }}
      .lock-wrapper.shake {{
        animation: lockShake 0.35s ease;
      }}
      @keyframes lockShake {{
        0%, 100% {{ transform: translateX(0); }}
        20% {{ transform: translateX(-6px); }}
        40% {{ transform: translateX(6px); }}
        60% {{ transform: translateX(-4px); }}
        80% {{ transform: translateX(4px); }}
      }}
      .lock-action-btn {{
        display: inline-flex;
        align-items: center;
        gap: 4px;
        margin-right: 10px;
        padding: 3px 9px;
        font-family: "Lato", Verdana, Helvetica, sans-serif;
        font-size: 12px;
        color: #662e7d;
        background: #f5f0f7;
        border: 1px solid #dfd0e8;
        border-radius: 6px;
        cursor: pointer;
        vertical-align: middle;
        transition: background 0.2s ease, color 0.2s ease;
      }}
      .lock-action-btn:hover {{
        background: #662e7d;
        color: #ffffff;
      }}
    </style>
  </head>

  <body style="background-color: #ffffff">
    <table class="page-wrapper">
      <tbody>
        <tr>
          <td style="padding: 0">
            <p style="text-align: center; margin: 0">
              <a href="index.html"
                ><img
                  src="images/mila_full.jpg"
                  alt="banner"
                  style="width: 100%; display: block"
              /></a>
            </p>

            <table class="content-wrapper">
              <tbody>
                <tr>
                  <td style="padding: 0">
                    <nav>
                      <table id="nav-table">
                        <tbody>
                          <tr>
                            <td>
                              <a href="index.html" target="_self">Home</a>
                            </td>
                            <td>
                              <a href="guide-recherche.html" target="_self"
                                >Guide</a
                              >
                            </td>
                            <td><a href="fun.html" target="_self">Fun</a></td>
                          </tr>
                        </tbody>
                      </table>
                    </nav>

                    <div id="guide-content-root" style="padding: 2.5%">
                      <div id="lock-card" class="lock-wrapper">
                        <div class="lock-icon" aria-hidden="true">
                          <svg
                            width="26"
                            height="26"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                          >
                            <rect
                              x="3"
                              y="11"
                              width="18"
                              height="11"
                              rx="2"
                              ry="2"
                            ></rect>
                            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
                          </svg>
                        </div>
                        <h1 class="lock-title">Acc&egrave;s prot&eacute;g&eacute;</h1>
                        <p class="lock-subtitle">
                          Ce guide est prot&eacute;g&eacute; par mot de passe.
                          Entrez le mot de passe pour d&eacute;chiffrer et
                          consulter la page.
                        </p>
                        <form id="lock-form" class="lock-form" autocomplete="off">
                          <div class="lock-input-group">
                            <input
                              id="lock-password"
                              class="lock-input"
                              type="password"
                              placeholder="Mot de passe"
                              aria-label="Mot de passe"
                              required
                              autofocus
                            />
                            <button
                              id="lock-toggle-pw"
                              class="lock-toggle-btn"
                              type="button"
                              aria-label="Afficher le mot de passe"
                              title="Afficher / masquer"
                            >
                              <svg
                                id="eye-icon"
                                width="18"
                                height="18"
                                viewBox="0 0 24 24"
                                fill="none"
                                stroke="currentColor"
                                stroke-width="2"
                                stroke-linecap="round"
                                stroke-linejoin="round"
                              >
                                <path
                                  d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"
                                ></path>
                                <circle cx="12" cy="12" r="3"></circle>
                              </svg>
                            </button>
                          </div>
                          <button
                            id="lock-submit"
                            class="lock-submit"
                            type="submit"
                          >
                            D&eacute;verrouiller
                          </button>
                          <p
                            id="lock-error"
                            class="lock-error"
                            role="alert"
                            aria-live="polite"
                          ></p>
                        </form>
                      </div>
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </td>
        </tr>
      </tbody>
    </table>

    <script id="encrypted-guide" type="application/json">{payload_json}</script>
    <script>
      (function () {{
        const SESSION_KEY = "guide_recherche_key_v1";

        function base64ToBytes(b64) {{
          const bin = atob(b64);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) {{
            bytes[i] = bin.charCodeAt(i);
          }}
          return bytes;
        }}

        function bytesToBase64(bytes) {{
          let bin = "";
          for (let i = 0; i < bytes.length; i++) {{
            bin += String.fromCharCode(bytes[i]);
          }}
          return btoa(bin);
        }}

        async function deriveKey(password, saltBytes, iterations) {{
          const enc = new TextEncoder();
          const keyMaterial = await crypto.subtle.importKey(
            "raw",
            enc.encode(password),
            "PBKDF2",
            false,
            ["deriveKey"],
          );
          return crypto.subtle.deriveKey(
            {{
              name: "PBKDF2",
              salt: saltBytes,
              iterations: iterations,
              hash: "SHA-256",
            }},
            keyMaterial,
            {{ name: "AES-GCM", length: 256 }},
            true,
            ["decrypt"],
          );
        }}

        async function decryptWithKey(aesKey, ivBytes, cipherBytes) {{
          const plainBuffer = await crypto.subtle.decrypt(
            {{ name: "AES-GCM", iv: ivBytes }},
            aesKey,
            cipherBytes,
          );
          return new TextDecoder("utf-8").decode(plainBuffer);
        }}

        function initGuideUI() {{
          document.documentElement.style.scrollBehavior = "smooth";

          const existingSide = document.querySelector(".toc-side");
          if (existingSide) existingSide.remove();

          const tocBox = document.querySelector(".toc-box");
          if (!tocBox) return;

          // Create floating side TOC (compact) and append to body
          const side = document.createElement("nav");
          side.className = "toc-side";
          side.innerHTML = tocBox.innerHTML;
          document.body.appendChild(side);

          const getLinks = () =>
            Array.from(document.querySelectorAll(".toc-box a, .toc-side a"));

          const tocLinks = Array.from(document.querySelectorAll(".toc-box a"));
          const headingIds = tocLinks
            .map((a) => a.getAttribute("href"))
            .filter((h) => h && h.startsWith("#"))
            .map((h) => h.slice(1));

          const headings = headingIds
            .map((id) => document.getElementById(id))
            .filter(Boolean);

          const clearActive = () =>
            getLinks().forEach((l) => l.classList.remove("active"));

          const offset = 120;
          function setActiveById(id) {{
            clearActive();
            const sel = `.toc-box a[href="#${{id}}"], .toc-side a[href="#${{id}}"]`;
            document
              .querySelectorAll(sel)
              .forEach((el) => el.classList.add("active"));
          }}

          function updateActive() {{
            if (!headings.length) return;
            let current = null;
            for (let i = 0; i < headings.length; i++) {{
              const r = headings[i].getBoundingClientRect();
              if (r.top - offset <= 0) current = headings[i];
            }}
            if (!current) current = headings[0];
            if (current && current.id) setActiveById(current.id);
          }}

          updateActive();

          const stickyH2El = document.querySelector(".sticky-h2");
          const stickyH3El = document.querySelector(".sticky-h3");
          const h2s = Array.from(
            document.querySelectorAll("h2.section-heading[id]"),
          );
          const h3s = Array.from(
            document.querySelectorAll("h3.subsection-heading[id]"),
          );

          function updateSticky() {{
            if (!stickyH2El) return;
            const headerEl = document.getElementById("sticky-headers");
            const headerHeight = headerEl
              ? Math.round(headerEl.getBoundingClientRect().height)
              : 0;
            const offsetTop = headerHeight > 0 ? headerHeight - 35 : 10;

            let currentH2 = null;
            for (let i = 0; i < h2s.length; i++) {{
              const r = h2s[i].getBoundingClientRect();
              if (r.top - offsetTop <= 0) currentH2 = h2s[i];
            }}

            if (!currentH2) {{
              stickyH2El.textContent = "";
              stickyH3El.textContent = "";
              if (headerEl) {{
                headerEl.classList.remove("visible");
                headerEl.setAttribute("aria-hidden", "true");
              }}
              return;
            }}

            stickyH2El.textContent = currentH2.textContent.trim();

            if (
              headerEl &&
              currentH2.getBoundingClientRect().top - offsetTop <= 0
            ) {{
              headerEl.classList.add("visible");
              headerEl.setAttribute("aria-hidden", "false");
            }} else if (headerEl) {{
              headerEl.classList.remove("visible");
              headerEl.setAttribute("aria-hidden", "true");
            }}

            let currentH3 = null;
            for (let i = 0; i < h3s.length; i++) {{
              const h = h3s[i];
              const hRect = h.getBoundingClientRect();
              const h2Rect = currentH2.getBoundingClientRect();
              if (
                hRect.top - offsetTop <= 0 &&
                hRect.top > h2Rect.top - 100
              ) {{
                currentH3 = h;
              }}
            }}

            if (currentH3) {{
              stickyH3El.textContent = currentH3.textContent.trim();
              stickyH3El.style.display = "block";
            }} else {{
              stickyH3El.textContent = "";
              stickyH3El.style.display = "none";
            }}
          }}

          window.addEventListener(
            "scroll",
            function () {{
              updateActive();
              updateSticky();
            }},
            {{ passive: true }},
          );
          window.addEventListener("resize", function () {{
            updateActive();
            updateSticky();
          }});
          updateSticky();

          let scrollTimer = null;
          const sideEl = side;
          const targetSection =
            document.querySelector("h2.section-heading[id]") || tocBox;

          const showSide = () => {{
            if (window.innerWidth <= 900) return;
            const targetRect = targetSection.getBoundingClientRect();
            if (targetRect.top < 0) {{
              sideEl.classList.add("visible");
            }} else {{
              sideEl.classList.remove("visible");
            }}
          }};

          window.addEventListener("scroll", showSide, {{ passive: true }});
          showSide();

          getLinks().forEach((link) =>
            link.addEventListener("focus", () =>
              sideEl.classList.add("visible"),
            ),
          );

          getLinks().forEach((link) =>
            link.addEventListener("click", () => {{
              if (window.innerWidth <= 900) return;
              sideEl.classList.add("visible");
              if (scrollTimer) clearTimeout(scrollTimer);
              scrollTimer = setTimeout(
                () => sideEl.classList.remove("visible"),
                2000,
              );
            }}),
          );
        }}

        function mountDecryptedGuide(html) {{
          const root = document.getElementById("guide-content-root");
          root.innerHTML = html;

          // Execute any inline <script> tags inside the decrypted content
          const scripts = Array.from(root.querySelectorAll("script"));
          scripts.forEach((oldScript) => {{
            const newScript = document.createElement("script");
            Array.from(oldScript.attributes).forEach((attr) =>
              newScript.setAttribute(attr.name, attr.value),
            );
            newScript.textContent = oldScript.textContent;
            oldScript.parentNode.replaceChild(newScript, oldScript);
          }});

          // Add a discreet lock button next to the language toggle
          const langToggle = root.querySelector(".lang-toggle");
          if (langToggle && langToggle.parentNode) {{
            const lockBtn = document.createElement("button");
            lockBtn.type = "button";
            lockBtn.className = "lock-action-btn";
            lockBtn.textContent = "Verrouiller";
            lockBtn.title = "Verrouiller la page";
            lockBtn.addEventListener("click", function () {{
              try {{
                sessionStorage.removeItem(SESSION_KEY);
              }} catch (_) {{}}
              window.location.reload();
            }});
            langToggle.parentNode.insertBefore(lockBtn, langToggle);
          }}

          initGuideUI();

          if (window.location.hash) {{
            const target = document.getElementById(
              decodeURIComponent(window.location.hash.slice(1)),
            );
            if (target) {{
              target.scrollIntoView({{ behavior: "smooth" }});
            }}
          }}
        }}

        document.addEventListener("DOMContentLoaded", async function () {{
          const payloadEl = document.getElementById("encrypted-guide");
          const form = document.getElementById("lock-form");
          const passwordInput = document.getElementById("lock-password");
          const submitBtn = document.getElementById("lock-submit");
          const errorEl = document.getElementById("lock-error");
          const lockCard = document.getElementById("lock-card");
          const toggleBtn = document.getElementById("lock-toggle-pw");

          function showError(msg) {{
            errorEl.textContent = msg;
            errorEl.classList.add("visible");
          }}

          if (!window.crypto || !window.crypto.subtle) {{
            showError(
              "Le d\\u00e9chiffrement n\\u00e9cessite une connexion s\\u00e9curis\\u00e9e (HTTPS ou localhost). Cela fonctionne automatiquement sur GitHub Pages.",
            );
            submitBtn.disabled = true;
            return;
          }}

          const payload = JSON.parse(payloadEl.textContent);
          const saltBytes = base64ToBytes(payload.salt);
          const ivBytes = base64ToBytes(payload.iv);
          const cipherBytes = base64ToBytes(payload.data);

          // Try unlocking from sessionStorage (same tab session)
          try {{
            const cachedKeyB64 = sessionStorage.getItem(SESSION_KEY);
            if (cachedKeyB64) {{
              const rawKey = base64ToBytes(cachedKeyB64);
              const aesKey = await crypto.subtle.importKey(
                "raw",
                rawKey,
                {{ name: "AES-GCM" }},
                false,
                ["decrypt"],
              );
              const html = await decryptWithKey(aesKey, ivBytes, cipherBytes);
              mountDecryptedGuide(html);
              return;
            }}
          }} catch (_) {{
            try {{
              sessionStorage.removeItem(SESSION_KEY);
            }} catch (_) {{}}
          }}

          toggleBtn.addEventListener("click", function () {{
            const isHidden = passwordInput.type === "password";
            passwordInput.type = isHidden ? "text" : "password";
            toggleBtn.setAttribute(
              "aria-label",
              isHidden
                ? "Masquer le mot de passe"
                : "Afficher le mot de passe",
            );
            passwordInput.focus();
          }});

          form.addEventListener("submit", async function (e) {{
            e.preventDefault();
            errorEl.classList.remove("visible");
            const password = passwordInput.value;
            if (!password) return;

            submitBtn.disabled = true;
            submitBtn.textContent = "D\\u00e9chiffrement\\u2026";

            try {{
              const aesKey = await deriveKey(
                password,
                saltBytes,
                payload.iter,
              );
              const html = await decryptWithKey(aesKey, ivBytes, cipherBytes);
              try {{
                const rawKey = new Uint8Array(
                  await crypto.subtle.exportKey("raw", aesKey),
                );
                sessionStorage.setItem(SESSION_KEY, bytesToBase64(rawKey));
              }} catch (_) {{}}
              mountDecryptedGuide(html);
            }} catch (_) {{
              showError("Mot de passe incorrect.");
              lockCard.classList.remove("shake");
              void lockCard.offsetWidth;
              lockCard.classList.add("shake");
              submitBtn.disabled = false;
              submitBtn.textContent = "D\\u00e9verrouiller";
              passwordInput.select();
              passwordInput.focus();
            }}
          }});
        }});
      }})();
    </script>
  </body>
</html>
"""


def check_git_ignored(source_path: Path) -> None:
    try:
        res = subprocess.run(
            ["git", "check-ignore", "-q", str(source_path)],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if res.returncode != 0:
            print(
                f"ATTENTION : {source_path} n'est pas ignoré par .gitignore ! "
                "Ajoutez-le à .gitignore avant de commit/push.",
                file=sys.stderr,
            )
    except FileNotFoundError:
        pass


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Chiffre le guide de recherche d'emploi (AES-256-GCM + PBKDF2)."
    )
    parser.add_argument(
        "--source",
        type=Path,
        default=DEFAULT_SOURCE,
        help=f"Fichier HTML source en clair (défaut : {DEFAULT_SOURCE})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help=f"Fichier HTML chiffré de sortie (défaut : {DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--password",
        type=str,
        default=None,
        help="Mot de passe (sinon variable GUIDE_PASSWORD ou saisie interactive)",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"Itérations PBKDF2-SHA256 (défaut : {DEFAULT_ITERATIONS})",
    )
    args = parser.parse_args()

    if not args.source.exists():
        print(f"Erreur : fichier source introuvable : {args.source}", file=sys.stderr)
        return 1

    password = args.password if args.password is not None else os.environ.get("GUIDE_PASSWORD")
    if password is None:
        password = getpass.getpass("Mot de passe : ")
        confirm = getpass.getpass("Confirmez le mot de passe : ")
        if password != confirm:
            print("Erreur : les mots de passe ne correspondent pas.", file=sys.stderr)
            return 1

    if not password:
        print("Erreur : le mot de passe ne peut pas être vide.", file=sys.stderr)
        return 1

    source_html = args.source.read_text(encoding="utf-8")
    head_inner = extract_head(source_html)
    guide_content = extract_guide_content(source_html)

    payload = encrypt_html(guide_content, password, args.iterations)
    protected_html = build_protected_html(head_inner, payload)
    args.output.write_text(protected_html, encoding="utf-8")

    check_git_ignored(args.source)
    print(
        f"OK : {args.source} chiffré dans {args.output} "
        f"(AES-256-GCM, PBKDF2-SHA256 {args.iterations:,} itérations)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
