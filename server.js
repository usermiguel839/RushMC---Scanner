const express = require("express");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: "5mb" }));
app.use(express.static(path.join(__dirname, "public")));

const COMMON_PATHS = [
  "/",
  "/index.html",
  "/main.js",
  "/app.js",
  "/script.js",
  "/scripts.js",
  "/bundle.js",
  "/assets/index.js",
  "/assets/main.js",
  "/js/main.js",
  "/js/app.js",
  "/static/js/main.js",
  "/static/js/app.js",
  "/config.js",
  "/firebase.js",
  "/env.js",
  "/.env"
];

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function maskValue(value, type) {
  if (!value) return "oculto";

  if (type === "Discord Webhook") {
    try {
      const parts = value.split("/");
      const id = parts[5] || "id";
      const token = parts[6] || "token";
      const tokenMasked = token.length > 12
        ? token.slice(0, 6) + "..." + token.slice(-6)
        : "token_oculto";
      return `https://discord.com/api/webhooks/${id}/${tokenMasked}`;
    } catch {
      return "webhook_oculto";
    }
  }

  if (value.length <= 12) return value.slice(0, 3) + "...";
  return value.slice(0, 6) + "..." + value.slice(-6);
}

function sanitizeSensitiveText(text) {
  let safe = String(text || "");

  safe = safe.replace(
    /https?:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/(\d+)\/[A-Za-z0-9_\-]+/gi,
    "https://discord.com/api/webhooks/$1/TOKEN_OCULTO"
  );

  safe = safe.replace(
    /(?:mfa\.[\w-]{20,}|[MN][A-Za-z\d]{23,27}\.[\w-]{6,7}\.[\w-]{27,})/g,
    "DISCORD_TOKEN_OCULTO"
  );

  safe = safe.replace(
    /gh[pousr]_[A-Za-z0-9_]{30,255}/g,
    "GITHUB_TOKEN_OCULTO"
  );

  safe = safe.replace(
    /(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}/g,
    "STRIPE_KEY_OCULTA"
  );

  safe = safe.replace(
    /AIza[0-9A-Za-z\-_]{35}/g,
    "FIREBASE_KEY_OCULTA"
  );

  safe = safe.replace(
    /((?:api[_-]?key|apikey|secret|token|client[_-]?secret)\s*[:=]\s*["'`])([A-Za-z0-9_\-.]{16,})(["'`])/gi,
    "$1VALOR_OCULTO$3"
  );

  return safe;
}

function lineOf(text, index) {
  return text.slice(0, index).split(/\r\n|\r|\n/).length;
}

function contextOf(text, index, length) {
  const start = Math.max(0, index - 80);
  const end = Math.min(text.length, index + length + 80);
  const rawContext = text.slice(start, end).replace(/\s+/g, " ").trim();
  return sanitizeSensitiveText(rawContext);
}

const DETECTORS = [
  {
    type: "Discord Webhook",
    severity: "crítico",
    regex: /https?:\/\/(?:canary\.|ptb\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_\-]+/gi,
    advice: "Apague esse webhook no Discord e crie outro. Nunca deixe webhook no front-end."
  },
  {
    type: "Discord Bot Token",
    severity: "crítico",
    regex: /(?:mfa\.[\w-]{20,}|[MN][A-Za-z\d]{23,27}\.[\w-]{6,7}\.[\w-]{27,})/g,
    advice: "Regere o token do bot imediatamente no Discord Developer Portal."
  },
  {
    type: "GitHub Token",
    severity: "alto",
    regex: /gh[pousr]_[A-Za-z0-9_]{30,255}/g,
    advice: "Revogue esse token no GitHub e mova a chave para variáveis de ambiente."
  },
  {
    type: "Stripe Key",
    severity: "alto",
    regex: /(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{20,}/g,
    advice: "Chaves secretas sk_ nunca devem aparecer no navegador. Revogue e use backend."
  },
  {
    type: "Firebase API Key",
    severity: "médio",
    regex: /AIza[0-9A-Za-z\-_]{35}/g,
    advice: "Firebase API Key não é sempre segredo, mas revise as regras do Firestore/Storage."
  },
  {
    type: "Possível API Key",
    severity: "médio",
    regex: /(?:api[_-]?key|apikey|secret|token|client[_-]?secret)\s*[:=]\s*["'`][A-Za-z0-9_\-.]{16,}["'`]/gi,
    advice: "Confira se essa chave pode ser pública. Se for segredo, revogue e mova para o backend."
  }
];

function scanText(text, source = "código colado") {
  const results = [];
  const seen = new Set();

  for (const detector of DETECTORS) {
    let match;
    detector.regex.lastIndex = 0;

    while ((match = detector.regex.exec(text)) !== null) {
      const raw = match[0];
      const fingerprint = sha256(raw).slice(0, 16);
      const key = `${detector.type}:${fingerprint}:${source}`;

      if (seen.has(key)) continue;
      seen.add(key);

      results.push({
        type: detector.type,
        severity: detector.severity,
        masked: maskValue(raw, detector.type),
        fingerprint,
        line: lineOf(text, match.index),
        source,
        context: contextOf(text, match.index, raw.length),
        advice: detector.advice
      });
    }
  }

  return results;
}

function isSafeHttpUrl(rawUrl) {
  try {
    const url = new URL(rawUrl);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

function joinUrl(baseUrl, itemPath) {
  const url = new URL(baseUrl);
  if (itemPath === "/") return url.origin + "/";
  return url.origin + itemPath;
}

async function fetchText(target) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);

  try {
    const response = await fetch(target, {
      signal: controller.signal,
      redirect: "follow",
      headers: {
        "User-Agent": "RushScanner Defensive Scanner"
      }
    });

    const text = await response.text();

    return {
      ok: true,
      status: response.status,
      contentType: response.headers.get("content-type") || "",
      text
    };
  } finally {
    clearTimeout(timeout);
  }
}

app.post("/api/scan-code", (req, res) => {
  const code = String(req.body.code || "");
  if (!code.trim()) {
    return res.status(400).json({ error: "Cole algum código para escanear." });
  }

  const results = scanText(code, "código colado");

  res.json({
    ok: true,
    type: "code",
    scanned: 1,
    count: results.length,
    results
  });
});

app.post("/api/scan-url", async (req, res) => {
  const target = String(req.body.url || "").trim();
  const deep = Boolean(req.body.deep);

  if (!isSafeHttpUrl(target)) {
    return res.status(400).json({ error: "URL inválida. Use http:// ou https://." });
  }

  try {
    const urlsToScan = deep ? COMMON_PATHS.map(p => joinUrl(target, p)) : [target];
    const allResults = [];
    const scannedFiles = [];

    for (const url of urlsToScan) {
      try {
        const fetched = await fetchText(url);

        scannedFiles.push({
          url,
          status: fetched.status,
          contentType: fetched.contentType
        });

        if (fetched.status >= 200 && fetched.status < 400) {
          allResults.push(...scanText(fetched.text, url));
        }
      } catch {
        scannedFiles.push({
          url,
          status: "erro",
          contentType: ""
        });
      }
    }

    const deduped = [];
    const seen = new Set();

    for (const item of allResults) {
      const key = `${item.type}:${item.fingerprint}:${item.source}`;
      if (!seen.has(key)) {
        seen.add(key);
        deduped.push(item);
      }
    }

    res.json({
      ok: true,
      type: "url",
      url: target,
      deep,
      scanned: scannedFiles.length,
      scannedFiles,
      count: deduped.length,
      results: deduped
    });
  } catch {
    res.status(500).json({
      error: "Não consegui acessar essa URL. O site pode estar bloqueando requisições, fora do ar ou demorando muito."
    });
  }
});

app.listen(PORT, () => {
  console.log(`✅ RushScanner rodando em http://localhost:${PORT}`);
});