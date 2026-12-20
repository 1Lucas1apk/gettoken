import crypto from 'crypto';

// Cache em memória do segredo TOTP (reaproveitado em instâncias serverless quentes)
let currentTotpSecret = null;
let currentTotpVersion = null;
let lastSecretFetchTime = 0;
const SECRET_FETCH_INTERVAL = 60 * 60 * 1000; // 1 hora

const SECRETS_URL = "https://raw.githubusercontent.com/xyloflake/spot-secrets-go/refs/heads/main/secrets/secretDict.json";
const USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const FALLBACK_SECRET_VERSION = "61";
const FALLBACK_SECRET_DATA = [
  44, 55, 47, 42, 70, 40, 34, 114, 76, 74, 50, 111, 120,
  97, 75, 76, 94, 102, 43, 69, 49, 120, 118, 80, 64, 78
];

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Cache-Control", "no-store, max-age=0");

  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "GET") {
    return res.status(405).json({ success: false, error: "Method Not Allowed" });
  }

  const productType = req.query?.productType === "mobile-web-player"
    ? "mobile-web-player"
    : "web-player";

  const reason = (typeof req.query?.reason === "string" && req.query.reason)
    ? req.query.reason
    : (productType === "mobile-web-player" ? "transport" : "init");

  const spDc = productType === "mobile-web-player" ? process.env.SP_DC : undefined;

  try {
    let result = await fetchSpotifyToken({ productType, reason, spDc, forceRefreshSecret: false });

    // Se o Spotify retornar 400, força atualização do segredo TOTP e tenta 1 vez novamente
    if (result.status === 400) {
      result = await fetchSpotifyToken({ productType, reason, spDc, forceRefreshSecret: true });
    }

    if (!result.ok) {
      console.error("Spotify Auth Error:", result.status, result.bodyText);
      return res.status(result.status).json({
        success: false,
        error: "Failed to get Spotify token",
        details: result.bodyText
      });
    }

    return res.status(200).json(result.data);
  } catch (error) {
    console.error("Token Generation Error:", error);
    return res.status(500).json({
      success: false,
      error: error?.message || "Internal Server Error"
    });
  }
}

async function fetchSpotifyToken({ productType, reason, spDc, forceRefreshSecret }) {
  await ensureTotpSecrets(forceRefreshSecret);

  const serverTimeSec = await getServerTimeSec(spDc);
  const localTimeSec = Math.floor(Date.now() / 1000);

  const totpLocal = generateTOTP(currentTotpSecret, localTimeSec);
  const totpServer = generateTOTP(currentTotpSecret, serverTimeSec);

  const tokenUrl = new URL("https://open.spotify.com/api/token");
  tokenUrl.searchParams.append("reason", reason);
  tokenUrl.searchParams.append("productType", productType);
  tokenUrl.searchParams.append("totp", totpLocal);
  tokenUrl.searchParams.append("totpVer", currentTotpVersion || FALLBACK_SECRET_VERSION);
  tokenUrl.searchParams.append("totpServer", totpServer);

  const headers = {
    "User-Agent": USER_AGENT,
    "Origin": "https://open.spotify.com/",
    "Referer": "https://open.spotify.com/",
    "Accept": "application/json"
  };

  if (spDc) {
    headers["Cookie"] = `sp_dc=${spDc}`;
  }

  const spotifyRes = await fetch(tokenUrl.toString(), {
    method: "GET",
    headers
  });

  if (!spotifyRes.ok) {
    const bodyText = await spotifyRes.text();
    return { ok: false, status: spotifyRes.status, bodyText };
  }

  const data = await spotifyRes.json();
  return { ok: true, status: 200, data };
}

function deriveTotpSecretBuffer(secretData) {
  const mappedData = secretData.map((value, index) => value ^ ((index % 33) + 9));
  return Buffer.from(mappedData.join(""), "utf8");
}

async function ensureTotpSecrets(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && currentTotpSecret && (now - lastSecretFetchTime < SECRET_FETCH_INTERVAL)) {
    return;
  }

  try {
    const res = await fetch(SECRETS_URL);
    if (!res.ok) throw new Error("Failed to fetch secrets");
    const secrets = await res.json();
    const versions = Object.keys(secrets).map(Number);
    const newestVersion = Math.max(...versions).toString();
    const secretData = secrets[newestVersion];

    currentTotpSecret = deriveTotpSecretBuffer(secretData);
    currentTotpVersion = newestVersion;
    lastSecretFetchTime = now;
  } catch (e) {
    console.error("Error fetching secrets, using fallback:", e);
    if (!currentTotpSecret) {
      currentTotpSecret = deriveTotpSecretBuffer(FALLBACK_SECRET_DATA);
      currentTotpVersion = FALLBACK_SECRET_VERSION;
    }
  }
}

async function getServerTimeSec(spDc) {
  try {
    const headers = { "User-Agent": USER_AGENT };
    if (spDc) {
      headers["Cookie"] = `sp_dc=${spDc}`;
    }

    const res = await fetch("https://open.spotify.com/api/server-time", { headers });
    if (!res.ok) throw new Error("Failed to get server time");
    const data = await res.json();
    const raw = Number(data.serverTime);
    if (!Number.isFinite(raw)) throw new Error("Invalid serverTime");
    return raw > 1e12 ? Math.floor(raw / 1000) : Math.floor(raw);
  } catch {
    return Math.floor(Date.now() / 1000);
  }
}

function generateTOTP(secretBuffer, timeSec) {
  const step = 30;
  const counter = Math.floor(timeSec / step);
  const buf = Buffer.alloc(8);
  buf.writeBigInt64BE(BigInt(counter));
  const hmac = crypto.createHmac("sha1", secretBuffer);
  hmac.update(buf);
  const digest = hmac.digest();
  const offset = digest[digest.length - 1] & 0xf;
  const code = (
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)
  ) % 1000000;
  return code.toString().padStart(6, "0");
}
