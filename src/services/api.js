const API_FALLBACK_URL = "http://127.0.0.1:8000";
let apiBaseUrl = API_FALLBACK_URL;
let apiBaseResolution;

async function isApiOrigin(origin) {
  try {
    const response = await fetch(`${origin}/`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (!response.ok) return false;
    const payload = await response.json();
    return typeof payload?.message === "string"
      && payload.message.includes("AepttasShield");
  } catch {
    return false;
  }
}

export async function resolveApiBaseUrl() {
  if (window.AEPTAS_API_URL) {
    apiBaseUrl = String(window.AEPTAS_API_URL).replace(/\/+$/, "");
    return apiBaseUrl;
  }

  if (!apiBaseResolution) {
    apiBaseResolution = (async () => {
      const candidates = [];
      const origin = window.location.origin;
      if (origin && origin !== "null") candidates.push(origin);
      if (!candidates.includes(API_FALLBACK_URL)) candidates.push(API_FALLBACK_URL);

      for (const candidate of candidates) {
        if (await isApiOrigin(candidate)) {
          apiBaseUrl = candidate;
          return apiBaseUrl;
        }
      }

      apiBaseUrl = API_FALLBACK_URL;
      return apiBaseUrl;
    })();
  }

  return apiBaseResolution;
}

async function requestJSON(base, path) {
  let response;

  try {
    response = await fetch(`${base}${path}`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
  } catch {
    const error = new Error(`${path} could not reach ${base}`);
    error.retryable = true;
    throw error;
  }

  if (!response.ok) {
    throw new Error(`${path} returned HTTP ${response.status}`);
  }

  const body = await response.text();
  try {
    return JSON.parse(body);
  } catch {
    const error = new Error(`${path} did not return JSON from ${base}`);
    error.retryable = true;
    throw error;
  }
}

export async function fetchJSON(path) {
  await resolveApiBaseUrl();

  try {
    return await requestJSON(apiBaseUrl, path);
  } catch (error) {
    if (!error.retryable || apiBaseUrl === API_FALLBACK_URL) throw error;

    console.warn(
      `${apiBaseUrl} is not serving the AepttasShield API, retrying ${path} on ${API_FALLBACK_URL}`,
    );
    const data = await requestJSON(API_FALLBACK_URL, path);
    apiBaseUrl = API_FALLBACK_URL;
    return data;
  }
}

export function getApiBaseUrl() {
  return apiBaseUrl;
}
