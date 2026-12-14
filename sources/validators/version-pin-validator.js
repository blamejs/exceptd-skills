"use strict";
/**
 * sources/validators/version-pin-validator.js
 *
 * Checks pinned upstream catalog versions against their release channels:
 *
 *   - MITRE ATLAS:   GitHub releases (mitre-atlas/atlas-data)
 *   - MITRE ATT&CK:  GitHub releases (mitre-attack/attack-stix-data)
 *   - MITRE D3FEND:  https://d3fend.mitre.org/api/version.json
 *   - MITRE CWE:     the "CWE List Version" heading of the CWE download page
 *
 * D3FEND and CWE publish no GitHub releases. The CWE API reports a content
 * version that differs from the version of the published list, so the download
 * page is the source here.
 *
 * Each check returns:
 *   { pin_name, local_version, latest_version, drift: bool, source_url, error? }
 *
 * lib/prefetch.js caches the same payloads under `cache_id`, and the cache path
 * of lib/refresh-external.js reads them with `latestFromPayload`.
 *
 * Network resilience: 10s AbortController timeout per call. A failure is
 * `{ error: ... }` and never throws. Version-pin drift is REPORT-ONLY: the
 * upgrade requires audit per AGENTS.md Hard Rule #12, so refresh-external
 * surfaces these as separate findings (GitHub issue, not an auto-apply PR).
 *
 * Zero npm deps. Node stdlib only.
 */

const TIMEOUT_MS = 10_000;

const VERSION = /^\d+(?:\.\d+){1,3}$/;

// The newest entry that is neither a draft nor a prerelease.
function fromGithubReleases(payload) {
  if (!Array.isArray(payload)) return { error: "unexpected payload" };
  const stable = payload.find((r) => r && !r.draft && !r.prerelease);
  if (!stable) return { error: "no stable release found" };
  return { version: stable.tag_name, name: stable.name, published_at: stable.published_at, source_url: stable.html_url };
}

function fromVersionField(payload) {
  const version = payload && payload.version;
  if (typeof version !== "string" || !VERSION.test(version)) return { error: "no version in the payload" };
  return { version, published_at: payload.release_date || undefined };
}

function cweVersionFromPage(text) {
  const found = /CWE List Version\s+(\d+(?:\.\d+){1,3})\b/.exec(String(text));
  if (!found) throw new Error("the CWE download page names no list version");
  return { version: found[1] };
}

const githubPin = (pin_name, repo) => ({
  pin_name,
  cache_id: `${repo.replace("/", "__")}__releases`,
  url: `https://api.github.com/repos/${repo}/releases?per_page=5`,
  local_path_hint: `manifest.json — ${pin_name}`,
  read: fromGithubReleases,
});

const PINS = [
  githubPin("atlas_version", "mitre-atlas/atlas-data"),
  githubPin("attack_version", "mitre-attack/attack-stix-data"),
  {
    pin_name: "d3fend_version",
    cache_id: "d3fend__version",
    url: "https://d3fend.mitre.org/api/version.json",
    release_page: "https://d3fend.mitre.org/resources/ontology/",
    local_path_hint: "data/d3fend-catalog.json _meta.d3fend_version",
    read: fromVersionField,
  },
  {
    pin_name: "cwe_version",
    cache_id: "cwe__list_version",
    url: "https://cwe.mitre.org/data/downloads.html",
    release_page: "https://cwe.mitre.org/data/downloads.html",
    local_path_hint: "data/cwe-catalog.json _meta.cwe_version",
    // The page is HTML; this turns its text into the payload `read` expects.
    from_text: cweVersionFromPage,
    read: fromVersionField,
  },
];

function normalize(version) {
  if (version == null) return null;
  const v = String(version).trim().replace(/^v/, "");
  return v || null;
}

/**
 * Resolve the local pinned version for a given pin name.
 * @param {string} pin_name
 * @param {object} ctx - { manifest, cweCatalog, d3fendCatalog }
 */
function resolveLocalVersion(pin_name, ctx) {
  switch (pin_name) {
    case "atlas_version":
      return ctx.manifest.atlas_version;
    case "attack_version":
      return ctx.manifest.attack_version;
    case "cwe_version":
      return ctx.cweCatalog?._meta?.cwe_version || null;
    case "d3fend_version":
      return ctx.d3fendCatalog?._meta?.d3fend_version || null;
    default:
      return null;
  }
}

/** The latest version a payload names: { version, name?, published_at?, source_url } or { error, source_url }. */
function latestFromPayload(pin, payload) {
  const found = pin.read(payload);
  const version = normalize(found.version);
  const source_url = found.source_url || pin.release_page || pin.url;
  if (found.error || !version) return { error: found.error || "no version in the payload", source_url };
  return { ...found, version, source_url };
}

async function fetchLatest(pin) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), TIMEOUT_MS);
  try {
    const github = new URL(pin.url).host === "api.github.com";
    const res = await fetch(pin.url, {
      headers: {
        Accept: pin.from_text ? "text/html" : github ? "application/vnd.github+json" : "application/json",
        "User-Agent": "exceptd-security/version-pin-validator",
      },
      signal: ac.signal,
    });
    if (!res.ok) return { error: `HTTP ${res.status}`, source_url: pin.url };
    return latestFromPayload(pin, pin.from_text ? pin.from_text(await res.text()) : await res.json());
  } catch (err) {
    return { error: err.message || "fetch failed", source_url: pin.url };
  } finally {
    clearTimeout(t);
  }
}

async function checkAllPins(ctx) {
  const out = [];
  for (const pin of PINS) {
    const local = normalize(resolveLocalVersion(pin.pin_name, ctx));
    const latest = await fetchLatest(pin);
    if (latest.error) {
      out.push({
        pin_name: pin.pin_name,
        local_version: local,
        latest_version: null,
        drift: null,
        unreachable: true,
        error: latest.error,
        source_url: latest.source_url,
        local_path_hint: pin.local_path_hint,
      });
      continue;
    }
    out.push({
      pin_name: pin.pin_name,
      local_version: local,
      latest_version: latest.version,
      latest_release_name: latest.name,
      latest_published_at: latest.published_at,
      drift: local != null && local !== latest.version,
      source_url: latest.source_url,
      local_path_hint: pin.local_path_hint,
    });
  }
  return out;
}

module.exports = { checkAllPins, PINS, latestFromPayload, resolveLocalVersion, normalize };
