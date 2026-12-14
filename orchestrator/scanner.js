'use strict';

/**
 * Environment scanner: discovers host security-posture signals as structured
 * findings that dispatcher.js routes to skills.
 */

const fs = require('fs');
const path = require('path');
const os = require('os');
const { execProgram, spawnProgram } = require('../lib/program-lookup.js');

const DATA_DIR = process.env.EXCEPTD_DATA_DIR || path.join(__dirname, '..', 'data');

// CLI flags requesting air-gap (no-egress) operation. All three must be honored
// equivalently to EXCEPTD_AIR_GAP=1 on the egress path.
const AIR_GAP_FLAGS = ['--air-gap', '--offline', '--no-network'];

/**
 * True for EXCEPTD_AIR_GAP=1, `opts.airGap`, or an air-gap flag on argv. Reading
 * argv is what makes the CLI flag effective, since the scanner is reached
 * in-process from the orchestrator entry.
 */
function isAirGap(opts) {
  if (opts && opts.airGap) return true;
  if (process.env.EXCEPTD_AIR_GAP === '1') return true;
  const argv = Array.isArray(process.argv) ? process.argv : [];
  return argv.some(a => typeof a === 'string' && AIR_GAP_FLAGS.includes(a));
}

/**
 * Run all scanners and return consolidated findings. `opts.airGap` suppresses
 * the outbound TLS probe.
 *
 * Deprecated: new code calls lib/playbook-runner, which emits seven-phase
 * findings with full GRC closure; this is a safety net for non-AI operators.
 */
async function scan(opts) {
  const timestamp = new Date().toISOString();
  const findings = [];

  // Deprecation banner — surfaces via stderr so JSON consumers aren't broken.
  if (process.stderr.isTTY && !process.env.EXCEPTD_SUPPRESS_DEPRECATION) {
    process.stderr.write(
      '[scan] DEPRECATION: `exceptd scan` is legacy. Prefer `exceptd discover` + `exceptd run <playbook>` ' +
      '(seven-phase contract with full GRC closure). See AGENTS.md "Seven-phase playbook contract". ' +
      'Suppress this notice with EXCEPTD_SUPPRESS_DEPRECATION=1.\n'
    );
  }

  const host = hostInfo();
  findings.push(...kernelScan());
  findings.push(...mcpScan());
  findings.push(...cryptoScan(opts));
  findings.push(...aiApiScan());
  findings.push(...frameworkScan());

  const summary = summarize(findings);
  return { timestamp, host, findings, summary };
}

async function scanDomain(domain, opts) {
  const scanners = { kernel: kernelScan, mcp: mcpScan, crypto: cryptoScan, ai_api: aiApiScan, framework: frameworkScan };
  const fn = scanners[domain];
  if (!fn) throw new Error(`Unknown scan domain: ${domain}. Valid: ${Object.keys(scanners).join(', ')}`);
  return fn(opts);
}

function kernelScan() {
  const findings = [];
  if (os.platform() !== 'linux') return findings;

  const kernel = safeExecFile('uname', ['-r']) || 'unknown';
  const catalog = loadJson('cve-catalog.json');

  for (const [cveId, cve] of Object.entries(catalog)) {
    if (cve.type !== 'LPE' && cve.type !== 'kernel') continue;
    findings.push({
      domain: 'kernel',
      signal: 'kernel_version_detected',
      value: kernel,
      cve_id: cveId,
      rwep_score: cve.rwep_score,
      // Carried so the CSAF report emits a real cvss_v3 block rather than a
      // placeholder base_score:0.
      cvss_score: cve.cvss_score,
      cvss_vector: cve.cvss_vector,
      cisa_kev: cve.cisa_kev,
      action_required: 'Cross-reference kernel version against patched version for this CVE',
      skill_hint: 'kernel-lpe-triage',
      severity: cve.rwep_score >= 90 ? 'critical' : cve.rwep_score >= 70 ? 'high' : 'medium'
    });
  }

  return findings;
}

function mcpScan() {
  const findings = [];
  const homeDir = os.homedir();
  const platform = os.platform();

  const mcpLocations = [
    { tool: 'claude-code', paths: [path.join(homeDir, '.claude', 'settings.json')] },
    { tool: 'cursor', paths: [path.join(homeDir, '.cursor', 'mcp.json')] },
    { tool: 'vscode', paths: [
      path.join(homeDir, '.vscode', 'settings.json'),
      ...(platform === 'darwin' ? [path.join(homeDir, 'Library', 'Application Support', 'Code', 'User', 'settings.json')] : []),
      ...(platform === 'win32' ? [path.join(homeDir, 'AppData', 'Roaming', 'Code', 'User', 'settings.json')] : []),
      ...(platform === 'linux' ? [path.join(homeDir, '.config', 'Code', 'User', 'settings.json')] : [])
    ]},
    { tool: 'windsurf', paths: [path.join(homeDir, '.windsurf', 'mcp.json')] },
    { tool: 'gemini-cli', paths: [path.join(homeDir, '.gemini', 'settings.json')] }
  ];

  for (const { tool, paths } of mcpLocations) {
    for (const p of paths) {
      if (!fs.existsSync(p)) continue;
      try {
        const raw = fs.readFileSync(p, 'utf8');
        const config = JSON.parse(raw);
        const mcpServers = config.mcpServers || config.mcp?.servers || {};
        const serverList = Object.keys(mcpServers);
        if (serverList.length === 0) continue;

        for (const serverName of serverList) {
          const server = mcpServers[serverName];
          // A non-object entry would throw into the outer catch, mis-reported as
          // a whole-file parse error that drops every sibling server's finding.
          if (server === null || typeof server !== 'object' || Array.isArray(server)) {
            findings.push({
              domain: 'mcp',
              signal: 'mcp_server_malformed',
              tool,
              config_path: p,
              server_name: serverName,
              severity: 'low',
              skill_hint: 'mcp-agent-trust',
              action_required: 'MCP server entry is not an object — verify the config is well-formed'
            });
            continue;
          }
          const isSigned = server.signature !== undefined;
          const serverJson = JSON.stringify(server);
          const hasPinnedVersion = /[@#]\d+\.\d+\.\d+/.test(serverJson);

          findings.push({
            domain: 'mcp',
            signal: 'mcp_server_detected',
            tool,
            config_path: p,
            server_name: serverName,
            server_config: sanitizeConfig(server),
            signed: isSigned,
            version_pinned: hasPinnedVersion,
            severity: !isSigned ? 'high' : !hasPinnedVersion ? 'medium' : 'low',
            skill_hint: 'mcp-agent-trust',
            action_required: !isSigned
              ? 'Unsigned MCP server — verify provenance immediately'
              : !hasPinnedVersion
              ? 'MCP server version not pinned — pin to a specific version'
              : 'MCP server detected — include in security review'
          });
        }
      } catch (_) {
        findings.push({
          domain: 'mcp',
          signal: 'mcp_config_parse_error',
          tool,
          config_path: p,
          severity: 'low',
          // Routed directly, so the finding reaches mcp-agent-trust whatever the
          // domain routing table does.
          skill_hint: 'mcp-agent-trust',
          action_required: 'MCP config file exists but could not be parsed'
        });
      }
    }
  }

  return findings;
}

function cryptoScan(opts) {
  const findings = [];

  const opensslRaw = safeExecFile('openssl', ['version']);
  if (opensslRaw) {
    const match = opensslRaw.match(/OpenSSL (\d+\.\d+\.\d+)/);
    const version = match ? match[1] : 'unknown';
    const [major, minor] = version.split('.').map(Number);
    const isPqcReady = major > 3 || (major === 3 && minor >= 5);

    // Per-algo flags: the caller decides which gaps matter for its threat model.
    const pqc = probePqcAlgorithms();
    const pqcDetail = [
      `ML-KEM=${pqc.ml_kem ? 'avail' : 'missing'}`,    // FIPS 203
      `ML-DSA=${pqc.ml_dsa ? 'avail' : 'missing'}`,    // FIPS 204
      `SLH-DSA=${pqc.slh_dsa ? 'avail' : 'missing'}`,  // FIPS 205
      `FN-DSA=${pqc.fn_dsa ? 'avail' : 'missing'}`,    // FIPS 206 draft (Falcon)
      `HQC=${pqc.hqc ? 'avail' : 'missing'}`,          // alternate KEM (March 2025)
      `LMS=${pqc.lms ? 'avail' : 'missing'}`,          // RFC 8554 (firmware)
      `XMSS=${pqc.xmss ? 'avail' : 'missing'}`,        // RFC 8391
    ].join(' ');

    findings.push({
      domain: 'crypto',
      signal: 'openssl_version',
      value: version,
      pqc_ready: isPqcReady,
      pqc_algorithms: pqc,
      severity: isPqcReady && pqc.ml_kem ? 'info' : (isPqcReady ? 'medium' : 'high'),
      skill_hint: 'pqc-first',
      action_required: isPqcReady
        ? (pqc.ml_kem
          ? `OpenSSL ${version} — PQC-capable. Probed: ${pqcDetail}.`
          : `OpenSSL ${version} — claims PQC support but probe found no ML-KEM. Check provider config; may need OQS-Provider or Node 24 crypto.kemEncapsulate. Probed: ${pqcDetail}.`)
        : `OpenSSL ${version} — below 3.5. Upgrade required for PQC support (ML-KEM, ML-DSA, SLH-DSA, FN-DSA, HQC, LMS, XMSS).`
    });
  }

  // Air-gap short-circuits the outbound TLS probe; the skipped annotation makes
  // the suppression visible rather than a silent absence.
  if (isAirGap(opts)) {
    findings.push({
      domain: 'crypto',
      signal: 'tls_probe',
      probe: 'skipped (air-gap)',
      severity: 'info',
      skill_hint: 'pqc-first',
      action_required: 'Air-gap mode active — TLS probe suppressed. Run without --air-gap (and with EXCEPTD_AIR_GAP unset) to probe.'
    });
  } else {
    const target = process.env.EXCEPTD_TLS_PROBE_TARGET || 'registry.npmjs.org:443';
    const tlsProbe = probeTls(target);
    if (tlsProbe) {
      findings.push({
        domain: 'crypto',
        signal: 'tls_probe',
        value: tlsProbe,
        target,
        severity: tlsProbe.includes('TLSv1.3') ? 'info' : 'high',
        skill_hint: 'pqc-first',
        action_required: tlsProbe.includes('TLSv1.3')
          ? 'TLS 1.3 detected — verify X25519+ML-KEM-768 hybrid for HNDL-exposed connections'
          : 'TLS below 1.3 — upgrade to TLS 1.3 minimum'
      });
    }
  }

  return findings;
}

function aiApiScan() {
  const findings = [];

  const aiApiIndicators = [
    { name: 'openai', envVars: ['OPENAI_API_KEY'] },
    { name: 'anthropic', envVars: ['ANTHROPIC_API_KEY'] },
    { name: 'google-ai', envVars: ['GOOGLE_AI_API_KEY', 'GEMINI_API_KEY'] },
    { name: 'azure-openai', envVars: ['AZURE_OPENAI_API_KEY'] },
    { name: 'cohere', envVars: ['COHERE_API_KEY'] },
    { name: 'mistral', envVars: ['MISTRAL_API_KEY'] },
    { name: 'groq', envVars: ['GROQ_API_KEY'] },
    { name: 'together-ai', envVars: ['TOGETHER_API_KEY'] }
  ];

  for (const api of aiApiIndicators) {
    const detected = api.envVars.some(v => process.env[v]);
    if (!detected) continue;

    findings.push({
      domain: 'ai_api',
      signal: 'ai_api_dependency_detected',
      api_name: api.name,
      severity: 'info',
      skill_hint: 'ai-c2-detection',
      action_required: `${api.name} AI API detected — verify process-level monitoring and query anomaly alerting`
    });
  }

  const apiCount = findings.filter(f => f.signal === 'ai_api_dependency_detected').length;
  if (apiCount > 0) {
    findings.push({
      domain: 'ai_api',
      signal: 'ai_api_c2_risk_summary',
      count: apiCount,
      severity: 'medium',
      skill_hint: 'ai-c2-detection',
      action_required: `${apiCount} AI API(s) detected. Run ai-c2-detection skill to assess exposure to AI-API C2 (SesameOp).`
    });
  }

  return findings;
}

function frameworkScan() {
  const findings = [];
  const gaps = loadJson('framework-control-gaps.json');
  const openGaps = Object.entries(gaps).filter(([, g]) => g.status === 'open');

  if (openGaps.length > 0) {
    findings.push({
      domain: 'framework',
      signal: 'open_framework_gaps',
      count: openGaps.length,
      universal_gaps: openGaps.filter(([, g]) => g.framework === 'ALL').length,
      severity: 'high',
      skill_hint: 'framework-gap-analysis',
      action_required: `${openGaps.length} open control gaps — run framework-gap-analysis for your compliance scope`
    });
  }

  const kev = loadJson('cve-catalog.json');
  const kevHigh = Object.entries(kev).filter(([, c]) => c.cisa_kev && c.rwep_score >= 90);
  if (kevHigh.length > 0) {
    findings.push({
      domain: 'framework',
      signal: 'cisa_kev_high_rwep',
      items: kevHigh.map(([id, c]) => ({ id, rwep: c.rwep_score, name: c.name })),
      severity: 'critical',
      skill_hint: 'compliance-theater',
      action_required: `${kevHigh.length} CISA KEV CVEs with RWEP >= 90. Standard 30-day patch SLAs are theater for these.`
    });
  }

  return findings;
}

function hostInfo() {
  return {
    platform: os.platform(),
    arch: os.arch(),
    release: os.release(),
    hostname: os.hostname(),
    scan_user: os.userInfo().username
  };
}

function summarize(findings) {
  const byDomain = {};
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) {
    byDomain[f.domain] = (byDomain[f.domain] || 0) + 1;
    if (bySeverity[f.severity] !== undefined) bySeverity[f.severity]++;
  }
  const skills = [...new Set(findings.map(f => f.skill_hint).filter(Boolean))];
  return {
    total_findings: findings.length,
    by_domain: byDomain,
    by_severity: bySeverity,
    recommended_skills: skills,
    action_required: bySeverity.critical > 0 || bySeverity.high > 0
  };
}

function safeExecFile(cmd, args) {
  try {
    return execProgram(cmd, args, { timeout: 5000, stdio: ['pipe', 'pipe', 'pipe'] })
      .toString().trim();
  } catch (_) {
    return null;
  }
}

/**
 * Probes the runtime for PQC algorithm availability. Returns a boolean flag per
 * algorithm plus a `provider_hint` naming the surface that confirmed each one.
 */
function probePqcAlgorithms() {
  const result = {
    ml_kem: false, ml_dsa: false, slh_dsa: false,
    fn_dsa: false, hqc: false,
    frodo: false, ntru: false, mceliece: false, bike: false,
    hawk: false, mayo: false, sqisign: false, cross: false,
    uov: false, sdith: false, mirath: false, faest: false, perk: false,
    lms: false, xmss: false, hss: false,
    composite_sig: false, composite_kem: false,
    provider_hint: {},
  };
  const crypto = require('crypto');

  // Spellings Node / OpenSSL / OQS-Provider / Bouncy Castle emit. Matched only
  // against algorithm-list output, never prose, which would false-positive.
  const PATTERNS = {
    // NIST finalized
    ml_kem:        /\b(ml-?kem|kyber)\b/i,
    ml_dsa:        /\b(ml-?dsa|dilithium)\b/i,
    slh_dsa:       /\b(slh-?dsa|sphincs(?:\+|plus)?)\b/i,
    // NIST draft / alternate
    fn_dsa:        /\b(fn-?dsa|falcon-?\d{3,4})\b/i,
    hqc:           /\bhqc(-?\d+)?\b/i,
    // NIST Round-4 / niche
    frodo:         /\bfrodo(-?\d+)?(kem)?\b/i,
    ntru:          /\b(s?ntru(-?prime)?(-?\d+)?|hrss\d*|hps\d+)\b/i,
    mceliece:      /\b(classic-?)?mceliece(-?\d+)?\b/i,
    bike:          /\bbike(-?l?\d+)?\b/i,
    // NIST signature on-ramp (Round 2)
    hawk:          /\bhawk(-?\d+)?\b/i,
    mayo:          /\bmayo(-?\d+)?\b/i,
    sqisign:       /\bsqi-?sign(?:hd)?\b/i,
    cross:         /\bcross-?(rsdp|rsdpg)?-?(small|fast|balanced)?-?[lns]?\d*\b/i,
    uov:           /\b(uov|snova)(-?\d+)?\b/i,
    sdith:         /\bsd-?i?t?h(-?gf\d+)?(-?cat\d+)?\b/i,
    mirath:        /\bmirath(-?\d+)?\b/i,
    faest:         /\bfaest(-em)?(-?\d+)?\b/i,
    perk:          /\bperk-?[ls]?-?\d*\b/i,
    // Stateful hash signatures
    lms:           /\blms(?!-sha)\b/i,
    xmss:          /\bxmss(\^?mt)?\b/i,
    hss:           /\bhss(?!-sha)\b/i,
    // Composite / hybrid (IETF drafts)
    composite_sig: /\bcomposite-?(sig|signature)\b|\bhybrid-?sig\b|\b(rsa|ecdsa|eddsa)-?(\+|with)-?(ml-?dsa|dilithium|slh-?dsa|sphincs|falcon|fn-?dsa)\b/i,
    composite_kem: /\bcomposite-?kem\b|\b(x25519|x448|secp\d+)-?(\+|with)-?(ml-?kem|kyber)\b|\bml-?kem-?(\+|with)-?(x25519|x448)\b/i,
  };

  function record(algo, source) {
    if (!result[algo]) {
      result[algo] = true;
      result.provider_hint[algo] = source;
    }
  }

  // Channel 1 — Node's crypto APIs, no shellouts. crypto.kemEncapsulate is an
  // experimental ML-KEM gateway, so its presence is itself an ML-KEM signal.
  try {
    if (typeof crypto.kemEncapsulate === 'function') {
      record('ml_kem', 'node:crypto.kemEncapsulate');
    }
    const allNames = [
      ...(crypto.getCurves ? crypto.getCurves() : []),
      ...(crypto.getHashes ? crypto.getHashes() : []),
      ...(crypto.getCiphers ? crypto.getCiphers() : []),
    ];
    for (const name of allNames) {
      for (const [algo, re] of Object.entries(PATTERNS)) {
        if (re.test(name)) record(algo, `node:${name}`);
      }
    }
  } catch (_) { /* probe failure → fall through to openssl */ }

  // Channel 2 — `openssl list`: KEMs and signatures split across two commands.
  const kemList = safeExecFile('openssl', ['list', '-kem-algorithms']);
  if (kemList) {
    const kemAlgos = ['ml_kem', 'hqc', 'frodo', 'ntru', 'mceliece', 'bike', 'composite_kem'];
    for (const algo of kemAlgos) {
      if (PATTERNS[algo].test(kemList)) record(algo, 'openssl:list -kem-algorithms');
    }
  }
  const sigList = safeExecFile('openssl', ['list', '-signature-algorithms']);
  if (sigList) {
    const sigAlgos = [
      'ml_dsa', 'slh_dsa', 'fn_dsa',
      'hawk', 'mayo', 'sqisign', 'cross', 'uov', 'sdith', 'mirath', 'faest', 'perk',
      'lms', 'xmss', 'hss',
      'composite_sig',
    ];
    for (const algo of sigAlgos) {
      if (PATTERNS[algo].test(sigList)) record(algo, 'openssl:list -signature-algorithms');
    }
  }

  return result;
}

function probeTls(target) {
  // Target is "host:port"; the call site owns the env-var default.
  const t = typeof target === 'string' && target.length > 0 ? target : 'registry.npmjs.org:443';
  const result = spawnProgram('openssl', ['s_client', '-connect', t, '-brief'], {
    input: '',
    timeout: 5000,
    stdio: ['pipe', 'pipe', 'pipe']
  });
  if (result.error || result.status !== 0) return null;
  const output = (result.stdout || '').toString() + (result.stderr || '').toString();
  const match = output.match(/Protocol\s*:\s*(TLSv\d+\.\d+)/);
  return match ? match[1] : null;
}

// Key names that signal a credential value, matched at any nesting depth: MCP
// configs put real secrets inside `env` and `headers` sub-objects.
const SECRET_KEY_RE = /token|key|secret|password|credential|auth|bearer|api[-_]?key|access[-_]?key/i;

// Value shapes that look like live credentials under an innocuous key name.
const SECRET_VALUE_RES = [
  /\bsk-[A-Za-z0-9_-]{8,}/,            // OpenAI-style keys
  /\bAKIA[0-9A-Z]{12,}/,              // AWS access key id
  /\bASIA[0-9A-Z]{12,}/,             // AWS temporary access key id
  /\bgh[pousr]_[A-Za-z0-9]{20,}/,     // GitHub tokens
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/,   // Slack tokens
  /\bBearer\s+[A-Za-z0-9._-]{8,}/i,   // Authorization: Bearer ...
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+/ // JWT
];

function looksLikeSecretValue(value) {
  if (typeof value !== 'string') return false;
  return SECRET_VALUE_RES.some((re) => re.test(value));
}

// Redacts credential-shaped data at any depth so nothing emitted or persisted
// carries an operator's live secrets. Cycle-guarded.
function redactDeep(value, seen) {
  if (value === null || typeof value !== 'object') {
    return looksLikeSecretValue(value) ? '[REDACTED]' : value;
  }
  if (seen.has(value)) return '[CIRCULAR]';
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map((item) => redactDeep(item, seen));
  }

  const out = {};
  for (const key of Object.keys(value)) {
    if (SECRET_KEY_RE.test(key)) {
      out[key] = '[REDACTED]';
    } else {
      out[key] = redactDeep(value[key], seen);
    }
  }
  return out;
}

function sanitizeConfig(obj) {
  if (obj === null || typeof obj !== 'object') {
    return looksLikeSecretValue(obj) ? '[REDACTED]' : obj;
  }
  return redactDeep(obj, new Set());
}

function loadJson(filename) {
  try {
    return JSON.parse(fs.readFileSync(path.join(DATA_DIR, filename), 'utf8'));
  } catch (_) {
    return {};
  }
}

module.exports = { scan, scanDomain, sanitizeConfig, isAirGap };
