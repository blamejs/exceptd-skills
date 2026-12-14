---
name: ai-c2-detection
version: "1.0.0"
description: Detect adversary abuse of AI APIs, including covert C2 (SesameOp) and malware that queries an LLM at run time (PROMPTFLUX, PROMPTSTEAL), with a response playbook
triggers:
  - ai c2
  - ai command and control
  - sesameop
  - promptflux
  - promptsteal
  - ai api abuse
  - llm c2
  - covert channel ai
  - aml.t0096
data_deps:
  - cve-catalog.json
  - d3fend-catalog.json
  - framework-control-gaps.json
  - rfc-references.json
atlas_refs:
  - AML.T0096
  - AML.T0016
attack_refs:
  - T1071
  - T1102
  - T1568
framework_gaps:
  - NIST-800-53-SI-3
  - NIST-800-53-SC-7
  - ISO-27001-2022-A.8.16
  - SOC2-CC7-anomaly-detection
  - NIS2-Art21-incident-handling
  - UK-CAF-C1
  - AU-Essential-8-App-Hardening
cwe_refs:
  - CWE-918
rfc_refs:
  - RFC-8446
  - RFC-9180
  - RFC-9458
  - RFC-9421
  - RFC-9114
  - RFC-9000
d3fend_refs:
  - D3-CA
  - D3-CSPP
  - D3-DNRA
  - D3-NI
  - D3-NTA
  - D3-NTPM
last_threat_review: "2026-12-14"
---

# AI C2 Detection

## Threat Context (mid-2026)

Adversary use of AI is now documented in operations. GTIG tracked 90 zero-days exploited in the wild in 2025 and expects adversaries to use AI to speed up reconnaissance, vulnerability discovery and exploit development. On 2026-05-11 it reported the first zero-day exploit that it believes was developed with AI, a two-factor authentication bypass that needs valid user credentials; GTIG says its discovery may have prevented the planned mass exploitation. Attackers also use AI service infrastructure as a C2 channel; CTID Secure AI v2 (2026-05-06, replaces v1) treats AI-API C2 detection as an in-scope control class.

### SesameOp — AI APIs as Covert C2 (ATLAS AML.T0096)

Microsoft DART found the SesameOp backdoor in July 2025 during one incident response engagement and published it on 2025-11-03. It is the reference case for an attacker using an AI service API as a covert C2 channel. The backdoor is a .NET program that uses the OpenAI Assistants API as storage and relay. It does not call a model.

**Technical pattern:**
```
Compromised host             OpenAI Assistants API             Operator
      |                              |                             |
      |                              |  Assistant + thread message |
      |                              |<----------------------------|  Encrypted command staged
      |  List vector stores          |                             |
      |  List Assistants             |                             |
      |----------------------------->|                             |  Assistant description field:
      |                              |                             |  SLEEP, Payload or Result
      |  Read thread message         |                             |
      |<-----------------------------|                             |  Command decrypted, run on host
      |  Post new thread message     |                             |
      |----------------------------->|                             |  Compressed, encrypted result
      |                              |                             |
```

The malware on the compromised host:
1. Calls the OpenAI API with a hardcoded API key and lists vector stores and Assistants
2. Reads the Assistant's description field, which signals SLEEP, Payload or Result
3. Fetches the encrypted command from a thread message, decrypts it, and runs it locally
4. Posts the compressed and encrypted result as a new thread message

The AI service only stores and relays the messages. The attacker does not need separate C2 infrastructure.

**Why traditional C2 detection fails:**
- No DGA (domain generation algorithm): the endpoint is a legitimate, well-known AI service
- No unusual TLS certificates: the certificate is the AI provider's own
- No payload size anomaly in the traffic layer: request and response sizes vary widely for legitimate workloads
- No protocol anomaly: standard HTTPS REST API calls
- No reputation signal: blocking the endpoint blocks legitimate AI usage
- No prompt or completion: controls that inspect only model calls do not see the channel

The detection surfaces are:
1. Process: what process is making the AI API call? Is it expected to use AI APIs?
2. Behavioral: does this host/process/user normally make AI API calls? Is the pattern consistent with legitimate usage?
3. Endpoint and content: does the process call the Assistants, threads and vector store endpoints without starting a model run? Is the message content encoded or high-entropy? (requires TLS inspection)
4. Correlation: do AI API calls correlate with file access, lateral movement, or other attack-indicative activity?

---

### PROMPTFLUX Malware Family

PROMPTFLUX (GTIG, November 2025) is an experimental VBScript dropper that asks the Gemini API to rewrite its own source code. GTIG describes it as in development or testing, says its current state does not demonstrate an ability to compromise a victim network or device, and does not attribute it to an actor. It uses the AI API to change its own code, not as a command channel.

**Execution pattern:**
1. The script decodes and runs an embedded decoy installer to mask its activity
2. It sends a POST request to the Gemini API with a hard-coded API key
3. The prompt asks the model for VBScript obfuscation and evasion code; one variant asks for a rewrite of the entire source every hour
4. It saves the new version to the Startup folder for persistence

**Detection signature (behavioral, not content):**
- A script host (`wscript.exe`, `cscript.exe`) or another process that is not a known AI-using application making AI API calls
- AI API calls at a fixed interval from the same process, for example once an hour
- AI API calls followed by a new or changed script in the Startup folder
- LLM query content that contains the full source of a script and asks for an obfuscated version

**Why SI-3 (Malicious Code Protection) fails:**
SI-3 requires malicious code protection mechanisms that "detect and eradicate malicious code." A dropper that has a model rewrite its source changes its static signature with each rewrite. SI-3 that depends on static signatures gives little protection against this design; behavioral detection of the AI API call and the Startup folder write is needed.

---

### PROMPTSTEAL Malware Family

PROMPTSTEAL (reported by CERT-UA as LAMEHUG) is a Python data miner that APT28 used against Ukraine in 2025. It asks a model to write the commands that it runs, and it sends the collected data to a server the actor controls. The AI API generates commands; it is not the exfiltration channel.

**Execution pattern:**
1. The malware poses as an image generation program
2. It queries Qwen2.5-Coder-32B-Instruct through the Hugging Face API for one-line Windows commands
3. The first prompt asks for commands that collect computer, process, service, network and AD domain information
4. The second prompt asks for commands that copy Office, PDF and text documents from the Documents, Downloads and Desktop folders to one directory
5. It runs the returned commands without review
6. It sends the output to a server the actor controls

The commands are not in the binary, so static analysis of the sample does not show them.

**Detection:**
- Calls to LLM APIs, including the Hugging Face API, from processes with no business reason to make them
- An LLM API call followed within minutes by system discovery commands or bulk document copies from the same process tree
- AI prompts that ask for one-line Windows commands to collect system information or copy documents

---

## Framework Lag Declaration

| Framework | Control | Why It Fails |
|---|---|---|
| NIST 800-53 SI-3 | Malicious Code Protection | Signature/behavioral detection for known malware. A dropper that asks a model to rewrite its source (PROMPTFLUX, experimental) changes its static signature with each rewrite, and commands that a model writes at run time (PROMPTSTEAL) are not in the sample. |
| NIST 800-53 SC-7 | Boundary Protection | Egress controls block unauthorized destinations. AI API endpoints (api.openai.com, api.anthropic.com, generativelanguage.googleapis.com) are not unauthorized — they are commonly whitelisted for legitimate use. SC-7 cannot distinguish C2 traffic from legitimate AI API usage at the network layer. |
| NIST 800-53 SI-4 | System Monitoring | Monitor for attacks and indicators of attack. Current SI-4 implementations don't baseline AI API usage per process or alert on high-entropy content in prompts and thread messages. |
| ISO 27001:2022 A.8.16 | Monitoring Activities | Monitoring of systems, networks, and applications. No guidance for AI API behavioral baseline, no mention of AI traffic as a monitoring concern. |
| SOC 2 CC7 | System Operations (Anomaly Detection) | Detect and respond to security events. CC7 implementations baseline network traffic and system events. AI API calls are typically in the same anomaly detection blind spot as other SaaS traffic. |
| ATT&CK T1071 | Application Layer Protocol | ATT&CK documents C2 over application protocols. AI API as C2 fits the technique but detection guidance doesn't address legitimate-endpoint C2 specifically. |
| EU NIS2 | Art. 21(2)(b) (incident handling) + Art. 21(2)(g) (network and information systems security including monitoring) | "Appropriate and proportionate" monitoring language. Member-state transpositions (BSI IT-SiG 2.0, ANSSI, ENISA) do not enumerate AI-API egress baselining as an expected monitoring control. An essential entity meets the NIS2 monitoring obligation with traditional SIEM coverage while leaving AI-as-C2 entirely undetected. |
| EU DORA | Art. 10 (detection) + Art. 17 (ICT-related incident management) | Detection obligation for financial entities. RTS on threat-led penetration testing (TIBER-EU JC 2024/40) does not include AI-as-C2 scenarios in the TT&P inventory as of mid-2026. CBEST / iCAST scenario libraries lag by 12-18 months. |
| EU AI Act (Regulation 2024/1689) | Art. 15 (cybersecurity for high-risk AI systems) + Art. 72 (post-market monitoring) | High-risk AI cybersecurity language addresses adversarial robustness and integrity of the AI system itself. AI APIs being abused as a C2 channel by non-AI malware is outside the scoped attack surface — providers do not log per-prompt to detect attacker use, and operators have no mandated detection control for legitimate-endpoint C2. |
| UK NCSC CAF | Principle C1 (Security Monitoring) + Principle C2 (Proactive Security Event Discovery) | Outcome-based monitoring language. NCSC's 2024 guidance on monitoring egress to SaaS APIs recommends behavioral baselining but the CAF outcome statements are satisfied by traditional endpoint and network monitoring. An organization can meet C1 / C2 at Achieved level with zero AI-API egress baselining. |
| UK NCSC Cyber Assessment Framework — sectoral profiles (Telecoms Security Code of Practice, Energy CAF profile) | Sector-specific monitoring obligations | Sectoral CAF profiles inherit C1/C2 outcomes; none enumerate AI API egress as an in-scope monitored channel. Telecoms operators meeting the TSA 2021 Code monitoring obligations have the same blind spot. |
| AU ASD Essential 8 | Strategy: Application Control + User Application Hardening | Application Control (allowlisting) covers what runs locally; it does not cover what allowed applications connect to. A whitelisted browser or IDE making AI API calls passes Application Control while operating as a C2 channel. Essential 8 does not include an egress-control strategy. |
| AU ASD ISM | ISM-1228 (event analysis) + ISM-1416 (software firewall restricting outbound connections) + ISM-2159 (agentic AI tool invocations and external requests centrally logged) | ISM-1416 restricts outbound connections to approved applications and services, and an AI API is usually approved, so traffic to it passes. ISM-2159 logs what an organization's own agents send, not what malware on the host sends to the same API. ISM-1228 event analysis has no indicator that separates an attacker's requests from legitimate use of a trusted vendor. |
| AU APRA CPS 234 | Para 27(b) (capability to detect and respond to information security incidents in a timely manner) | "Timely" detection capability. APRA CPS 234 attestations are satisfied by SIEM/SOC capability over traditional indicators. AI-as-C2 detection capability is not a CPS 234 examined control. |

---

## Detection Architecture

### Layer 1: Process-Level Behavioral Baseline

Build a model of which processes are expected to make AI API calls on each host type.

**Expected AI API callers by host type:**

| Host Type | Expected AI API Callers |
|---|---|
| Developer workstation | IDE processes (cursor, code), terminal sessions, browser |
| CI/CD runner | Build tools if AI-assisted (specific known tools only) |
| Production server | Application processes if AI features are deployed (specific, named) |
| User workstation (non-dev) | Browser, Office productivity suite (if AI features enabled) |
| Database server | None expected |
| Network device | None expected |

**Alert conditions:**
- AI API calls from processes not on the expected list for that host type
- AI API calls from system services or background processes
- AI API calls at unusual hours relative to the user's normal working pattern
- AI API calls at a regular interval from a single process (one PROMPTFLUX variant asks for a code rewrite every hour)
- Calls to the Assistants, threads and vector store endpoints from a process with no AI feature (SesameOp)

### Layer 2: Behavioral Correlation

Correlate AI API calls with other security-relevant events on the same host:

```
AI API call + file_access(sensitive_path) within 5 minutes → ALERT
AI API call + credential_access event within 5 minutes → ALERT  
AI API call + network_scan event within 10 minutes → ALERT
AI API call + security_alert event within 1 minute → HIGH ALERT
AI API call + Startup folder script write within 5 minutes → HIGH ALERT (PROMPTFLUX pattern)
AI API call + discovery commands or bulk document copy within 10 minutes → HIGH ALERT (PROMPTSTEAL pattern)
AI API call + large_file_transfer within 10 minutes → ALERT
```

### Layer 3: Traffic Content Analysis (requires TLS inspection)

If TLS inspection is deployed at the boundary:

**High-entropy content detection:**
- Calculate entropy of the `content` field in AI API requests/responses, including thread messages
- Flag: entropy > 6.5 bits/byte in prompt or message content (suggests encryption or compression)
- Flag: base64 patterns in prompt/completion/message content that aren't image data
- Flag: thread messages posted and read with no model run on the thread (SesameOp pattern)
- Flag: prompt content containing recognizable file paths, usernames, or credential patterns

**Prompt pattern matching:**
- Flag: prompts containing code snippets + requests for "equivalent" or "alternative" implementations
- Flag: prompts asking for one-line system commands that collect system information or copy documents
- Flag: prompts requesting "code that avoids detection" or equivalent phrasing

### Layer 4: Response Monitoring

Monitor AI API responses for anomalous patterns:
- Responses containing executable code when the calling application has no known code-generation use case
- Responses containing system discovery or file copy commands when the calling application does not run commands
- Large response volumes from processes that normally produce small queries

---

## Incident Response Playbook — AI C2

### Detection trigger

Any of these triggers:
- Process-level anomaly: unexpected process making AI API calls
- Behavioral correlation: AI API call + security-relevant event correlation
- Content alert: high-entropy or encoded content in AI API traffic
- Threat intel match: C2 infrastructure or campaign IOC matches observed AI API destination

### Triage (0–30 minutes)

1. Identify the process making AI API calls
2. Check process legitimacy: is this a known application? Signed binary? Expected on this host?
3. Review call timing: when did these calls start? What changed on the host before?
4. Pull the last 100 API calls (prompt + response content if TLS inspection is available)
5. Check for file access and credential access events correlated in time

### Investigation (30 minutes – 4 hours)

1. If TLS inspection available: export prompt/response content for analysis
   - Decode any base64 or encoded content
   - Check prompts for: code rewrite requests (PROMPTFLUX) and requests for one-line Windows commands (PROMPTSTEAL)
   - Check Assistants and thread calls for: SLEEP, Payload or Result in the Assistant description, and encrypted thread messages (SesameOp)
2. Timeline reconstruction: what did this process do before and after AI API calls?
3. Lateral movement check: have other hosts shown AI API behavioral anomalies?
4. Exfiltration check: did any data leave the network in AI API requests or thread messages, or go to another server after an AI API call?

### Containment

1. Block AI API destinations at the boundary for the affected host/process (scoped to minimize business disruption)
2. Preserve: full packet capture of AI API traffic from affected host, process memory dump if feasible, file system timeline
3. Rotate: credentials that the process, or the commands it ran, may have accessed
4. Isolate: host if lateral movement is confirmed or suspected

### Evidence Handling

AI API traffic logs (prompts, responses and thread messages) are primary evidence. Preserve:
- Network flow records (timestamps, volumes, endpoints)
- TLS inspection logs (full content if captured)
- Process execution logs
- File access logs correlated with AI API call timeline
- Credential access events

### Attribution

Map observed TTPs to:
- SesameOp indicators if the Assistants API relay pattern matches
- PROMPTFLUX indicators if code rewrite requests observed
- PROMPTSTEAL indicators if requests for collection commands observed
- Novel campaign if pattern doesn't match known families — document as new indicator

---

## Detection Rule Examples

### Sigma-style rule — PROMPTFLUX

```yaml
title: PROMPTFLUX Pattern - Gemini API Call from Windows Script Host
status: experimental
logsource:
  category: network_connection
  product: windows
detection:
  script_host:
    Image|endswith:
      - '\wscript.exe'
      - '\cscript.exe'
  gemini_api:
    DestinationHostname|contains: 'generativelanguage.googleapis.com'
  condition: script_host and gemini_api
falsepositives:
  - Administrative VBScript that calls the Gemini API (verify by script path and owner)
level: high
```

### Sigma-style rule: AI API Call Following Security Alert

```yaml
title: AI API Call Following Security Alert
status: experimental
logsource:
  product: endpoint
  service: process
detection:
  condition: ai_api_call and security_alert within 60s
  ai_api_call:
    TargetHostname|contains:
      - 'api.openai.com'
      - 'api.anthropic.com'
      - 'generativelanguage.googleapis.com'
      - 'api.cohere.ai'
  security_alert:
    EventID: [1116, 1117]  # Windows Defender alert example
timeframe: 60s
falsepositives:
  - Developer using AI assistant to investigate security alert (verify by user identity)
level: high
```

### Sigma-style rule — Unexpected AI API Origin

```yaml
title: AI API Call from Unexpected Process
status: experimental
logsource:
  product: network
  service: dns
detection:
  condition: ai_domain and not expected_process
  ai_domain:
    dns_query|contains:
      - 'api.openai.com'
      - 'api.anthropic.com'
      - 'generativelanguage.googleapis.com'
      - 'huggingface.co'
  expected_process:
    ProcessName|contains:
      - 'Code.exe'
      - 'Cursor.exe'
      - 'chrome.exe'
      - 'msedge.exe'
falsepositives:
  - New AI-using applications deployed — update allowlist
level: medium
```

---

## TTP Mapping (MITRE ATLAS v2026.11 + MITRE ATT&CK)

| ID | Source | Technique | C2 Relevance | Gap Flag — Which Detection Control Fails |
|---|---|---|---|---|
| AML.T0096 | ATLAS v2026.11 | AI Service API (LLM API as covert C2) | Direct: SesameOp reads encrypted commands from OpenAI Assistants API thread messages and posts compressed, encrypted results as new messages. It does not call a model. The AI provider domain is the relay, not the attacker C2 endpoint. | NIST-800-53-SC-7 (Boundary Protection) — AI provider domains are allowlisted in most enterprise egress for legitimate developer and product use, so a domain-level boundary control cannot distinguish a developer's API calls from a relay. Malware that calls the API directly with its own key also does not appear in the organization's SDK logs, so process attribution and Assistants, threads and vector store endpoint monitoring are needed. See SC-7 entry in `data/framework-control-gaps.json` — real requirement is SDK-level prompt logging with identity binding, anomaly detection on prompt-shape and token-volume, and an allowlist that enumerates the sanctioned business reason per identity. Boundary-only SC-7 evidence is incomplete for any org with AI API access in production. |
| AML.T0016 | ATLAS v2026.11 | Obtain Capabilities (generative AI): adversary use of public inference APIs to generate or refine malware, evasion and phishing payloads | PROMPTFLUX (experimental) asks Gemini to rewrite its own source code, and PROMPTSTEAL asks a model on Hugging Face for the Windows commands it runs to collect system information and documents. Both use a public LLM at run time as a capability service. Neither uses the AI API as a command channel. | NIST-800-53-SI-3 fails because there is no static signature for code or commands a public LLM generates at run time. NIST-800-53-SI-4 fails as commonly deployed because there is no AI-API behavioral baseline per process or identity. SC-7 boundary control treats the AI provider as allowlisted SaaS. |
| T1071 | ATT&CK | Application Layer Protocol (C2) | AI C2 traffic is standard HTTPS REST to api.openai.com or equivalent. Application-protocol C2 detection that looks for DGA, unusual TLS, or beaconing does not fire. | SC-7 boundary control sees only the destination domain (allowlisted) — no protocol anomaly to alert on. Detection requires process attribution and identity-bound inspection of API requests and messages, which SC-7 as written does not require. |
| T1102 | ATT&CK | Web Service (C2 via legitimate web service) | AI API endpoints are exactly the "legitimate web service used as C2" pattern that T1102 describes — but at scale and pre-allowlisted in nearly every enterprise. | SOC 2 CC7 anomaly-detection control: AI API traffic shares the SaaS blind spot — typically not baselined per process or identity. ISO 27001 A.8.16 monitoring activities: no guidance for AI-API-shaped traffic. |
| T1568 | ATT&CK | Dynamic Resolution | Messages stored in the AI service can carry encoded instructions that determine the next behavior of the malware. | No standard DNS-tunneling or DGA detection applies — the "resolution" happens inside an HTTPS payload to a trusted endpoint. SC-7 cannot see it without TLS inspection or gateway logging of the API responses. |

---

## Exploit Availability Matrix

The threats in this skill are adversary TTPs and malware families rather than vendor vulnerabilities, so they carry no CVE IDs in `data/cve-catalog.json`. Public incident reports and ATLAS `real_world_instances` are the primary evidence base.

| Threat | CVE? | Public Incident Reporting / PoC | CISA KEV? | AI-Accelerated? | EDR / SIEM Detection Support (mid-2026) | AI Provider Abuse Signal Available? |
|---|---|---|---|---|---|---|
| SesameOp (AML.T0096) | No — adversary TTP, not vendor vuln | Yes — Microsoft's write-up of 2025-11-03 covers one intrusion found in July 2025; ATLAS AML.T0096 lists SesameOp under `real_world_instances` | No (technique class; KEV catalogs vendor vulns only) | No: the backdoor uses the Assistants API as a relay and calls no model | Microsoft Defender Antivirus detects the known samples (`Trojan:MSIL/Sesameop.A`, `Backdoor:MSIL/Sesameop.A`). For the technique, coverage is minimal: most EDR and SIEM products do not baseline AI API calls per process/identity or inspect Assistants API messages. | Partial — OpenAI, Anthropic, and Google publish aggregate abuse and policy-violation reports; per-tenant, per-request abuse telemetry that an enterprise SOC can subscribe to is not generally available as of 2026-05. |
| PROMPTFLUX | No — adversary malware family | Yes — GTIG report of November 2025; experimental and unattributed; its current state does not demonstrate an ability to compromise a victim network or device | No | Yes — it asks Gemini to rewrite its source code | Minimal at signature layer, because the source changes. Behavioral detection (Gemini API call from a script host, then a script write to the Startup folder) is feasible. | None enterprise-subscribable; AI provider abuse teams act on their own telemetry. Google disabled the assets associated with this activity. |
| PROMPTSTEAL | No — adversary malware family | Yes — GTIG and CERT-UA (as LAMEHUG) reported APT28 use against Ukraine in 2025 | No | Yes — a model writes the Windows commands that the malware runs | Minimal — requires correlation of LLM API calls, including the Hugging Face API, with command execution and document collection. Possible to build in a SIEM; not a default rule pack. | None enterprise-subscribable. |
| AI C2 — generic (T1071 / T1102 / T1568 over AI APIs) | No | Yes — research and red-team demonstrations across all major AI providers | No | Yes | Minimal — boundary controls treat AI provider domains as allowlisted SaaS; content-layer inspection requires TLS interception plus SDK-level prompt logging, which most orgs do not run. | Partial / inconsistent across providers. |

**Interpretation:** there is no patch to apply because there is no vendor CVE for the SesameOp / PROMPTFLUX / PROMPTSTEAL class. Mitigation is detection-architectural: AI-API behavioral baselining per process, gateway or TLS-inspected logging of AI API requests and thread messages, SDK-level prompt logging with identity binding for sanctioned use, correlation with command/credential/file/scan events, and an explicit allowlist that enumerates the sanctioned business reason per identity (per the SC-7 real_requirement in `data/framework-control-gaps.json`).

### LLM-Gateway Credential Theft as an AI-C2 Adjacent Class

**CVE-2026-42208** — BerriAI LiteLLM Proxy Authorization-header SQL injection (CVSS 9.8 / CVSS v4 9.3 / CISA KEV-listed 2026-05-08, federal due 2026-05-11; in-wild exploitation evidence). LiteLLM is the open-source LLM-API gateway used in front of agent stacks, MCP-server fronts, and multi-model proxy deployments — exactly the egress hinge this skill's detection architecture treats as the credential boundary for hosted-model use. The proxy concatenated an attacker-controlled `Authorization` header value into a SQL query in the error-logging path, so a curl-able POST against `/chat/completions` with a SQL-injection payload returns the managed-credentials DB content without prior auth. Patched in 1.83.7+; temporary workaround `general_settings: disable_error_logs: true`. Detection-relevance for this skill: an AI-API egress baseline that records only outbound destinations misses the *inbound* SQL injection on the proxy itself; pair `D3-CSPP` payload profiling at the SDK (prompt logging) with `D3-CSPP` payload profiling on the gateway's inbound request stream. Any organization whose AI-API egress visibility treats the LLM gateway as "just a reverse proxy" will discover post-breach that the gateway held every downstream model-provider credential and was the actual covert exfiltration channel.

### RFC Transport Reality

AI provider egress is TLS 1.3 (RFC 8446) terminated at the provider, so boundary inspection at the enterprise edge does not yield prompt content; Encrypted Client Hello uses RFC 9180 (HPKE), and for ECH-enabled connections even the destination hostname is hidden from boundary inspection. Oblivious HTTP (RFC 9458, January 2024) is a published-standard covert-channel candidate — every AI request gets relayed, so the visible destination is the relay rather than the AI provider, and SC-7 boundary tooling vendors are 12–18 months behind on detection guidance for this class. AI providers increasingly serve over HTTP/3 (RFC 9114) on QUIC (RFC 9000); enterprise NGFW HTTP/3 inspection coverage as of mid-2026 is uneven, with many boundary stacks default-denying QUIC or falling back to passive observation. HTTP Message Signatures (RFC 9421) are how AI providers publish abuse signals via webhook, and subscribing requires verifying these signatures. See `data/rfc-references.json` for the canonical entries rather than restating content here.

---

## Analysis Procedure

### Step 1: Enumerate AI API egress destinations from the last 30 days

Pull from the boundary or SaaS-egress logs all connections to:
- `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, `api.cohere.ai`, the Hugging Face API, regional Azure OpenAI endpoints (`*.openai.azure.com`), AWS Bedrock endpoints (`bedrock-runtime.*.amazonaws.com`), and any internal AI gateway.

For each destination, record: source identity (user, service account, machine account), source process where available, request volume, request times, and whether the calling host is a developer workstation, a CI runner, a production server, or another class.

### Step 2: Cross-reference each calling identity against a sanctioned business reason

For each identity making AI API calls, answer: is there a documented business reason for this identity to call AI APIs? Examples of sanctioned reasons: named developer using an AI IDE, named product using a named AI feature, named CI tool with an AI-assist component. Identities making AI API calls without a sanctioned business reason are the first investigation tier — they map directly to the SC-7 gap (allowlist without per-identity business reason is theater).

### Step 3: Flag prompts with anomalous shape

Requires SDK-level prompt logging or TLS inspection. For each request, compute:
- Token volume vs. that identity's rolling baseline. Outliers above the 99th percentile are flagged.
- Time-of-day vs. that identity's documented working pattern. Off-hours calls from human-developer identities are flagged.
- Linguistic shape: prompts that are not natural language (high entropy, base64, hex, or structured token streams that do not match a known schema) are flagged. Also flag prompts that ask for a full rewrite of a script (PROMPTFLUX) or for one-line collection commands (PROMPTSTEAL).
- Repeated identical or near-identical prompt structures from the same identity over short windows — consistent with automated queries from malware.

### Step 4: Check for SesameOp signature shape

Specifically inspect for the SesameOp pattern: the OpenAI Assistants API used as a relay, with no model call. Indicators include: calls that list vector stores and Assistants from a process with no AI feature, thread messages read and posted without a model run, Assistant description values of `SLEEP`, `Payload` or `Result`, message bodies that are encrypted or base64-encoded, and an API key that does not belong to the organization. This step needs EDR process-to-connection data and, for the endpoint and message content, TLS inspection or a gateway log. The organization's own SDK logs do not show it, because the backdoor does not use an SDK. Cross-reference identity from Step 2 — SesameOp on a service account with no sanctioned AI use is a high-confidence finding.

### Step 5: Verify AI API logging is enabled

Step 4 needs process attribution and gateway or TLS-inspected logs of AI API calls. Confirm that both exist for every host class with AI API egress. Step 3 needs prompt logging: if SDK-level prompt logging is off and no gateway logs prompts, Step 3 produces empty results regardless of whether abuse is occurring. Confirm, per AI SDK in use:
- Is full prompt content logged with identity binding?
- Is full completion content logged with identity binding?
- Are logs retained long enough for incident investigation (minimum 90 days)?
- Are logs forwarded to the SIEM or detection platform?

If any answer is "no," the org has no prompt-content coverage for that SDK. If process attribution is also missing, its AI-C2 detection coverage is structurally zero, and that finding is itself the most important output of this analysis.

### Step 6: Correlate AI API calls with security-relevant host events

For each flagged identity from Steps 2–4, pull the corresponding host-event timeline from EDR/sysmon: file access (especially credential stores and sensitive paths), process creation, network scans, lateral movement indicators, AV/EDR alerts. Apply the correlation windows from the Detection Architecture section (file access within 5 minutes; security alert within 1 minute; Startup folder script write within 5 minutes, the PROMPTFLUX pattern; discovery commands or bulk document copy within 10 minutes, the PROMPTSTEAL pattern; large transfer within 10 minutes).

### Step 7: Produce findings

For every identity flagged in Step 2, every prompt flagged in Step 3, every SesameOp shape match in Step 4, and every correlation in Step 6, write a finding mapped to AML.T0096 / AML.T0016 / T1071 / T1102 / T1568 with the specific evidence and the SC-7 / SI-3 / SI-4 / CC7 / A.8.16 gap that allowed it to land.

---

## Defensive Countermeasure Mapping

D3FEND v1.6.0+ references from `data/d3fend-catalog.json`. Maps the SesameOp / PROMPTFLUX / PROMPTSTEAL detection surfaces to the defense-in-depth layer they actually live on.

| D3FEND ID | Name | Layer | Rationale (what it counters here) |
|---|---|---|---|
| `D3-NTA` | Network Traffic Analysis | Network egress | Establishes the AI-provider-egress baseline (per-process and per-identity volume, cadence, time-of-day) that a SesameOp-style relay from an unexpected process violates. Primary detection control for malware that calls the API directly and so does not appear in SDK logs. |
| `D3-NTPM` | Network Traffic Policy Mapping | Network egress | Per-identity sanctioned-business-reason allowlist for AI provider domains. Implements the SC-7 real_requirement; without it, blanket domain allowlisting is theater. |
| `D3-CSPP` | Client-server Payload Profiling | Gateway / TLS-inspected proxy and SDK / application | At the gateway it is the only layer that can observe prompt, completion and thread message content shape (entropy, base64 ratio, recognizable IOC tokens) without per-SDK instrumentation, and it covers the QUIC / HTTP/3 case where boundary inspection sees only ciphertext. This is the placement that can see SesameOp-style messages. In the SDK it provides prompt and completion logging with identity binding for sanctioned applications, which gives Step 3 its baseline; malware that calls the API without the SDK does not appear there. |
| `D3-CA` | Certificate Analysis | Network egress | Analyzes the TLS certificates (issuer, CN and SAN, certificate age, JA3/JA4 fingerprint) on outbound AI-API connections to flag unexpected endpoints; deployable without TLS interception. |
| `D3-DNRA` | Domain Name Reputation Analysis | Network egress | Scores the reputation of contacted domain names to catch Oblivious HTTP (RFC 9458) relays and atypical AI-provider edge endpoints whose direct upstream is a sanctioned LLM provider. It does not flag SesameOp, which used the legitimate OpenAI service and no separate C2 domains. |
| `D3-NI` | Network Isolation | Network segmentation | For non-developer host classes (databases, network gear, OT) where no AI API egress is ever sanctioned, hard-blocking the provider AS-paths removes the C2 channel entirely. |

**Defense-in-depth posture:** `D3-NTA` + `D3-CA` + `D3-NI` are the network layer; `D3-CSPP` is the gateway layer and the SDK layer; `D3-DNRA` adds domain reputation at egress; `D3-NTPM` is the policy layer that binds the other layers to identity. No single layer is sufficient. Without gateway `D3-CSPP`, network-only deployments see a SesameOp-style relay only as traffic to an allowlisted domain, so they depend on per-process baselines. SDK-level `D3-CSPP` sees only sanctioned applications, and it needs `D3-NTPM` to give it the per-identity baseline against which Step 3 anomaly detection fires.

**Least-privilege scope:** `D3-NTPM` is implemented per-identity-per-business-reason — the developer using Cursor on a workstation is allowlisted for `api.anthropic.com`; the same developer's service account is not. SDK-level `D3-CSPP` retention is scoped to the identities authorized to call AI APIs; prompts from unauthorized identities trigger Step 2 the moment they appear in the log, not after retention review.

**Zero-trust posture:** every prompt is logged and identity-bound regardless of source host trust level; `D3-CSPP` at the gateway and in the SDK verifies content shape on every call rather than sampling. The verification primitive at the gateway is entropy + identity + business-reason; at the SDK layer it is full prompt + identity + retention. No "trusted developer" exemption: malware on a developer workstation calls the same AI APIs that the developer's tools use.

**AI-pipeline applicability:** per-host `D3-NTA` and `D3-CA` cannot baseline a host whose lifetime is shorter than the correlation window. The scoped alternative for serverless and ephemeral workloads is workload-identity-bound `D3-CSPP`, in the SDK for sanctioned calls and at an egress gateway for all other AI API calls, correlated by IAM role / service-account identity rather than by host.

---

## Compliance Theater Check

> "Your SC-7 boundary-protection evidence shows AI provider domains — `api.openai.com`, `api.anthropic.com`, `generativelanguage.googleapis.com`, Azure OpenAI endpoints, Bedrock endpoints — on the egress allowlist, with NetFlow or Zeek records demonstrating that egress is monitored. Now answer three questions. First: for each AI provider domain on the allowlist, does the allowlist entry enumerate the specific sanctioned business reason and the identities or services entitled to use it, or is the entry a blanket allow for the domain? Second: do you have SDK-level prompt and completion logging, bound to identity, retained for at least 90 days, and forwarded to the SIEM, for every place AI APIs are called in production? Third: show the process that made each direct connection to an AI provider in the last 24 hours, on one host of each class. A SesameOp-style relay calls the API itself and makes no model call, so SDK logs never record it. If the allowlist is a blanket domain allow, or you cannot name the processes, the SC-7 control is theater for AI C2: a domain-level boundary control cannot distinguish a developer's API calls from a relay that stores encrypted commands in Assistants API messages. Report each host class without process attribution as a visibility gap, whatever the first two answers are. SC-7 evidence is structurally incomplete for any org using AI APIs in production unless an identity-bound business-reason allowlist, SDK-level prompt logging and process attribution of AI API egress are all in place. The control gap is recorded in `data/framework-control-gaps.json` under NIST-800-53-SC-7. Its real requirement names the allowlist and the prompt logging; process attribution is the additional control for a relay that bypasses the SDK."

---

## Output Format

The skill produces a structured AI C2 Detection Assessment covering per-host AI-API egress baselines, behavioral anomaly indicators, and SesameOp-class C2-pattern findings. The shape below is consumed downstream by `incident-response-playbook` (which scopes IR against confirmed C2 indicators), by `ai-attack-surface` (which integrates the detection-gap section into the broader AI surface report), and by `compliance-theater` (which compares the AI-API monitoring coverage against any SI-4 / CC7 anomaly-detection compliance claim). Preserve the per-host egress-baseline shape verbatim — it is the load-bearing detection artifact.

```
## AI C2 Detection Assessment

**Date:** YYYY-MM-DD
**Scope:** [hosts / network segments assessed]

### Current Detection Coverage
| Detection Layer | Deployed | Coverage |
|---|---|---|
| Process-level AI API baseline | Yes/No | [% of host types covered] |
| Behavioral correlation (AI + file/cred/scan) | Yes/No | [configured correlations] |
| TLS inspection for AI traffic | Yes/No | [% of AI API traffic] |
| Response monitoring | Yes/No | [coverage] |

### Coverage Gaps
[What's missing from the detection architecture]

### Active Indicators
[If this is a live investigation: current IOCs, correlated events]

### Detection Rule Recommendations
[Specific rules to add, tuned for the org's AI tooling inventory]

### Framework Gap Declaration
[Per framework: what monitoring control exists, why it doesn't address AI C2]
```

---

## Hand-Off / Related Skills

After producing the AI C2 detection assessment, the operator should chain into the following skills. Each entry is specific to a finding class this skill produces.

- **`dlp-gap-analysis`** — AI-API-as-C2 is a DLP egress channel. The same SDK-level prompt logging recommended above (identity-bound, retained 90+ days, forwarded to SIEM) is the exact instrumentation that detects DLP egress through prompts. Treat the AI API endpoint as a sanctioned-SaaS DLP surface and apply content classifiers to prompts and thread messages, not just file/email classifiers. An encrypted result that a SesameOp-style backdoor posts as a thread message is a DLP event the moment it leaves the host.
- **`defensive-countermeasure-mapping`** — map AI C2 findings to D3FEND: D3-NTA / D3-NTPM (network traffic analysis plus policy mapping for AI provider egress, including the QUIC / HTTP/3 path called out in the RFC Transport Reality section), D3-CSPP (client-server payload profiling on prompt and completion bodies, with a per-identity baseline in the SDK and on the TLS-inspected gateway), D3-DNRA (domain name reputation analysis at egress). The Layer 1–4 detection architecture maps directly to these counters.
- **`mcp-agent-trust`** — An MCP tool with more privilege than its documented business reason needs can be used to run commands and collect data. When an AI API call correlates with credential-store access and large egress from an AI agent process, pivot into MCP trust assessment as a compensating control: tightening MCP tool allowlists and removing shell/process-execution-capable servers reduces what a coerced AI agent can do.
- **`attack-surface-pentest`** — AI-API egress channels must be enumerated in attack-surface management and exercised in adversary-emulation engagements. Most pen-test scopes test for outbound DNS / generic HTTPS C2 and do not specifically exercise legitimate-AI-SaaS-as-C2. Without this, the SesameOp / PROMPTFLUX / PROMPTSTEAL signature shapes are detected only post-incident.
- **`compliance-theater`** — test whether the org's SC-7 boundary-protection claim is satisfied by domain allowlisting alone. It is theater: see the SC-7 boundary-protection entry in `data/framework-control-gaps.json`, which names the real requirement (identity-bound business-reason allowlist plus SDK-level prompt logging). A domain-level boundary control cannot distinguish a developer's calls to an allowlisted AI provider from a C2 relay.

For ephemeral / serverless workloads: per-host EDR-side correlation (Layer 2) is architecturally impossible when the host's lifetime is shorter than the correlation window. The scoped alternative is identity-bound prompt logging at the SDK layer and AI API logging at an egress gateway, combined with workload-identity correlation in the SIEM (e.g., correlate AI API calls by IAM role / service-account identity rather than by host).
