# Xgo Decepticon Defence Bot v1000.0

A defensive protective proxy that stands in front of **your own** website,
built to slow autonomous probing agents and breached-password (credential-stuffing) attacks (the kind that enumerate your site,
walk record IDs, harvest errors, then try to stay inside by creating API
keys, webhooks or admin users):

- **Six-layer firewall** — every request must pass all layers, each scoring
  and logging separately: **L1 edge** (blocked CIDRs, method/Host allowlists,
  request-smuggling framing checks, duplicate Host/Content-Length headers,
  header/URL/query caps, per-IP + global concurrency caps, WebSocket
  upgrades refused unless `allowWebSockets` with same-origin checks),
  **L2 app/WAF** (payload inspection, duplicate-JSON-key and GraphQL alias
  abuse, SSRF-URL checks incl. encoded/private IPs, upload extension +
  magic-byte checks, honeytokens), **L3 identity** (credentials in URL
  query strings, unsigned JWTs, Basic auth over HTTP, duplicate session
  cookies), **L4 response/egress** (CORS wildcard+credentials stripped,
  open redirects off sensitive pages rewritten, server banners removed,
  sensitive responses no-store), **L5 behaviour** (Agent Guard +
  Credential Guard + swarm lockdown), **L6 integrity/audit** (signed
  hash-chained log, file/folder integrity watch, persistence MFA, RED
  lockdown). Optional CAPTCHA step-up (Turnstile/hCaptcha, secret via env
  var) on login/sign-up/reset, strict start-up config validation that
  fails closed, and an upload size cap.
- **Backdoor Image Firewall (B1–B6)** — a dedicated six-layer firewall
  against mirrored-image backdoors: pictures that are secretly also code.
  **B1 perimeter identity** (filename/extension/MIME/magic-byte agreement,
  double-extension and unicode disguises, format allowlist), **B2 structural
  integrity** (full PNG/JPEG/GIF/WebP/BMP/SVG structure walk — chunk/marker
  lengths, PNG CRCs, exact end-of-image at EOF so nothing is appended after
  IEND/EOI/trailer, truncation, dimension/pixel-bomb caps), **B3
  payload/polyglot** (archive/executable/script signatures in metadata,
  comment and trailing regions; SVG script/event/external-reference checks;
  optional `strictMetadata` rejects EXIF/XMP/comment carriers outright),
  **B4 mirror/behaviour** (identical image hash mirrored in from many IPs,
  repeat rejected uploads refused), **B5 privilege/persistence** (image
  uploads aimed at plugin/theme/template/backup/restore/import/admin
  destinations or config filenames), **B6 audit/quarantine** (oversize or
  unparseable images fail closed instead of streaming past inspection,
  hash-only accounting into the signed log, `monitor` mode to watch first).
  Multipart parts, raw image bodies and base64 data-URI images are all
  inspected from raw bytes before forwarding, and image-guard blocks apply
  even to trusted IPs. Military-grade *style* — zero-trust, fail-closed,
  least-privilege; not a military certification (see AAA note).
- **AAA top layer** — Authentication, Authorization, Accounting on top of
  all six layers, military-grade *style*: zero-trust, fail-closed,
  least-privilege. Protected areas require an authenticated identity
  (401 otherwise); role gates accept only HMAC-signed role assertions from
  your own app (`signRoleAssertion`, key via `AAA_KEY` env var, 5-minute
  freshness) so clients cannot forge a role; every AAA denial and
  protected-area access is accounted into the signed audit log with the
  identity as a hash only. **Honest limit: military-grade style is an
  engineering approach, not a military certification, accreditation or
  government approval — no such claim is made.**
- **Built-in VPN security (WireGuard), military-grade style** — zero-trust,
  fail-closed, least-privilege engineering (honestly **not** a military
  certification, accreditation or government approval). Hardened generated
  setup script (admin-only split tunnel: peers reach only this server on
  443, no IP forwarding/NAT, preshared key, firewall PostUp/PostDown,
  secret-file permissions, endpoint validation) plus a **VpnGuard** in the
  proxy: protected areas and persistence changes are VPN-only; peers are
  named, expiring (`expiresAt`, optional `notBefore` start), revocable and
  path/method-scoped; and an optional signed device assertion
  (`VPN_DEVICE_KEY`, nonce replay-proof, global or per-peer
  `requireDeviceAssertion`) means a stolen VPN address alone is not enough.
  Public allowlists do not bypass the VPN, and the guard cannot be switched
  off (monitor mode watches first). `auditWireGuardConfig()` flags broad
  routing, missing preshared keys, public-DNS leak risk, secret-bearing
  config files, duplicate public keys, overlapping `AllowedIPs`, broad
  interface addresses, raw-IP endpoints and script hooks that enable
  forwarding/NAT or download code. `auditVpnSettings()` /
  `--audit-vpn <file>` scores your own VPN settings (never private keys):
  public admin, shared peers, full tunnel, DNS/IPv6 leaks, no expiry/MFA/
  kill switch, plus missing split-tunnel scoping, named peers, preshared
  keys, device assertion, rotation/revocation and DNS handling. Legacy
  `adminNetwork` still works and is merged into `vpn.networks`. Set-up:
  keys generated on each device, `AllowedIPs` = admin server `/32` only,
  second peer before enforcing, client kill switch + DNS/IPv6 leak tests,
  MFA/passkeys behind the tunnel. Honest limit: a VPN proves a device
  holds a key, not that the person/device is clean.
- **Dropbox cloud-server defence, military-grade style** — webhook HMAC
  signature verification over the raw body (fail closed,
  `DROPBOX_APP_SECRET`; no secret configured = refused), safe GET challenge
  echo, shared-link risk audit (look-alike hosts, forced-download `dl=1`,
  sensitive filenames **and folder paths**, executable/archive deliveries,
  credentials in the query string), recursive `Dropbox-API-Arg`
  path-traversal/overwrite/public-visibility checks (nested batch entries
  included), client team-impersonation headers stripped/refused, Dropbox
  token/secret material in request bodies blocked (never logged),
  forced-download redirects rewritten to preview, and
  `dropboxContentHash()` integrity checking. `auditDropboxSettings()` /
  `--audit-dropbox <file>` scores your own settings (never tokens):
  unsigned webhooks, tokens in Git, sensitive public links, full-access
  apps, client team headers, no MFA, plus missing replay/idempotency
  handling (Dropbox signatures carry no timestamp), least-privilege
  app-folder scoping, shared-link audits, integrity checks and rotation.
  Defensive only for your own Dropbox/app; tokens never logged. The guard
  cannot be switched off (monitor mode watches first).
- **AI defence + owner kill switch** — prompt-injection, system-prompt/secret
  exfiltration, jailbreak, dangerous tool-call, chat-template and encoded-
  instruction detection on your AI/chat/agent/MCP endpoints, per-IP/
  fingerprint velocity and prompt-size caps (cost/DoS drain protection).
  The **kill switch** pauses AI, persistence, signup and checkout while
  public read-only pages stay up. It auto-engages on an autonomous-agent
  swarm and can be engaged/released only by the owner: HMAC-signed,
  timestamped, nonce replay-proof commands (`KILL_SWITCH_KEY`, 32+ chars),
  plus VPN-only when a VPN is configured. A stolen session cannot use it.
  It defends your own site only — it does not disable anyone else's AI.
- **Legacy Guard (Windows + Linux + everything sensible, fail closed)** —
  IIS/Exchange/OWA/ECP/Autodiscover/SharePoint/FrontPage/RDWeb paths, legacy
  script extensions, phpMyAdmin/Tomcat/Jenkins/console paths, IIS short-name
  and NTFS ADS probes, exposed `.git`/`.env`/config files, forgotten
  backup/test paths, WebDAV methods, HTTP Basic auth, obsolete browser
  fingerprints, SMB/UNC/LDAP/FTP/Telnet payload references and Shellshock
  patterns. Genuine legacy needs go in `legacyGuard.allowPathPrefixes`;
  `monitor` mode watches first.
- **DDoS Guard (application layer)** — per-IP/subnet/fingerprint flood
  buckets, expensive-route weighting, surge detection against a trailing
  baseline, and load-shedding that drops scanner/no-UA/anonymous-expensive
  traffic first while health checks stay up. Honest limit: volumetric
  network floods need your CDN/host/upstream — no single proxy absorbs them.
- **Modem/router protection** — `auditRouterSettings()` checklist plus
  guidance: unique admin password, remote admin off (VPN instead), WPA3 or
  WPA2-AES, WPS/UPnP/Telnet/FTP/SNMP off, guest network for visitors/IoT,
  firmware auto-update, IPv6 firewall on, no unneeded port forwards/DMZ.
  Guidance only — it never logs into or scans a router.
- **Sentinel Guard (extra layers on top)** — closes three gaps normal
  proxies leave: **encoded bodies** (gzip/deflate/brotli request bodies are
  decoded under size + ratio caps and the decoded bytes inspected, so a
  compressed payload or compression bomb cannot walk past body checks;
  original bytes forwarded unchanged), **canonicalisation** (duplicate
  sensitive query parameters/parameter pollution, fragments, backslashes,
  bidi controls, invalid/overlong percent-encoding, duplicate security
  headers, multi-range abuse refused before the app can parse them
  differently from the firewall), and **response DLP** (text responses are
  scanned for private keys, cloud credentials, live API tokens, database
  URLs with passwords, env dumps, stack traces and directory listings, then
  blocked with a generic 502 — the leaked value is never logged, only the
  reason + a body hash). Every small write body is inspected, not only
  sensitive routes. Cache-poisoning defence: personalised
  (cookie/Authorization) responses are forced `private, no-store` with
  `Vary: Cookie, Authorization`, and spoofable host/identity override
  headers (`X-Host`, `CF-Connecting-IP`, `True-Client-IP`, …) are stripped.
  `sentinel.allowResponsePaths` exempts genuine secret-export endpoints;
  `monitor` mode logs first.
- **Clone Guard (anti-rebuild/clone-agent defence, original Xgo)** — for
  "show it an app, an AI rebuilds it" tools (Craft Anything-style
  study → build → likeness-score loops): legitimate on your **own** work,
  abusive pointed at someone else's. Clone Guard scores AI/plugin-endpoint
  payloads for clone/rebuild requests, likeness-score refinement loops,
  asset/design-token extraction, decompiling, licence/paywall/watermark
  bypass, impersonation and multi-width study/capture patterns, and blocks
  at score 55+ (`cloneGuard.allowPaths` / monitor mode for your own agent
  endpoints). `auditPluginManifest()` audits an AI plugin/MCP/skill
  manifest **before** you install it: shell+network+file permissions,
  secret/environment access, `curl | bash` installs, remote executables,
  auto-run hooks, unpinned dependencies and approval-skipping. It copies no
  app, clones nothing and never attacks the tool — it only defends your own
  site and warns you about plugins you hand it.
- **Secret + Shell Guard (TruffleHog-style exposure / reverse shells)** —
  scanners like TruffleHog find secrets already leaked into code, logs and
  backups; this layer stops your own proxy serving or accepting them.
  `scanForSecrets()` checks text you own for private keys, AWS/GitHub/GitLab/
  Slack/Stripe/Google/SendGrid/AI-provider/package tokens, URLs with embedded
  passwords, JWTs and high-entropy secret assignments, returning **redacted**
  findings only (type + line + hash — never the value, never logged).
  Secret-file hunting (`.env`, `.git/`, `.aws/credentials`, `.ssh`, `id_rsa`,
  `*.pem/*.key`, database dumps, `terraform.tfstate`, kubeconfig…) is blocked
  at the path, secret material in request bodies and responses is blocked,
  and reverse-shell / remote-code payloads (`bash -i` to `/dev/tcp`, netcat
  `-e`, named-pipe shells, socat EXEC, script socket shells, PowerShell
  TCPClient/IEX, `curl | bash`, encoded payloads piped to a shell, certutil/
  mshta/rundll32 download-execute) are blocked before they reach your app.
  **Gitleaks-style tuning** — `scanForSecrets()` also takes narrow
  allowlists (`allowlistRegexes`, `allowlistPaths`, `stopwords`) and
  fingerprint baselines (`baselineFingerprints`, Gitleaks-style
  file:rule:line hashed) so known false positives stay suppressed without
  hiding new secrets; a match-all allowlist is refused in config validation.
  A ready `.gitleaks.toml` ships in this package (`extend.useDefault = true`,
  narrow placeholder allowlist) — run `gitleaks detect --config
  .gitleaks.toml --redact` on your own repo, ideally pre-commit + CI.
  `auditGitleaksConfig()` checks a config before you trust it, and
  `node --experimental-strip-types defence-bot.ts --scan-secrets <file...>`
  scans your own files with redacted findings (exit 1 if found).
  **Double security (second pass)** — secrets smuggled encoded are decoded
  and rescanned: base64/base64url blobs, hex, URL-encoding, unicode/hex
  escapes and separator-split secrets (`doubleScan`, default on; bounded,
  redacted findings). A plain scan walks past those forms; the double pass
  does not.
  **Gitrob-style sensitive-file defence** — Gitrob flagged sensitive files
  in public repos by filename; here secret-file paths are blocked at your
  proxy (`.env`, `.git/`, history files, `web.config`, `appsettings.json`,
  wallet/seed files, keystores, database dumps, backups, cloud credential
  files…) and `auditSensitiveFiles()` / `--audit-files <path...>` audits
  your own repo file list before publishing, with high/medium severity.
  **Backdoor-access defence** — a planted webshell is how secrets get read
  out after a break-in, so known backdoor filenames/paths (`shell.php`,
  `c99`, `wso`, `adminer.php`, hidden shell folders, executables inside
  uploads/media/cache) and backdoor payload patterns (eval of decoded/
  request data, command execution from request parameters, secret-file
  reading, encoded runtime payloads) are blocked, and
  `auditBackdoorFiles()` audits your own file list for planted shells.
  Detection only — it never uses or improves a shell.
  It never scans other people's systems or verifies stolen credentials.
  `secretShellGuard.allowPaths` is for your own security-tool endpoints;
  monitor mode logs first; it cannot be switched off.
- **AD Path Guard (BloodHound-style privilege-path defence)** — BloodHound
  maps how an ordinary account hops edge-by-edge to Domain Admin (group
  membership, ACL abuse, Kerberos delegation, sessions, LAPS/gMSA reads).
  This layer defends your **own** Active Directory: `auditAdPrivilegePaths()`
  takes a graph export you hand it (nodes + edges) and reports the shortest
  paths to Tier 0 (Domain/Enterprise/Schema Admins, Administrators, DCs,
  krbtgt, Backup/Account/Server Operators, DnsAdmins, plus your own
  `tier0Names`) with a fix per edge — GenericAll/WriteDacl/WriteOwner/Owns,
  AddMember, ForceChangePassword, AddKeyCredentialLink (shadow credentials),
  DCSync/GetChangesAll, delegation (AllowedToDelegate/AllowedToAct/RBCD),
  ReadLAPSPassword/ReadGMSAPassword, AdminTo/PSRemote/CanRDP/SQLAdmin,
  HasSession, GPO links and trusts — plus dangerous flags (unconstrained
  delegation, Kerberoastable privileged SPNs, AS-REP roastable
  pre-auth-off, never-expiring/stale privileged passwords). Names/ids in the
  report are short hashes only, so the report is not itself a roadmap.
  `node --experimental-strip-types defence-bot.ts --audit-ad-graph graph.json`
  runs it from the CLI (exit 1 if a path exists). `auditAdHardening()`
  checklists your own settings: Windows LAPS, Protected Users, LDAP signing
  + channel binding, SMB signing, NTLM restriction, AES-only Kerberos, gMSA,
  admin tiering/PAW, krbtgt rotation and just-in-time elevation. At the
  proxy, collector/attack patterns are blocked (SharpHound/BloodHound
  collection, PowerView enumeration, LDAP SPN/delegation hunts, DCSync,
  Mimikatz, Rubeus/Impacket Kerberoast/AS-REP/relay, ACL/group escalation,
  delegation-abuse setup, LAPS/gMSA password reads, NTDS/LSASS theft), and
  responses leaking NTLM hash dumps, krbtgt material, BloodHound graph
  exports or LAPS/gMSA password values are blocked (hash-only logging).
  It never collects from, enumerates or attacks a directory.
  `adPathGuard.allowPaths` is for your own AD-admin/audit endpoints; monitor
  mode logs first; it cannot be switched off.
- **Exploit Guard (Metasploit-style exploit defence)** — Metasploit is a
  framework of exploit modules, Meterpreter payloads, encoders and
  post-exploitation modules. This layer defends your **own** site: framework
  command patterns are blocked at the proxy (msfconsole/msfvenom sessions,
  `use exploit/...` module selection, RHOSTS/LHOST/PAYLOAD targeting,
  Meterpreter/reverse-shell payload names, post-exploitation commands,
  auxiliary-scanner runs, payload encoders, NOP-sled shellcode), along with
  known-exploit HTTP signatures in path, query and body (Log4Shell JNDI,
  Spring4Shell, Struts OGNL, F5 iControl, ProxyShell, Citrix traversal,
  PHPUnit/ThinkPHP/Druid probes, CGI command injection) and
  exploit-framework user-agents — including on WebSocket upgrades.
  Responses leaking Meterpreter/msfconsole session output are blocked
  (hash-only logging). `auditExploitExposure()` /
  `--audit-exposure <file>` audits an exposure inventory of your own
  systems: SMBv1/NTLMv1, internet-exposed RDP/database/management ports,
  legacy management services, end-of-life software, unpatched criticals,
  default credentials, and missing patch management / EDR / vulnerability
  scanning / egress filtering / least privilege / immutable backups, with a
  fix for each. It never runs, generates or improves an exploit or payload,
  and never scans anyone. `exploitGuard.allowPaths` is for your own
  authorised-testing endpoints; monitor mode logs first; it cannot be
  switched off.
- **SQL Guard (SQLMap-style SQL injection defence)** — SQLMap automates
  SQL injection: probing parameters, fingerprinting the database, then
  extracting data. This layer blocks sqlmap commands/user-agents and the
  injection families at the proxy — UNION extraction, quoted/numeric
  tautologies, boolean-blind subqueries, time-blind `SLEEP`/`BENCHMARK`/
  `WAITFOR`, error-based `EXTRACTVALUE`/`UPDATEXML`, stacked destructive
  statements, schema enumeration (`information_schema`…), and file/OS
  reach (`INTO OUTFILE`, `LOAD_FILE`, `xp_cmdshell`, `COPY … PROGRAM`) —
  in path, query, headers and body, after decoding URL/comment/`char()`/
  hex obfuscation, including on WebSocket upgrades. Responses leaking
  database errors (MySQL/PostgreSQL/Oracle/SQL Server/SQLite/SQLSTATE) or
  schema dumps are blocked (hash-only logging). `auditSqlHardening()` /
  `--audit-sql <file>` audits your own database settings: string-
  concatenated SQL, root/sa app accounts, internet-exposed DB ports,
  xp_cmdshell/FILE privilege, verbose DB errors, and missing
  parameterised queries / least-privilege account / TLS / backups /
  audit logging / patching, with a fix for each. It never injects, scans
  or extracts anything. Honest limit: the real fix is parameterised
  queries in the app; this is defence in depth. `sqlGuard.allowPaths` is
  for your own authorised-testing endpoints; monitor mode logs first; it
  cannot be switched off.
- **OSINT Privacy Guard (phone-tracking + Picarta photo-location
  defence)** — OSINT phone tracking turns one number into carrier, rough
  location, linked accounts, name, socials and breach history (SIM-swap /
  stalking / scam raw material), and Picarta-style AI geolocates a photo
  from its content — landmarks, signs, vegetation — even with EXIF
  stripped. This layer blocks OSINT tool commands/user-agents
  (PhoneInfoga, Holehe, Sherlock/Maigret, SpiderFoot, Maltego…),
  phone-tracking and reverse-lookup/caller-ID scraping requests,
  account-existence oracle probes ("is this number on WhatsApp?"),
  IMSI/IMEI/SIM and cell-tower harvesting, bulk personal-data scraping,
  doxxing, Picarta/GeoSpy photo-geolocation commands, "where was this
  photo taken" requests and EXIF-GPS extraction — in path, query, headers
  and body, including WebSocket upgrades; defence discussion passes.
  **Enumeration cap:** many distinct numbers probed from one source in an
  hour (default 20, stored only as hashes) is blocked whatever the
  payload says. Responses leaking bulk phone numbers (default >10
  distinct), phone + precise location, IMSI/IMEI/SIM identifiers, SIM/HLR
  profiles, photo-geolocation results or EXIF GPS coordinates are blocked
  (hash-only logging). `auditPhonePrivacy()` /
  `--audit-phone-privacy <file>` audits your own site/account settings:
  public/searchable number, SMS-only 2FA, no carrier PIN/port freeze,
  public location sharing, numbers in URLs/logs, unlimited lookup
  endpoint, phone-only recovery, original photos posted live, EXIF kept,
  and missing masking / rate-limiting / passkeys / broker opt-outs /
  metadata stripping / background checks, with a fix for each. It never
  looks up, tracks or profiles anyone. Honest limit: a proxy cannot
  remove data already held by carriers, data brokers or other sites —
  the audit lists the account/carrier/broker steps that shrink that
  footprint. `osintPrivacyGuard.allowPaths` is for your own consented
  lookup/support endpoints; monitor mode logs first; it cannot be
  switched off.
- **Subdomain Guard (Subfinder subdomain-discovery defence)** —
  Subfinder/Amass/Sublist3r enumerate every subdomain of a target — the map
  to the forgotten dev/staging/admin host, the dangling DNS record ripe
  for takeover, and the unpatched old app. This layer blocks discovery
  tool commands/user-agents (Subfinder, Amass, Sublist3r, assetfinder,
  findomain, dnsrecon…), subdomain brute-force/permutation
  (shuffledns/massdns/puredns/altdns), enumeration requests, DNS
  zone-transfer (AXFR) attempts, certificate-transparency/passive-DNS bulk
  scraping, subdomain-takeover hunting, vhost/Host-header fuzzing and
  wildcard probing — in path, query, headers and body, including
  WebSocket upgrades; defence discussion passes. **Hostname-probing cap:**
  many distinct Host values from one source in an hour (default 30) is
  blocked whatever the payload says. Responses leaking subdomain
  inventories (default >20 distinct hostnames), zone/record dumps,
  internal hostnames or takeover fingerprints (NoSuchBucket, unclaimed
  GitHub Pages/Heroku/Azure…) are blocked (hash-only logging).
  `auditSubdomainHygiene()` / `--audit-subdomains <file>` audits your own
  domains: dangling DNS/CNAMEs, exposed dev/staging/admin, wildcard DNS,
  open zone transfer, forgotten subdomains, takeover candidates, and
  missing inventory / CT monitoring / CAA+DNSSEC / takeover checks /
  access control / decommissioning, with a fix for each. It never
  enumerates or probes anyone else's domain. Honest limit: passive
  sources already know your public subdomains — hygiene is the real
  defence. `subdomainGuard.allowPaths` is for your own authorised
  recon/audit endpoints; monitor mode logs first; it cannot be switched
  off.
- **Censys Guard (attack-surface discovery defence)** — Censys/Shodan/
  ZoomEye continuously scan the internet and index every exposed service:
  open ports, banners, certificates, databases, RDP, ICS, forgotten
  servers. Attackers query the index for the soft target without touching
  you first. This layer blocks attack-surface search/API commands
  (Censys, Shodan, ZoomEye, BinaryEdge…), internet-wide scanners
  (masscan/zmap/zgrab), exposed-service hunting, port-scan requests,
  certificate/host enumeration, Censys/Shodan query syntax
  (`services.port:`…) and bulk banner grabbing — in path, query, headers
  and body, including WebSocket upgrades; defence discussion passes.
  **Target-probing cap:** many distinct target IPs from one source in an
  hour (default 50, hashes only) is blocked. Responses leaking
  host:port/banner inventories or index exports are blocked (hash-only
  logging). `auditAttackSurface()` / `--audit-attack-surface <file>`
  audits your own estate: internet-exposed RDP/Telnet/FTP/SMB/VNC,
  databases, ICS/cameras, admin interfaces, EOL/unpatched software,
  shadow IT, default credentials, cert problems, and missing ASM
  inventory / deny-by-default firewall / patching / MFA-VPN / cert
  monitoring / decommissioning, with a fix for each. It never scans or
  queries anyone else. Honest limit: the index already holds whatever you
  expose — close/protect exposed services so the scan finds nothing soft.
  `censysGuard.allowPaths` is for your own authorised ASM endpoints;
  monitor mode logs first; it cannot be switched off.
- **Malware Guard (safe dynamic-malware-analysis defence)** — dynamic
  analysis detonates a suspicious file in an isolated sandbox; done
  unsafely it escapes, spreads, encrypts or phones home. This layer
  blocks unsafe detonation/execution requests, disable-protection-then-
  execute, sandbox/VM evasion, process injection/hollowing, persistence
  planting, C2 beaconing, exfiltration channels, ransomware behaviour,
  credential theft/keyloggers and dropper/loader chains — in path, query,
  headers and body, including WebSocket upgrades; safe-analysis
  discussion passes. Responses leaking C2 indicators, sample-hash
  inventories or persistence indicators are blocked (hash-only logging).
  `auditMalwareLab()` / `--audit-malware-lab <file>` audits your own
  analysis setup: real/work machine use, shared folders/clipboard,
  bridged networking, real credentials in the lab, host AV disabled, no
  snapshots, samples in everyday/cloud folders, and missing isolation /
  network separation / hash-first checks / quarantine, with a fix for
  each. **Safe path:** hash first, reputable sandbox/AV verdict, else
  disposable isolated VM — host-only/no network, snapshots + revert, no
  shared folders/credentials, quarantine vault. It never executes,
  detonates, downloads or improves malware. Honest limit: pattern
  detection is not antivirus/EDR and cannot prove a file safe.
  `malwareGuard.allowPaths` is for your own authorised lab endpoints;
  monitor mode logs first; it cannot be switched off.
- **Static Guard (static malware code-analysis defence)** — static
  analysis inspects code without running it: headers, strings, imports,
  entropy, obfuscation, behaviour indicators. This layer blocks malicious
  code patterns in payloads/uploads — macro auto-run, script-host and
  PowerShell encoded/download-execute chains, eval-of-decoded, hex
  shellcode arrays, decrypt-then-execute, injection/persistence/C2/
  keylogger/ransomware code, LOLBin abuse, packer and anti-debug/anti-VM
  tricks, hard-coded C2 URLs — plus deobfuscate-then-execute,
  analysis-evasion and undetectable-malware creation requests, in path,
  query, headers and body including WebSocket upgrades; safe-analysis
  discussion passes. `analyzeStaticCode()` / `--static-scan <file>`
  scores code/text you own: indicators only, nothing executed, decoded
  payloads never run. Responses leaking malicious code patterns or
  sample inventories are blocked (hash-only logging).
  `auditStaticAnalysis()` / `--audit-static-analysis <file>` audits your
  setup: macros on real machines, macros enabled by default, executing
  decoded content, samples in cloud/everyday folders, trusting a clean
  scan, credentials in the lab, and missing hash-first / static
  inspection / isolation / macro blocking / quarantine / never-execute
  rule, with a fix for each. Honest limit: static indicators cannot prove
  code safe — packed/encrypted/novel malware may show few strings.
  `staticGuard.allowPaths` is for your own authorised analysis endpoints;
  monitor mode logs first; it cannot be switched off.
- **Scam Guard (Scamatrix-style threat-intel scam defence)** — scam
  infrastructure runs on impersonation lures: brand + urgency +
  verify/click, seed-phrase/wallet-drainer theft, OTP harvesting,
  invoice/BEC payment redirection, executive-impersonation payments,
  gift-card/crypto demands, tech-support remote-access fraud,
  investment/crypto and advance-fee lures, prize/parcel/refund phishing,
  look-alike brand domains, IP-address login links, phishing-kit/fake
  login-page creation and QR phishing. This layer blocks those patterns
  in path, query, headers and body including WebSocket upgrades;
  scam-awareness discussion passes; add your own brands via
  `scamGuard.protectedBrands`. Responses carrying scam lures are blocked
  (hash-only logging). `auditScamDefence()` /
  `--audit-scam-defence <file>` audits your controls: bank-detail changes
  by email, OTP sharing, remote-access-for-support, weak SPF/DKIM/DMARC,
  gift-card/crypto rails, seed-phrase flows, and missing callback
  verification / dual approval / training / MFA / reporting, with a fix
  for each. It never sends, hosts or improves a scam. Honest limit:
  pattern/intel defence cannot catch every novel lure — slow down,
  verify out-of-band on a known number, report to your bank/Scamwatch.
  `scamGuard.allowPaths` is for authorised awareness/training pages;
  monitor mode logs first; it cannot be switched off.
- **Video Tools Guard (defence for the 10 open-source tools video)** —
  Nmap, Wireshark, Aircrack-ng, Sherlock, mitmproxy, sqlmap,
  MoneyPrinterTurbo, Chatterbox, Watermarks Remover and Reverse Skill,
  covered together (Sherlock/sqlmap also keep their dedicated OSINT/SQL
  guards). Blocks port/device scanning, packet capture/sniffing, Wi-Fi
  cracking/deauth, username tracing, traffic interception/TLS stripping,
  database extraction, synthetic-video and voice-clone impersonation,
  watermark/C2PA/provenance stripping, and reverse-engineering
  extraction/bypass (Frida pinning/root/licence bypass) in path, query,
  headers (including attack-tool user-agents) and body, including
  WebSocket upgrades; defence discussion passes. Responses leaking
  packet-capture or open-port inventories are blocked (hash-only
  logging). `auditVideoToolsDefence()` / `--audit-video-tools <file>`
  audits your own posture: weak Wi-Fi/WPS, plaintext traffic, voice-as-
  authentication, watermark-trust, secrets in client apps, username
  linkage, loose capture retention, missing asset baseline, and missing
  WPA3/TLS/callback/provenance/server-side-secrets/parameterised-query
  controls, with a fix for each. It never scans, captures, cracks,
  traces, intercepts, clones or reverse-engineers anyone. Honest
  limits: a proxy cannot stop scanning/capture on networks an attacker
  can reach, or prove media real — asset/Wi-Fi hygiene, TLS everywhere,
  callback + code words (never voice auth) and provenance checks are
  the backstops. `videoToolsGuard.allowPaths` is for your own
  authorised lab/training endpoints; monitor mode logs first; it
  cannot be switched off.
- **WhatsApp Guard (WhatsAppGhost-style account-takeover defence)** —
  blocks WhatsAppGhost toolkit patterns, pairing-code/QR and
  linked-device hijack, registration-code theft/bypass, SIM-swap/port-out,
  fake WhatsApp verify/pairing pages, bulk number enumeration/spam/ban
  tools and session/auth theft (Baileys-style) in path, query, headers
  and body, including WebSocket upgrades; defence discussion passes.
  Distinct numbers probed per source are capped (hashes only, codes
  never logged). Responses leaking session/auth material, pairing or
  registration codes, or bulk phone numbers are blocked (hash-only
  logging). `auditWhatsAppSecurity()` / `--audit-whatsapp <file>`
  audits your own hardening: two-step PIN, linked-device reviews,
  never-share-codes, carrier PIN/port freeze, encrypted backups,
  screen/app lock and privacy settings, with a fix for each. It never
  pairs, registers, messages or takes over any account. Honest limit:
  a proxy cannot stop a victim typing a code into a fake page elsewhere
  or a carrier SIM swap — two-step PIN, linked-device reviews, carrier
  freeze and never sharing codes are the backstops.
  `whatsappGuard.allowPaths` is for authorised training/support pages;
  monitor mode logs first; it cannot be switched off.
- **Defence Tools Guard (Vulhub, capa, CyberChef, mitmproxy, TruffleHog,
  PayloadsAllTheThings, Web Check, Sigma, SysReptor, Exegol)** — these
  are mostly defender/testing tools; this layer blocks their misuse:
  vulnerable labs exposed/aimed at targets, capa used to make malware
  undetectable, secrets/stolen data pasted into CyberChef, mitmproxy
  interception of others, TruffleHog harvesting verified secrets from
  other people's repos, payload catalogues aimed at a target/WAF,
  Web Check recon of someone else's site, Sigma detection
  evasion/disabling, SysReptor/pentest-report theft, and Exegol aimed
  at production/targets — in path, query, headers and body, including
  WebSocket upgrades; defence discussion passes. Responses leaking
  pentest-report findings, verified-secret results, exposed-lab or
  recon reports, Exegol workspace material, or bulk findings are
  blocked (hash-only logging). `auditDefenceTools()` /
  `--audit-defence-tools <file>` audits your own lab hygiene: lab
  isolation, local-only CyberChef, secret rotation/scanning, Sigma
  tuning, report access control, authorised scope and capa
  corroboration, with a fix for each. It never runs a lab, scans,
  intercepts, harvests secrets, evades detection or attacks anyone.
  Honest limit: pattern defence-in-depth — isolation, authorisation,
  least privilege, protected evidence and rotation are the backstops.
  `defenceToolsGuard.allowPaths` is for your own authorised
  lab/training endpoints; monitor mode logs first; it cannot be
  switched off.
- **BlackTrace Guard (OSINT tracing defence + user privacy audit)** —
  BlackTrace-style OSINT stitches a username/email/phone/IP/domain into
  an identity graph (linked accounts, breach records, locations, photos,
  family/workplace); pointed at other people that is doxxing/stalking
  fuel. Blocks BlackTrace commands and tracing/unmasking, address/
  location/family/work harvesting, breach-credential lookup,
  linked-account/identity-graph mapping, face/reverse-image
  identification and data-broker/people-search harvesting, in path,
  query, headers (incl. tool user-agents) and body, including WebSocket
  upgrades. Identity-probing cap: >20 distinct emails/usernames probed
  per hour from one source blocked, identities hashed only. Response
  DLP blocks identity-graph profiles, address/location/family details
  with contact info, breach credential records, face-match results and
  bulk personal emails, hash-only logging, on both response paths.
  `auditUserPrivacy()` / `--audit-user-privacy <file>` audits a user's
  own footprint settings (reused usernames, public profile/location,
  published email/phone, breached/reused passwords, weak 2FA, photo
  EXIF/GPS, broker listings, old accounts, guessable recovery details,
  plus missing unique usernames/email aliases/passkeys/private
  profiles/broker opt-outs/breach alerts/metadata hygiene) with a fix
  for each. It never traces, looks up or profiles anyone. Honest limit:
  broker/platform data cannot be recalled by a proxy — minimising what
  you publish is the backstop. `blackTraceGuard.allowPaths` is for own
  consented privacy-audit endpoints; monitor mode logs first; it cannot
  be switched off.
- **Agent Swarm Guard (many AI agents acting as one attacker)** — as
  many layers as practical. (1) Orchestration patterns: spawn/orchestrate
  agents against a target, botnet/swarm attack, proxy/IP/identity
  rotation to evade limits, work division across agents, distributed
  credential stuffing/spraying, MCP/tool-call swarm abuse, AI cost/quota
  draining, staying under per-agent limits. (2) Identical payloads from
  5+ sources in 5 minutes. (3) One fingerprint behind 5+ IPs on
  sensitive/AI paths. (4) Synchronised hits: 8+ sources on one sensitive
  path in a minute. (5) Endpoint division: 10+ sensitive endpoints
  across 5+ sources. (6) Aggregate burst: 25+ sensitive requests/minute
  across 5+ sources. (7) Response DLP for swarm tasking/node lists, and
  a correlated swarm auto-engages the owner kill switch. (8)
  `auditAgentSwarmDefence()` / `--audit-agent-swarm <file>` audits your
  own agent setup (shared credentials, unlimited agents/tools, dangerous
  tools without approval, no kill switch, shared memory/secrets, open
  egress, prompt-injection defence, plus missing per-agent identity/
  scoped tokens, tool allowlists, human approval, rate/cost/concurrency
  caps, sandboxing, audit log, egress allowlist) with fixes. Practical
  Three agent categories are tracked many-at-a-time — Recon
  (probe/scan/enumerate/scrape), Credential (login/signup/reset/
  stuffing/spraying) and Action/Tool (AI prompts, MCP/tool calls,
  shell/delete/payment): 6+ sources in one category in the window
  (`maxSourcesPerCategory`) is a category swarm, and all three
  categories active at once across 6+ sources blocks immediately
  (`classifyAgentSwarm()` is exported, with expanded recon/credential/
  action patterns, `AGENT_CATEGORY_INFO` describing each category and
  its defence, and `categoryStats()` / `stats().categories` reporting
  live events + distinct sources per category and whether all three
  are active at once). The preview shows an original AI bot picture
  for each category — Recon (radar-eyed scanner), Credential (gold
  key-holder) and Action/Tool (tool-armed) — on both the Agent and
  Agent Swarm pages. The compact bottom icons slide left, disappear
  and loop back in from the right (pausing on touch/hover/focus or
  reduced motion, with left/right arrows and swipe), and the whole
  wheel slides in/out on tap or swipe of its handle. Practical
  limits: thresholds tunable in `agentSwarmGuard`, correlation tracks
  sensitive/AI paths only (normal public visitors are not counted),
  own authorised multi-agent endpoints go in `allowPaths`, monitor mode
  watches first, and it cannot be switched off. Defence of your own
  site only — it never commands anyone else's agents.
- **Anon Eye Guard (Tor / IP / DNS defence)** — blocks
  deanonymisation aimed at your site/users: reveal-real-IP behind
  Tor/VPN, WebRTC local/public IP harvesting, DNS-leak and IPv6-leak
  collection, fingerprint correlation, Tor-exit credential
  stuffing/scraping/spam, onion-mirror phishing, bulk IP geolocation,
  DNS tunnelling/exfiltration (long encoded subdomains) and DNS
  rebinding to internal addresses. Response DLP blocks real-IP,
  DNS/WebRTC/IPv6 leak results, WebRTC IP pairs and bulk IP/geo
  lists (hash-only logging); distinct-IP probing is capped per source
  (hashes only). `auditAnonEyePrivacy()` / `--audit-anon-eye <file>`
  audits your own Tor/IP/DNS settings (DNS/WebRTC/IPv6 leaks, kill
  switch, split tunnel, personal logins over Tor, rebinding
  protection, encrypted DNS, Tor Browser, leak testing) with fixes.
  Ordinary Tor/VPN visitors to public pages are not blocked; it never
  deanonymises or tracks anyone. `anonEyeGuard.allowPaths` is for own
  consented anonymity-check endpoints; monitor mode logs first; it
  cannot be switched off.
- **Flipper Guard (Flipper Zero / wardriving defence)** — blocks
  wardriving SSID/BSSID/GPS mapping and WiGLE-style uploads, deauth
  floods, evil-twin/rogue-AP captive-portal harvesting, Bluetooth
  spam, BadUSB keystroke injection, Sub-GHz remote replay,
  RFID/NFC/iButton cloning and infrared brute aimed at your
  site/users. Response DLP blocks wardriving inventories,
  captured handshakes/PMKID and cloned-card/Sub-GHz material;
  distinct-BSSID probing is capped per source (hashes only).
  `auditFlipperDefence()` / `--audit-flipper <file>` audits WPS,
  WPA3, PMF, guest network, rogue-AP monitoring, encrypted access
  cards, rolling-code remotes and USB control. It never wardrives,
  deauths or clones anything; `flipperGuard.allowPaths` is for own
  authorised wireless-audit endpoints, monitor mode logs first, and
  it cannot be switched off.
- **Firewall Settings Guard (extra security — prevent tampering)** —
  disable/flush/allow-all/open-all-ports patterns and
  iptables/nft/ufw/pfctl/netsh tampering are blocked outright.
  Normal firewall/security settings changes (write methods on
  settings paths) require a fresh owner-signed assertion
  (`signFirewallSettingsAssertion`, HMAC key in
  `FIREWALL_SETTINGS_KEY`, action `METHOD /path`, default 10-minute
  freshness) — a stolen admin session alone cannot change settings,
  and with no key configured changes fail closed while read-only
  viewing works. Add-to-trusted, delete-rules/blocklist,
  open-port-to-internet and bypass-MFA/VPN tampering are blocked;
  rule/trusted-network exports in responses are blocked; approved
  changes are logged. `auditFirewallSettings()` /
  `--audit-firewall-settings <file>` audits default-deny, admin
  exposure, UPnP, port forwards, IPv6 firewall, MFA, VPN-only admin,
  backups and change logging. It never changes any firewall itself.
- **ARTEX Guard (autonomous AI-hacking defence, merged into the
  other layers)** — ARTEX-style tools orchestrate AI agents/tools
  like a hacking framework through the side door. This layer blocks
  autonomous AI hacking agents aimed at a target, side-door/backdoor
  agent access, coordinated agent swarms, AI tool-chaining (MCP) for
  exploit/persistence/exfiltration, self-directing/detection-evading
  agents, prompting AI to hack/steal, and AI-agent recon, credential
  and action attacks. It is merged, not siloed: hits are classified
  into the Agent Swarm 3 categories (Recon / Credential / Action-Tool,
  `classifyAgentSwarm()` + `stats().categories`), ARTEX patterns also
  score in AI Defence (`inspectAiPayload()`) on AI endpoints, and
  requests still pass Exploit, Secret/Shell, Clone, User Access, AAA,
  VPN-only admin, persistence MFA and the owner kill switch.
  Response DLP blocks ARTEX run reports, attack plans, agent
  tool-call transcripts and bulk findings; distinct target-host
  probing is capped per source (hashes only).
  `auditArtexDefence()` / `--audit-artex <file>` audits your own
  AI-agent settings (unrestricted agents, human approval, shared
  keys, untrusted MCP/plugins, kill switch, agent logging, tool
  allowlists, scoped tokens, sandboxing, egress allowlist, rate/cost
  caps, injection testing) with fixes. It never runs or commands any
  hacking agent; `artexGuard.allowPaths` is for own authorised
  AI-defence/training endpoints, monitor mode logs first, and it
  cannot be switched off.
- **Military Command Guard (military-style defensive posture)** —
  a security bot run like a disciplined guard force, for your own
  site/app only. Military *style* only — **not** a military
  certification, accreditation, government approval, weapon system or
  targeting tool. Critical actions (API-key creation, payout changes,
  deploys, backup restore, role changes, firewall/kill-switch changes,
  plus your own `militaryGuard.criticalPaths`) need the **two-person
  rule**: a commander AND a different approver, asserted by your app
  as a fresh HMAC-signed order (`signMilitaryOrder`, key in
  `MILITARY_COMMAND_KEY` env, 10-minute freshness, single-use nonce —
  replays refused). **Need-to-know compartments**
  (`militaryGuard.compartments`: path prefix + clearance) open only
  for a signed clearance assertion covering that area.
  **Break-glass** emergency access needs a signed order plus a written
  reason, lasts at most `breakGlassMinutes` (default 15), works once
  and always alerts the owner for review. Every approval/denial is
  hash-chained (`stats().auditChain`, `stats().posture`
  GREEN/AMBER/RED/LOCKDOWN from recent denial rate). Forged command
  authority, two-person/clearance bypass, audit-trail disabling,
  classified/compartment exfiltration, break-glass abuse,
  social-engineering the approver, single-person critical actions and
  shared command keys/accounts are blocked; classified/compartment
  exports in responses are blocked (hash-only logging). No key =
  critical/compartment actions fail closed while normal browsing and
  viewing still work. `auditMilitaryDefence()` /
  `--audit-military <file>` audits your own settings (single-person
  approvals, shared accounts/keys, missing audit trail, permanent
  break-glass, no compartments, standing admin, two-person rule,
  signed orders, hash-chained WORM audit, drills, key rotation,
  access reviews) with fixes. It cannot be switched off; monitor
  mode logs first; `militaryGuard.allowPaths` is for own authorised
  training endpoints.
- **Eagle OSINT Guard (one-seed dossier / people-search defence)** —
  E4GL3OS1NT-style Termux OSINT kits take one seed (username, email,
  phone, IP or photo) and fan out across social profiles,
  breach/leak databases, people-search sites and reverse image/face
  search to build a dossier on a person. This layer blocks requests
  asking your app/proxy to run or relay that: Eagle OSINT tool
  commands/user-agents, one-seed dossier/profile building,
  multi-source identity aggregation, breach/stealer-log/combo-list
  lookups or trading about someone else, people-search pivots (home
  address/family/workplace/school from one seed), social-graph
  mapping, face/reverse-image identification, username/email
  existence sweeps, Termux OSINT kits aimed at a person, and
  doxxing. It caps distinct identity seeds probed per source per
  hour (`eagleOsintGuard.maxDistinctSeedsPerHour`, hashes only —
  seeds are never stored or logged) and blocks identity-dossier /
  OSINT-report exports, breach/stealer-log records and bulk
  personal-identity bundles in responses (hash-only logging).
  Checking your **own** exposure (own email breach check, privacy
  audit, data-broker opt-outs) passes. `auditEagleOsintDefence()` /
  `--audit-eagle-osint <file>` audits your own exposure (publicly
  listed personal email/phone/address, same username everywhere,
  public profiles/friends list, no breach alerts/reused passwords,
  photo EXIF/GPS, data-broker listings, old accounts,
  family/workplace exposure, unique usernames, email aliases,
  private profiles, passkeys/2FA, breach alerts, broker opt-outs,
  EXIF stripping, old-account cleanup, self-audit) with fixes. It
  never runs, installs or improves any OSINT tool and never looks
  anyone up; original layer, no code/artwork copied from the
  screenshot tool. It cannot be switched off; monitor mode logs
  first; `eagleOsintGuard.allowPaths` is for own authorised
  privacy-training endpoints.
- **Anti-Malware Guard (anti-malware program layer)** — like
  antivirus standing at the door of your own site/app: malware
  being delivered, hosted, uploaded or downloaded through your
  site is quarantined (blocked) before it reaches your users.
  Blocks malware delivery/hosting/distribution (droppers, loaders,
  trojans, stealers, keyloggers, RATs, backdoors, rootkits,
  cryptominers), antivirus/Defender/EDR disabling and evasion,
  crypter/packer/FUD anti-detection, ransomware behaviour and
  ransom demands, stealer/keylogger credential theft,
  RAT/backdoor/botnet/C2 control, fake-antivirus/scareware
  alerts, malicious macro documents, drive-by downloads and fake
  software updates, persistence planting, backdoored/supply-chain
  packages and download-cradle commands. Actual executable
  signatures (MZ/ELF/Mach-O) in a request body are quarantined,
  distinct executable filenames staged per source per hour are
  capped (`antiMalwareGuard.maxDistinctExecutablesPerHour`,
  hashes only), and ransom notes, fake-antivirus alerts,
  C2/stealer panels and bulk payload bundles in responses are
  blocked (hash-only logging). Removing malware, running your own
  antivirus scan and quarantining a suspicious file pass.
  `auditAntiMalwareDefence()` / `--audit-antimalware <file>`
  audits your own anti-malware posture (antivirus/EDR off or
  expired, macros enabled, unpatched software, daily admin use,
  no/untested backups, sideloading, USB autorun, quarantine
  misuse, real-time protection, EDR, automatic updates,
  immutable backups, least privilege, macro blocking, download
  scanning, app allowlisting, phishing training) with fixes. It
  never runs, installs, improves or distributes any malware and
  never scans anyone else's device. Honest limit:
  pattern/signature defence-in-depth at the proxy — **not** a
  replacement for endpoint antivirus/EDR on devices, automatic
  updates, least-privilege accounts and immutable backups; a
  clean result here is not proof a file is safe. It cannot be
  switched off; monitor mode logs first;
  `antiMalwareGuard.allowPaths` is for own authorised
  anti-malware training endpoints.
- **User Access Agent Guard (extra security for agents in user areas)**
  — agent-like requests (agent/bot/tool user-agents, agent/MCP identity
  headers, headless/automation signals) to `/account`, `/settings`,
  `/profile` or `/billing` (configurable `userAccessGuard.protectedPaths`)
  must present BOTH a fresh signed user 2FA assertion (authenticator/
  passkey; email only with `allowEmailMethod: true`) AND a fresh signed
  agent-identity assertion (`signAgentAccessAssertion`, key in
  `AGENT_ACCESS_KEY`) issued by your app for that user, presented as
  `x-xgo-agent-*` headers alongside the `x-xgo-2fa-*` headers. Either
  alone is refused; headers are stripped upstream; identities hashed in
  logs; human browser traffic is unaffected; fail-closed with no keys
  configured. `auditUserAccessAgents()` /
  `--audit-user-access-agents <file>` audits shared sessions, agents
  changing password/email/payout without approval, anonymous/unlogged
  agent access, long-lived tokens, and missing fresh 2FA/signed
  identity/human approval/revocation/audit logging, with fixes. It
  cannot be switched off; monitor mode logs first. Honest limit: a
  perfectly disguised agent may not look agent-like — session binding,
  passkeys, AAA and persistence MFA are the other layers.
- **Mobile Compromise Guard (MVT-style phone compromise defence, on
  top of extra security)** — MVT helps check a phone you own for signs
  of compromise/spyware; this layer blocks misuse aimed at your site:
  covert spyware/stalkerware, forensic extraction or backup decryption
  from someone else's phone, Lockdown/MDM/biometric bypass, covert
  phone tracking, and IOC harvesting. Response DLP blocks MVT IOC
  results, forensic reports, device identifiers (IMEI/serial/UDID),
  backup key material and bulk indicators, hash-only logging, on both
  response paths; device-identifier probing is capped per source.
  `auditMobileCompromise()` / `--audit-mobile-compromise <file>` audits
  your own phone hardening (jailbreak/root, unknown profiles/MDM,
  outdated OS/auto-update off, sideloading, unencrypted backups,
  weak/shared passcode, exposed forensic reports, plus missing
  automatic updates, Lockdown Mode/advanced protection, regular
  reboots, profile/app/linked-device reviews, phone biometric
  passkeys, encrypted backups and own-device MVT/expert help) with
  fixes. **Double layer phone biometrics passkey:** set
  `mobileCompromiseGuard.requirePhoneBiometricPasskey: true` and
  protected areas (`/account`, `/settings`, `/profile`, `/billing` by
  default) require BOTH a fresh WebAuthn passkey assertion
  (`x-xgo-2fa-*`, method `webauthn`, key `TWO_FACTOR_KEY`) AND a
  separate fresh signed phone-biometric assertion
  (`signPhoneBiometricAssertion`, key `PHONE_BIOMETRIC_KEY`, headers
  `x-xgo-phone-*`) recording Face/Fingerprint user verification on an
  iOS/Android **phone only** — desktop platforms, either layer alone,
  stale or unsigned assertions are refused. Biometrics never leave
  the phone; the bot holds no biometric data, only checks signed
  assertions your app issues after the phone verifies the user. It
  cannot be switched off; monitor mode logs first; `allowPaths` for
  own consented device-support endpoints. Honest limit: a proxy
  cannot prove a phone is clean — updates, Lockdown Mode, reboots,
  removing unknown profiles/apps, passkeys and expert help are the
  backstops.
- **Deep-HLR Guard (phone HLR/OSINT lookup defence)** — Deep HLR
  lookups query carrier data for a number (carrier, ported, roaming,
  active/reachable, MSC/VLR hints, IMSI-linked data); on other
  people's numbers that is tracking and SIM-swap targeting fuel. This
  layer blocks Deep-HLR/HLR lookup abuse, MSC/VLR/SS7 location
  tracking, carrier/roaming/ported probing, IMSI harvesting and
  HLR-assisted SIM-swap targeting aimed at your site, blocks
  HLR/carrier/roaming/MSC results, IMSI and bulk HLR numbers in
  responses (hash-only logging, both response paths), and caps
  distinct-number probing per source. `auditDeepHlrPrivacy()` /
  `--audit-deep-hlr <file>` audits your own number privacy (public
  number, SMS-only 2FA, no carrier PIN/port freeze, unlimited lookup
  endpoint, exposed HLR data, discoverability-by-number, plus missing
  carrier PIN/port freeze, passkeys, masking/relay, lookup
  rate-limiting, broker opt-outs and generic enumeration-safe
  responses) with fixes. It cannot be switched off; monitor mode logs
  first; `allowPaths` for own consented number-check endpoints. It
  never looks up any number. Honest limit: carriers/brokers already
  hold HLR data — number privacy, carrier PIN + port/SIM freeze and
  passkeys over SMS are the backstops.
- **2FA security (for the user)** — two parts. (1) Owner/admin: the TOTP
  authenticator gate now does **step-up** — sensitive/persistence changes
  (API keys, webhooks, roles, backups…) need a *fresh* 2FA pass within
  `twoFactor.freshMinutes` (default 10), not just any unexpired session
  cookie (`twoFactor.sessionMinutes`, default 60); codes are one-use with
  per-IP + global guess caps. **One-time recovery codes**:
  `node --experimental-strip-types defence-bot.ts --2fa-setup` prints 8
  codes once (store offline) plus `MFA_RECOVERY_HASHES` for the
  environment — only hashes are stored, each code works exactly once,
  rotate the set after any use. (2) Per-user: each user enrols 2FA in
  your app (authenticator or, stronger, passkey/WebAuthn); after the app
  verifies it, the app issues a short-lived HMAC-signed assertion
  (`signTwoFactorAssertion`, key in `TWO_FACTOR_KEY`) that the user
  presents as `x-xgo-2fa-*` headers. Set `twoFactor.userPaths` (e.g.
  `["/account", "/settings"]`) and the proxy refuses those areas without
  a fresh (default 10-minute), correctly-signed assertion recording the
  method (`totp`/`webauthn`/`recovery` — SMS is refused by default);
  assertion headers are stripped before reaching your app, so clients
  cannot forge or replay beyond the freshness window. A stolen session
  cookie alone no longer opens user account areas. `auditTwoFactorSettings()`
  checklists your own 2FA settings (SMS/email-only, email codes without
  expiry/one-time use, missing recovery codes, no step-up, no rate
  limiting, admins not mandatory). (3) **Email security code sent as
  well**: set `twoFactor.emailCodes.enabled: true` and the owner/admin
  gate gains an “Email me a security code” button. A 6-digit code is
  generated, stored only as an HMAC hash, bound to that browser
  challenge, expires in 10 minutes (configurable, max 30), works once,
  and guessing (5 tries), resending (60-second cooldown, 5/hour/IP) and
  cross-site requests are capped/refused. The page shows only a masked
  address (`o***@example.com`); the code itself appears only in the
  email. Delivery is a signed webhook to your own mail provider/app —
  set `EMAIL_2FA_TO` (owner address), `EMAIL_2FA_WEBHOOK_URL` (https;
  http only for localhost testing) and `EMAIL_2FA_WEBHOOK_KEY` (HMAC
  `x-xgo-signature` over `timestamp.body`) in the environment; this bot
  holds no mailbox or mail password. Your mailer receives
  `{to, subject, text, code, expiresMinutes, purpose}` and sends it.
  Per-user email codes work the same way in your app
  (`EmailCodeStore` + `sendEmailSecurityCode` are exported), and signed
  `email` assertions are accepted only with
  `twoFactor.emailCodes.allowUserMethod: true`. Honest limit: email is
  weaker than authenticator/passkey 2FA — a taken-over inbox defeats it
  — so keep it alongside TOTP/passkeys, never the only admin factor.
  TOTP is not phishing-resistant; passkeys in the app are. The proxy
  cannot enrol users for you — enrolment/recovery UX is the app's job.
  `twoFactor` cannot be switched off; monitor mode logs first.
- **Agent Guard** — behavioural scoring of every request: rapid endpoint
  enumeration, sensitive-endpoint probing, error harvesting, sequential
  record-ID walking, query fuzzing, write-operation spread, machine-regular
  timing, scanner user-agents, SSRF callbacks to internal/cloud-metadata
  addresses, injection patterns, executable-upload attempts, sessions used
  from many IPs, and distributed agents rotating IPs behind one fingerprint
  or subnet. Score 50+ slows the source (429), 80+ blocks it (escalating
  1h → 24h, saved to disk); keeping probing through a slow-down escalates to
  a block. Five sources acted on at once raises a swarm → RED lockdown.
- **Credential Guard** — sliding-window velocity limits for login, sign-up,
  password reset/change and checkout, bucketed independently by IP, subnet,
  browser fingerprint, hashed account and account+subnet pair, so IP rotation
  does not reset the count. Limits return 429 + `Retry-After` instead of
  hard-locking the account (attackers cannot lock the owner out); a success
  after repeated failures alerts. Account identifiers are stored/logged only
  as short SHA-256 hashes.
- **Password screening** — sign-up, reset and password-change bodies are
  checked for minimum length (12 by default), common passwords, account/site
  context words and repeated/sequential patterns, plus the leaked-password
  check below. Passwords are never logged.
- **Cross-site + cookie hardening** — state-changing requests with a foreign
  `Origin`/`Sec-Fetch-Site` are blocked (session-riding/CSRF), webhooks and
  callbacks exempt; missing `SameSite`/`Secure`/`HttpOnly` are added to
  session-like cookies; hop-by-hop headers are stripped both ways.
- **Persistence MFA** — creating API keys, tokens, webhooks, SSH keys, roles,
  users, backups, plugins etc. requires a fresh authenticator-app (TOTP)
  cookie first, so a stolen session alone cannot plant a back door.
- **Payload inspection** — small bodies on sensitive/write routes are checked
  for SSRF callbacks, injection patterns, XXE, prototype-pollution keys,
  unsigned JWTs, GraphQL batching/introspection, executable uploads and
  privilege fields before they reach your site. Bodies are never logged.
- **Proxy hardening** — Host allowlist, absolute-URL rejection, spoofable
  forwarding/override headers stripped, TRACE/CONNECT refused, slow-loris
  timeouts, security headers, no-store on sensitive responses, server
  banners removed.
- Plus the original layers: rate limits, probe/trap blocking, login lockout,
  credential-stuffing detection, leaked-password rejection at sign-up,
  GREEN/AMBER/RED threat levels with lockdown, tamper-evident signed audit
  log, file + folder integrity watch (new dropped files reported), offline
  USB/network monitoring, GPS spoofing guard, quantum-ready HTTPS
  (X25519MLKEM768), safe-checkout example, hardened WireGuard VPN script + VpnGuard.

Research basis for the VPN/Dropbox upgrade (threat-model ideas only — all
code here is original Xgo, nothing copied, so no licence obligations are
taken on; credit where due): public GitHub defensive work including
mikeholp87/aegis-vpn (MIT OR Apache-2.0 — kill-switch/DNS/IPv6 leak checks,
rejecting script-hook directives in imported configs),
fidpa/ubuntu-server-security (MIT — nftables/WireGuard hardening templates),
sergibarroso/wireguard-vpn-setup (MIT — watchdog, unattended updates,
remote logging), and OWASP-style webhook guidance (raw-body HMAC,
timing-safe compare, replay dedupe/idempotency, secret rotation).

Premium A$20/month · By Joel Garland

## Professional product information

- **Product:** Xgo Decepticon Defence Bot v1000.0 — defensive protective
  proxy for your own website/app, six firewall layers + AAA top layer,
  military-grade *style* engineering (zero-trust, fail-closed,
  least-privilege); not a military certification or government approval.
- **Included:** complete defence software (`defence-bot.ts`), 43-page
  guide/control panel (installable phone app), setup steps, simulated
  false-attack test (19/19 blocked, 4/4 normal allowed), signed
  hash-chained audit log.
- **Requirements:** your own server/hosting, Node 22.6+, HTTPS in
  production, secret keys in environment variables only, monitor mode on
  staging first.
- **Price:** **Standard app $10 — half the app features**;
  **Premium A$20/month subscription — full access to everything in
  the app**, including the complete software package: phone app plus
  PC/Windows, Mac and Linux programs (cancel any time with Stripe;
  PayPal still being set up) · By Joel Garland · Xgo Australia.
- **Professional standard:** 232 test groups, fail-closed critical actions, hash-only
  logging, honest limits stated per layer; no guarantee against every
  possible attack — keep the app patched, MFA on, backups tested.

## Premium subscription (independent — Stripe + PayPal)

**👑 Premium — A$20/month full access** — [Subscribe with Stripe
(live)](https://buy.stripe.com/7sY14nbvdgUp8IebJM33W00); PayPal checkout still being set up (see
`PAYMENTS-DESIGN.md`)

moelzy chose independent payments instead of relying on Gumroad.
The front page (`index.html`) has one purchase button: **Premium —
A$20/month full access · Subscribe with Stripe**, linking straight
to his live public Stripe Payment Link (https://buy.stripe.com/7sY14nbvdgUp8IebJM33W00).
PayPal subscription checkout is still being set up. There is no separate Buy Now /
one-time software button. The Premium subscription includes the
complete package — phone app, PC/Windows software, Mac program and
Linux program — plus full access to everything in the app, future
updates and new defence layers while subscribed, updated Attack Test
cases, priority support, one setup check, monthly security report
template, up to 3 websites and early access. Standard app is $10 with
half the app features. Pay only on the real Stripe or PayPal
checkout — never by bank transfer, gift card or code. Stripe
checkout is live now; PayPal is still being set up. No payment is
taken in this app itself; payouts go to moelzy's bank through
Stripe/PayPal, and his bank/tax/secret-key setup stays inside those
accounts only. Cancel any time with Stripe (or PayPal once live). Full design + owner
checklist: `PAYMENTS-DESIGN.md` (`GUMROAD-LISTING.md` is history).

Open `index.html` for the picture guide, or read on.

## Phone app (installable PWA)

The guide/control panel (`index.html`) is an installable phone app:
`manifest.webmanifest` + `sw.js` + `icon.svg` / `icon-maskable.svg`.
Open the live HTTPS link on your phone and tap **Install Xgo Defence app**
(Android/Chrome), or Share → **Add to Home Screen** (iPhone/iPad). It
opens full-screen from the home screen and the guide works offline. In
the app the **icon bar is hidden by default** so the page fills the
screen: **swipe left** for the next page and **swipe right** for the
page before (looping around all 43 pages, with a small page pill such
as “Guide · 1 of 43 · swipe”), or tap **Show icons** to bring the
icon bar back and tap an icon instead. Clear sideways swipes only —
up/down scrolling still works, and swipes on buttons, links or the
phone mockup never change the page. The service worker caches only
this package's own static shell — never API, admin, account, login or
checkout responses. Honest limit: the installed
app is the guide/control panel only; the protective proxy itself still
runs on your server (below), and install needs HTTPS, so a local preview
file cannot install.

**Designed phone app + Google Play design:** the preview's **Phone App**
page shows the phone-sized design (portrait, one-thumb Home / Alerts /
Layers / Buy tabs, sample data labelled) and `PHONE-APP-DESIGN.md` holds
the full design — screens, Google Play AAB/TWA packaging, store listing
(icon 512×512, feature graphic 1024×500, screenshots 1080×1920),
data-safety/privacy answers, and pricing (Standard app $10 half
access, Premium A$20/month full access including the complete
software package;
a Play version must use Google Play Billing). Honest limit: designed
only — **not on Google Play yet, nothing submitted**; publishing needs
moelzy's own developer account, signing key, name trademark check and
store review. 232 tests.

**Standard half / Premium full (app tiers):** Standard app $10 gets
half the app features — Home protection status, basic alerts, six
layers + AAA overview, setup steps, Attack Test summary, 1 website.
Premium A$20/month subscription gets full access to everything in
the app: all 43 defence pages, detailed alerts and signed audit
history, plus future updates and new defence layers
included while subscribed, updated Attack Test cases, priority support,
one setup check (secrets redacted, never shared), a monthly security
report template from the signed audit log, up to 3 websites (one-time
covers 1), and early access to new Xgo security pages. Designed only —
Stripe checkout is live now; cancel any time with Stripe, the app
returns to Standard half access and the downloaded copy keeps
working (no remote kill switch on a buyer's server). In-app tier
locking is still being finished.

## Quick start (your server, Node 22.6+)

```bash
npm run setup -- --host yoursite.com   # ⚡ one-click: config.json + private .env keys + vpn-setup.sh
node --experimental-strip-types defence-bot.ts --init       # config.json + vpn-setup.sh
node --experimental-strip-types defence-bot.ts --mfa-setup  # prints your MFA secret once
```

1. Edit `config.json` — `target` is your website (e.g. `http://127.0.0.1:3000`),
   `port`/`key`/`cert` for HTTPS, `trustedIps` (allowlist your own IP first!),
   `watchFiles`, `mfaPaths`. See `config.example.json`.
2. Set secrets as environment variables — never in code or Git:
   `LOG_KEY` and `MFA_SECRET`, each 32+ characters. Optional: `KILL_SWITCH_KEY` (owner kill switch), `VPN_DEVICE_KEY` (device assertions), `DROPBOX_APP_SECRET` (Dropbox webhooks), `AAA_KEY` (role assertions).
3. `npm start` — then test on staging before real traffic.
4. `npm test` — 195 test groups, including live proxy + MFA/2FA + every
   guard (Agent, Credential, Image, VPN, Dropbox, AI/kill switch,
   Legacy/DDoS, Sentinel, Clone, Secret/Shell, AD Paths, Exploit, SQL,
   OSINT Privacy, Subdomains, Censys, Malware, Static, Scam, Video Tools, WhatsApp, Defence Tools, BlackTrace, Agent Swarm, User Access, Mobile Compromise, Deep-HLR)
   + cross-site/cookie tests.

Optional config: `vpn` (`networks`, named `peers` with expiry/scope, `requireForPersistence`, `requireDeviceAssertion`), `dropbox` (`webhookPaths`, `blockSensitivePublicLinks`), `aiDefence` (`maxRequestsPerMinute`, `maxPromptChars`, `aiPaths`), `killSwitch` (`path`, `autoEngageOnSwarm`, `autoReleaseMinutes`), `legacyGuard` (`allowPathPrefixes`), `ddosGuard` (flood limits), `sentinel` (`inspectAllWrites`, `maxDecodedBytes`, `maxCompressionRatio`, `maxResponseInspectBytes`, `allowResponsePaths`, `blockStackTraces`), `cloneGuard` (`blockScore`, `allowPaths`), `secretShellGuard` (`blockScore`, `allowPaths`, `allowResponsePaths`), `adminNetwork` (admin only from your VPN range, CIDR
`"10.8.0.0/24"` or prefix `"10.8.0."`), `trustedNetworks`/`blockedNetworks`
(CIDR ranges, IPv4/IPv6, blocked wins), `allowedHosts` (your real hostnames —
set this), `trustedOrigins`, `crossSiteGuard` (default `true`),
`crossSiteExemptPaths`, `cookieHardening` (default `true`),
`minPasswordLength` (default `12`), `leakedPasswordFailClosed` (default
`false`), `bindMfaToIp` (default `false`), `credentialGuard`
(`mode`: `"enforce"` or `"monitor"`), `contentSecurityPolicy` (optional;
none imposed by default), `persistenceMfa`
(default `true`; set `false` only if your API clients cannot do MFA),
`agentGuard` (`mode`: `"enforce"` or `"monitor"` to watch scores first,
`slowScore`, `blockScore`, `slowMinutes`), `watchDirectories` (folders such
as your web root — new files are reported), `firewall` (`mode`, `maxConcurrentPerIp`, `maxConcurrentTotal`,
`maxQueryParams`), `honeytokens` (decoy secrets — any use blocks + alerts),
`allowWebSockets` (default `false`; when `true`, upgrades still pass L1/L3
+ same-origin checks), `maxUploadBytes` (default 25 MB), `imageGuard`
(`mode`: `"enforce"` default or `"monitor"` — it cannot be switched off,
`strictMetadata`, `allowedFormats`, `maxPixels`, `maxDimension`,
`maxInspectBytes` default 10 MiB — larger image bodies are refused 413
fail-closed, raise it knowingly for big-photo sites, `mirrorIpThreshold`), `aaa` (`protectedPaths`, `roleRules`, `roleKeyEnv`), `captcha`
(`provider`: `turnstile`/`hcaptcha`, `secretEnv`, `kinds` — secret stays in
an environment variable), `gpsDevice` (NMEA serial feed),
`offline` (known USB/hosts), `blockFile`, `logFile`.

Tip: run Agent Guard in `"monitor"` mode for a day on a busy site, read the
signed log, then switch to `"enforce"` and allowlist your own IP first.

## Honest limits

- **Defensive only, own systems only.** No scanning, attacking, password
  guessing or exploits. Only protect sites/machines you own or have clear
  written permission to protect.
- Not an antivirus, penetration test, security audit or guarantee.
- Bans are real and persist in `blocks.json` — allowlist yourself first.
- Single-server state; multi-server needs shared storage (e.g. Redis).
- Image Guard structural checks catch polyglots, appended payloads and
  metadata carriers, but no proxy can prove an image carries no
  steganographic payload hidden in its pixels. For the strongest guarantee,
  re-encode uploaded images and strip metadata in your app, serve them from
  a separate domain with `Content-Disposition`/`nosniff`, and never execute
  anything from an uploads folder. AVIF/HEIC/TIFF are refused by default
  because this package cannot structurally verify them yet.
- Agent Guard is behavioural scoring, not magic: a slow, patient agent that
  behaves exactly like a normal visitor is hard for any proxy to spot. It
  raises the cost and catches the noisy majority — keep your app patched,
  use MFA everywhere, and watch the signed log.
- Persistence MFA can break API clients that create keys/webhooks without a
  browser session; allowlist their IP or set `persistenceMfa: false` knowingly.
- Behind a CDN/proxy, client-IP handling must be configured correctly or
  bans can hit the proxy. `x-forwarded-for` is set for your site to read.
- Leaked-password (Have I Been Pwned k-anonymity: only 5 hash characters
  are sent, with padded responses) and Tor exit-list checks need internet
  and fail open offline by default; `leakedPasswordFailClosed: true` pauses
  password-setting (503) when the leaked check is unavailable.
- Breaking-change notes: new passwords need 12+ characters by default; the
  cross-site guard may block legitimate cross-origin browser posts unless
  `trustedOrigins`/exempt paths are set; credential velocity limits may slow
  shared NATs (trusted networks still keep account/pair limits); cookie
  hardening may affect session-named cookies your JavaScript reads; auth
  bodies over 256 KB are rejected (413).
- No proxy can stop credential reuse if the app accepts breached passwords
  without MFA, or if a session/device is already compromised. TOTP is not
  phishing-resistant — passkeys/WebAuthn in the protected app are stronger.
- VPN-only admin will lock you out if your peer expires/is revoked or the
  tunnel is down — keep a second named peer and test before enforcing.
  Device assertions need your client/app to sign requests; without them a
  compromised VPN device is still a trusted network position (MFA still applies).
- Dropbox defence verifies webhooks/links/headers at your proxy; it cannot
  fix sharing settings inside Dropbox itself — audit shared links, link
  passwords/expiry and app scopes in Dropbox too, least-privilege scopes only.
- AI defence is pattern/behaviour based: novel prompt injections can slip
  past, and legitimate security-research prompts may be blocked (`monitor`
  mode watches first). The kill switch is owner-only by design; losing
  `KILL_SWITCH_KEY` means rotating it on the server, there is no back door.
- Sentinel response DLP scans text responses up to
  `maxResponseInspectBytes` (1 MiB default); larger text is scanned to the
  cap then streamed, and binary/SSE streams pass through unscanned. A
  genuine secret-returning endpoint (key export) needs
  `sentinel.allowResponsePaths`. Inspecting every small write body can slow
  chatty APIs — `sentinel.inspectAllWrites: false` returns to
  sensitive-routes-only, knowingly.
- Secret + Shell Guard is pattern/entropy based: it cannot find a secret
  that looks like ordinary text, and a novel reverse-shell encoding may slip
  past. Rotate any secret that was ever committed or served, run a scanner
  (TruffleHog/Gitleaks, shipped `.gitleaks.toml`) in CI + pre-commit on your own repos, enable GitHub
  secret scanning/push protection, and put an egress firewall on the app
  server so a shell has nowhere to connect. Legitimate security-tool
  endpoints may need `secretShellGuard.allowPaths`/monitor mode.
- AD Path Guard audits only a graph/settings export you hand it — it does
  not connect to Active Directory, so it cannot see live ACLs, sessions or
  GPOs you did not export, and pattern blocking cannot stop an attacker
  already inside with valid credentials. Real fixes live in AD itself:
  tiering, LAPS, Protected Users, gMSA, LDAP/SMB signing, removing standing
  Domain Admins and dangerous ACLs/delegation, then re-auditing. Legitimate
  AD-admin tooling endpoints may need `adPathGuard.allowPaths`/monitor mode.
- Clone Guard is pattern/behaviour based: it cannot stop someone screenshotting
  a public page by hand, and legitimate own-work rebuild prompts may need
  `cloneGuard.allowPaths`/monitor mode. Plugin-manifest audit is a warning
  system, not a sandbox — only install plugins you trust, least-privilege.
- Next layers beyond any proxy (see `HARDENING_ROADMAP` in code): CDN
  volumetric absorption, passkeys/mTLS for admin, immutable backups +
  restore drills, remote WORM log shipping + signed alerts, dependency
  pinning/SBOM/signed releases, certificate-transparency + DNS CAA/DNSSEC +
  email DMARC, upload AV scan/re-encode, app-server egress allowlist, and
  shared state (Redis) for multi-instance deployments.
- Legacy Guard fails closed and may block a genuine old app path — allowlist
  the exact prefix knowingly, or run `monitor` first and read the signed log.
- DDoS Guard sheds application-layer floods; a large volumetric attack must
  be absorbed by your CDN/host. Router guidance cannot fix an end-of-life
  modem that no longer receives security updates — replace it.
- Name note: “Decepticon” needs a trademark check before commercial sale and
  may need renaming. Original Xgo code/artwork, no copied logo, and no
  affiliation with any film, toy or red-team project of a similar name.
- Quantum-ready key exchange needs Node built with OpenSSL 3.5+;
  unsupported visitors still connect the classical way.
- `config.json`, `*.pem`, `staff1.conf`, logs and block lists are
  git-ignored. Keep secrets out of GitHub.

## Simulated false-attack test

Test the bot by attacking it safely yourself:

```bash
npm run simulate
# or: node --experimental-strip-types defence-bot.ts --simulate-attacks
```

This sends 19 harmless, synthetic "false attacks" plus 4 normal-traffic
cases **only** to a throwaway copy of the bot on 127.0.0.1 (loopback) in
front of a fake local website. Nothing leaves the machine, no real
malware/exploit/tool is run, and no other site is touched. Each case gets
a fresh bot so an earlier ban cannot hide whether the next layer works on
its own. The report prints PASS/FAIL per case with HTTP status, attacks
blocked (19/19 at v1000.0), normal traffic allowed (4/4, no false
positives), and exits non-zero if anything is missed or falsely blocked.

Honest limit: simulated attacks only — a clean run is **not** proof that
nobody can attack a real deployment. Keep the bot updated, start in
monitor mode, test on your own staging site, and never point attack tests
at a site you do not own or have written permission to test.

## Permission rules

Ask first before coding: open an issue and wait for moelzy to agree.
No direct pushes to `main`. Pull request only, at least one approval
from moelzy, and moelzy merges himself.

All Rights Reserved — Copyright (c) Joel Garland / Xgo. No copying,
redistribution or commercial use without written permission, except
using the purchased copy as intended.

- **Set it up page:** the front “Set it up” button opens its own point-by-point setup page (39th page, Setup Steps wheel icon) with a labelled AI-generated realistic setup picture, seven numbered steps, the visitor → Defence Bot → website diagram, and honest military-grade-style limits (style, not certification). 212 tests.
- **Smaller wrapping phone text:** body/headings/cards/steps/diagrams use a compact phone type scale, step/flex/grid children can shrink (`min-width:0`), long words/code wrap, and code blocks wrap instead of running off the right edge. 212 tests.
- **Attack Test (simulated false attacks):** `npm run simulate` / `--simulate-attacks` sends 19 synthetic attacks + 4 normal cases to a throwaway loopback bot (fresh bot per case), reports PASS/FAIL with HTTP status, 19/19 blocked and 4/4 normal allowed at v1000.0, honest simulated-only limits, Attack Test preview page (41st page). 215 tests.
- **Buy Now Gumroad button:** front-page Buy Now button linking to the Xgo Gumroad store (https://moelicious7.gumroad.com/), US$19, pay-only-on-gumroad.com warning; listing not published yet (button only), honest note in preview + README. 218 tests.

- **Software design + cross-platform launchers:** `SOFTWARE-DESIGN.md`
  (architecture, control-panel design, packaging, honest roadmap),
  `start-windows.bat` / `start-macos.command` / `start-linux.sh` menu
  launchers (Node.js 22.6+ check, start/setup/doctor/tests/simulate),
  `npm run doctor` / `--doctor` install health check that never prints a
  secret value, and a Software preview page (42nd page). Script launchers,
  not signed native installers yet. 223 tests.
- **Separate programs:** Phone App, Windows, Mac and Linux downloads
  (separate ZIP each; phone is the control-panel app, engine runs on
  server/computer). 223 tests.
- **Phone App design (Google Play ready design):** phone-sized
  interactive design in the preview (43rd page; Home/Alerts/Layers/Buy
  tabs, sample data labelled) + `PHONE-APP-DESIGN.md` (screens, Play
  AAB/TWA packaging, listing assets, data-safety draft, Play Billing
  pricing note). Designed only — not submitted to Google Play. 228 tests.
- **Standard half / Premium full app tiers:** Standard app $10 = half
  the app features; Premium A$20/month subscription = full access to
  everything in the app (locked Premium rows shown in the phone
  preview). Design only — tier billing not live yet. 228 tests.
- **Subscription only on the front page:** the pink Buy Now / US$19
  one-time button was deleted at moelzy's direction; the Premium
  A$20/month Gumroad subscription button is kept, and the complete
  package (phone app + PC/Windows, Mac and Linux software) is
  included in the subscription. Gumroad listing copy prepared in
  `GUMROAD-LISTING.md` for publishing. 228 tests.
- **Hidden icon bar + swipe pages:** the app starts with the icon bar
  hidden (only the Show icons handle + page pill showing); swipe left
  for the next page, swipe right for the page before, looping around
  all 43 pages. Tap Show icons to bring the bar back. 229 tests.
- **One-click setup:** `npm run setup -- --host yoursite.com` (or
  “One-click setup” in the Windows/Mac/Linux launcher, or the ⚡ panel
  on the app's Set it up page) creates `config.json` for your site in
  monitor mode, generates strong secret keys into a private `.env`
  (mode 600, values never printed or committed), writes `vpn-setup.sh`,
  and lists the owner-only last steps (DNS, HTTPS certificate,
  allowlist your IP, `npm start`). Existing files are never
  overwritten, so re-running is safe. 231 tests.
- **Independent payments (Stripe + PayPal):** moelzy chose not to rely
  on Gumroad; Premium A$20/month + Standard $10 design in
  `PAYMENTS-DESIGN.md` (Stripe Payment Links + PayPal subscription,
  payouts to his bank inside those accounts, no secrets/card/bank
  details in the app, checkout not live yet, no fake link). 232 tests.
- **Stripe live:** Premium button now links to moelzy's live Stripe
  Payment Link (https://buy.stripe.com/7sY14nbvdgUp8IebJM33W00, A$20/month) on the front page, guide and
  phone Buy tab; PayPal still being set up. 232 tests.

## Add to your phone Home Screen

Open this package's `index.html` in your phone browser, then use **Add to Home Screen** (iPhone Safari: Share button; Android Chrome: browser menu) to keep an Xgo shortcut with the rest of your apps. This is a browser shortcut, not an App Store or Google Play install: it opens the same page, needs the file or hosted page to stay where it is, and does not change the honest demo/starter limits above. It never asks for your password, card details or one-time codes.


## Files (32 top-level entries)

`.editorconfig` · `.gitattributes` · `.github` · `.gitignore` · `.gitleaks.toml` · `404.html` · `BRANCH-PROTECTION.md` · `CHANGELOG.md` · `CODE_OF_CONDUCT.md` · `CODEOWNERS` · `config.example.json` · `CONTRIBUTING.md` · `defence-bot.ts` · `GUMROAD-LISTING.md` · `icon-maskable.svg` · `icon.svg` · `index.html` · `LICENSE` · `manifest.webmanifest` · `package.json` · `PAYMENTS-DESIGN.md` · `PHONE-APP-DESIGN.md` · `PRIVACY.md` · `README.md` · `SECURITY.md` · `SOFTWARE-DESIGN.md` · `start-linux.sh` · `start-macos.command` · `start-windows.bat` · `SUPPORT.md` · `sw.js` · `test.js`

The app/demo files are the starting point; the support, privacy, security, licence, changelog and GitHub permission files explain the honest demo/starter limits and how to get help. Ask first / pull request only / only moelzy merges; never send passwords, card details or one-time codes. Where a subscription is shown, pay only through the official Stripe checkout link in this README (PayPal only once the owner confirms it is live).

## Support

See `SUPPORT.md` for how to get help, the honest demo/starter limits, and the permission-only contribution rules (ask first, pull request only, only moelzy merges).

See `PRIVACY.md` for what stays on your device, the external checkout/link rules, and the honest demo/starter limits (ask first, pull request only, only moelzy merges).


## Package picture

Xgo Defence Bot uses the Xgo realistic professional v4 picture (deep navy/gold, adult presentation, no cartoon/kid look), embedded as the hero/guide picture in `index.html`. Image: AI-generated realistic picture — not a photograph. Honest limits: Military-grade style — zero-trust, fail-closed, least-privilege; not a military certification (see AAA note).
