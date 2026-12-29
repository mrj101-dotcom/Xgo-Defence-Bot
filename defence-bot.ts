import { writeFileSync, renameSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createReadStream } from "node:fs";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { appendFileSync, readFileSync, readdirSync } from "node:fs";
import { createServer } from "node:https";
import { createInterface } from "node:readline";
import { createServer as createHttpServer, request as httpRequest } from "node:http";

// ===== defender =====
// Defender bot: rate limits, probe blocking, login lockout, alerts.
// State is in memory: use Redis or similar if you run more than one server.
type Alert = (msg: string) => void;
type Hit = { count: number; start: number };

const MINUTE = 60_000;
const BAN_MS = 15 * MINUTE;
const PROBES = /(\.\.\/|\/\.env(?:\.|$)|\/\.git(?:\/|$)|\/\.aws\/|\/\.ssh\/|id_rsa|wp-login|phpmyadmin|phpinfo|server-status|actuator\/(?:env|heapdump|shutdown)|union[\s+]+select|<script|\/etc\/passwd|\/proc\/self\/environ)/i;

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

function isAdminPath(url: string, paths: string[]): boolean {
  let path: string;
  try {
    path = new URL("http://x/" + decodeURIComponent(url.split("?")[0]).replace(/\\/g, "/").replace(/^\/+/, "")).pathname;
  } catch { return true; } // unreadable path: treat as protected
  path = path.replace(/;[^/]*/g, "").replace(/\/{2,}/g, "/").toLowerCase();
  return paths.some((p) => path === p || path.startsWith(p + "/") || path.startsWith(p + "."));
}

function mfaGate(paths: string[], secure: boolean, shield: Shield, requireSecret = false,
  bindToIp = false) {
  const secret = process.env.MFA_SECRET ?? "";
  if ((paths.length || requireSecret) && secret.length < 32) throw new Error("Set MFA_SECRET (run: defence-bot.ts --mfa-setup)");
  const signingKey = randomBytes(32); // sessions end when the bot restarts
  const token = (expires: number, ip = "") => expires + "." +
    createHmac("sha256", signingKey).update(String(expires) + "|" + (bindToIp ? ip : "")).digest("hex");
  let usedStep = 0, globalTries = 0, windowStart = 0;
  const triesByIp = new Map<string, number>();

  // Returns true if it has answered the request itself.
  return async (req: any, res: any, force = false): Promise<boolean> => {
    if (!force && !isAdminPath(req.url, paths)) return false;

    const now = Date.now();
    const cookie = /(?:^|;\s*)mfa=(\d+)\.([0-9a-f]+)/.exec(req.headers.cookie ?? "");
    if (cookie && Number(cookie[1]) > now) {
      const expected = token(Number(cookie[1]), String(req.ip || "")).split(".")[1];
      if (cookie[2].length === expected.length &&
        timingSafeEqual(Buffer.from(cookie[2]), Buffer.from(expected))) return false;
    }

    let message = "Enter the code from your authenticator app.";
    if (req.method === "POST") {
      let body = "";
      try {
        for await (const c of req) {
          body += c;
          if (body.length > 1000) { res.statusCode = 413; res.end(); return true; }
        }
      } catch { res.end(); return true; }
      const code = new URLSearchParams(body).get("code") ?? "";
      if (now - windowStart > 300_000) { windowStart = now; globalTries = 0; triesByIp.clear(); }
      const ipKey = String(req.ip || "unknown");
      const ipTries = (triesByIp.get(ipKey) ?? 0) + 1;
      triesByIp.set(ipKey, ipTries);
      const step = Math.floor(now / 30_000);
      // Per-IP cap stops one source guessing; the higher global cap stops a
      // distributed guess without letting one attacker lock the owner out.
      const match = ipTries <= 10 && ++globalTries <= 50
        ? [step - 1, step, step + 1].find((t) => t > usedStep && code.length === 6 &&
            timingSafeEqual(Buffer.from(totp(secret, t)), Buffer.from(code)))
        : undefined;
      if (match !== undefined) {
        usedStep = match; triesByIp.delete(String(req.ip || "unknown")); // each code works once
        res.writeHead(303, {
          "Set-Cookie": `mfa=${token(now + 3_600_000, String(req.ip || ""))}; Path=/; HttpOnly; SameSite=Strict; Max-Age=3600${secure ? "; Secure" : ""}`,
          Location: "/" + String(req.url).replace(/^\/+/, ""),
        });
        res.end();
        return true;
      }
      shield.loginFailed(req.ip, "mfa");
      message = "Wrong or used code. Wait for the next one.";
    }
    res.writeHead(401, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" });
    res.end(`<meta name="viewport" content="width=device-width"><form method="post"><p>${message}</p><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required><button>Verify</button></form>`);
    return true;
  };
}

// ===== built-in setup files =====
const VPN_SCRIPT = "#!/usr/bin/env bash\n# WireGuard VPN server + one staff device. Ubuntu/Debian.\n# Usage: sudo bash vpn-setup.sh your.server.address\nset -euo pipefail\n[ $# -eq 1 ] || { echo \"Usage: sudo bash vpn-setup.sh your.server.address\"; exit 1; }\n[ \"$(id -u)\" -eq 0 ] || { echo \"Run with sudo\"; exit 1; }\n[ ! -e /etc/wireguard/wg0.conf ] || { echo \"wg0.conf already exists; not overwriting\"; exit 1; }\n\napt-get update && apt-get install -y wireguard qrencode\numask 077\nserver_key=$(wg genkey); client_key=$(wg genkey); shared=$(wg genpsk)\n\ncat > /etc/wireguard/wg0.conf <<CONF\n[Interface]\nAddress = 10.8.0.1/24\nListenPort = 51820\nPrivateKey = $server_key\n\n[Peer]\nPublicKey = $(echo \"$client_key\" | wg pubkey)\nPresharedKey = $shared\nAllowedIPs = 10.8.0.2/32\nCONF\n\ncat > staff1.conf <<CONF\n[Interface]\nAddress = 10.8.0.2/32\nPrivateKey = $client_key\n\n[Peer]\nPublicKey = $(echo \"$server_key\" | wg pubkey)\nPresharedKey = $shared\nEndpoint = $1:51820\nAllowedIPs = 10.8.0.1/32\nPersistentKeepalive = 25\nCONF\n\nsystemctl enable --now wg-quick@wg0\ncommand -v ufw >/dev/null && ufw allow 51820/udp\nqrencode -t ansiutf8 < staff1.conf   # scan with the WireGuard phone app\necho \"Done. staff1.conf is secret: move it to the device, then delete it here.\"\n";
const CONFIG_TEMPLATE = "{\n  \"port\": 443,\n  \"target\": \"http://127.0.0.1:3000\",\n  \"key\": \"key.pem\",\n  \"cert\": \"cert.pem\",\n  \"trustedIps\": [],\n  \"trustedNetworks\": [],\n  \"blockedNetworks\": [],\n  \"watchFiles\": [],\n  \"watchDirectories\": [],\n  \"mfaPaths\": [\"/admin\", \"/api/admin\"],\n  \"allowedHosts\": [],\n  \"trustedOrigins\": [],\n  \"crossSiteGuard\": true,\n  \"cookieHardening\": true,\n  \"minPasswordLength\": 12,\n  \"leakedPasswordFailClosed\": false,\n  \"bindMfaToIp\": false,\n  \"persistenceMfa\": true,\n  \"agentGuard\": { \"mode\": \"enforce\", \"slowScore\": 50, \"blockScore\": 80, \"slowMinutes\": 5 },\n  \"credentialGuard\": { \"mode\": \"enforce\" }\n}\n";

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

// ===== the bot: a protective proxy in front of your website =====
// Run: node --experimental-strip-types defence-bot.ts   (settings in config.json)
export function startBot(config: any) {
  const d = startDefence({ ...config, gps: config.gpsDevice ? createReadStream(config.gpsDevice).on("error", (e) => console.warn("GPS unavailable:", e.message)) : undefined });
  const saveBlocks = keepBlocks(d.cmd.shield, config.blockFile ?? "blocks.json");
  const target = new URL(config.target); // your website, e.g. http://127.0.0.1:3000
  if (!["http:", "https:"].includes(target.protocol) || target.username || target.password) {
    throw new Error("config.target must be an http(s) URL without embedded credentials");
  }
  const mfaPaths = config.mfaPaths ?? ["/admin", "/api/admin"];
  const persistenceMfa = config.persistenceMfa !== false;
  const gate = mfaGate(mfaPaths, Boolean(config.cert), d.cmd.shield, persistenceMfa,
    config.bindMfaToIp === true);
  const allowedHosts = new Set((config.allowedHosts ?? []).map((h: string) => String(h).toLowerCase()));
  const hopByHop = new Set(["connection", "keep-alive", "proxy-connection",
    "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade"]);
  const stripHeaders = new Set([
    ...hopByHop,
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port",
    "x-real-ip", "forwarded", "x-original-url", "x-rewrite-url",
    "x-http-method-override", "x-method-override", "via",
  ]);
  const handle = (req: any, res: any) => {
    req.ip = String(req.socket.remoteAddress || "unknown").replace(/^::ffff:/, "");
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
      // Optional: admin pages only from the VPN. Accepts CIDR
      // ("10.8.0.0/24") or the older prefix form ("10.8.0.").
      const adminNetwork = config.adminNetwork
        ? (String(config.adminNetwork).includes("/")
          ? String(config.adminNetwork)
          : String(config.adminNetwork).endsWith(".")
            ? String(config.adminNetwork) + "0/24" : String(config.adminNetwork) + "/32")
        : "";
      if (adminNetwork && !ipInCidr(req.ip, adminNetwork) && isAdminPath(rawUrl, mfaPaths)) {
        res.statusCode = 403;
        return res.end("Connect to the VPN first");
      }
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
         /^\/(api\/)?(signup|register|login|signin|upload)/i.test(path));
      const declaredLength = Number(req.headers["content-length"] || 0);
      const isUpload = /(?:upload|multipart)/i.test(path) ||
        String(req.headers["content-type"] || "").includes("multipart/form-data");
      if (inspectRoute && declaredLength > 262_144 && !isUpload) {
        res.statusCode = 413;
        return res.end("Too large");
      }
      let credentialAccount: string | undefined;
      const fingerprint = requestFingerprint(req.headers);
      if (inspectRoute && declaredLength <= 262_144) {
        const chunks: Buffer[] = [];
        let size = 0;
        try {
          for await (const c of req) {
            if ((size += c.length) > 262_144) { res.statusCode = 413; return res.end("Too large"); }
            chunks.push(c);
          }
        } catch { return res.end(); }
        body = Buffer.concat(chunks);
        const payload = inspectPayload(body.toString("utf8"));
        if (payload.score > 0) {
          d.cmd.shield.agent.addScore(req.ip, payload.score, payload.reasons.join("; "));
          d.cmd.record(`AGENT GUARD payload score ${payload.score} from ${req.ip}: ${payload.reasons.join("; ")}`);
          if (payload.score >= 55 && !trusted && config.agentGuard?.mode !== "monitor") {
            res.statusCode = 403;
            return res.end("Blocked");
          }
        }
        if (credentialKind) {
          const fields = parseCredentialFields(body.toString("utf8"),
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
      } else if (credentialKind) {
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
        res.writeHead(status, responseHeaders);
        r.pipe(res);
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
  server.listen(config.port, () => console.log("Defence bot listening on port " + config.port));
  return { server, saveBlocks, ...d };
}

if (process.argv[1]?.endsWith("defence-bot.ts")) {
  if (process.argv.includes("--init")) {
    for (const [name, text] of [["config.json", CONFIG_TEMPLATE], ["vpn-setup.sh", VPN_SCRIPT]]) {
      try { writeFileSync(name, text, { flag: "wx" }); console.log("Created " + name); }
      catch { console.log(name + " already exists or cannot be written; left alone"); }
    }
  } else if (process.argv.includes("--mfa-setup")) {
    const secret = [...randomBytes(32)].map((b) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[b & 31]).join("");
    console.log("MFA_SECRET=" + secret + "\nAdd it to your authenticator app as a time-based key.");
  } else {
    startBot(JSON.parse(readFileSync("config.json", "utf8")));
  }
}
