import { z } from "npm:zod@4.3.6";

/**
 * Shared schema and SSH session driver for the
 * `@dougschaefer/cisco-ios-switch` model.
 *
 * Cisco IOS SSH servers expose an interactive EXEC shell, not a true
 * SSH "exec" channel, so configuration is driven the way a human would
 * at the VTY: disable the `--More--` pager, optionally enter privileged
 * mode, then feed commands and read the resulting transcript.
 *
 * The transport shells out to the system `ssh` client rather than
 * bundling a JS SSH library — swamp bundles extensions with `deno
 * bundle`, which statically resolves the optional native `.node`
 * addons inside `ssh2`/`cpu-features` and fails. Shelling out (the same
 * pattern the opnsense model uses for `curl`) keeps the bundle clean
 * and depends only on stock OpenSSH (>= 8.4 for SSH_ASKPASS_REQUIRE).
 * The login password is handed to `ssh` through a 0600 askpass helper,
 * never on the command line.
 *
 * Connection facts and the per-switch baseline (SNMP communities,
 * routing/VLANs) live in `globalArguments` so a model definition is one
 * switch and secrets resolve from vault, e.g.:
 *   password:        ${{ vault.get(your-vault, switch-admin) }}
 *   snmp.readWrite:  ${{ vault.get(your-vault, switch-snmp-rw) }}
 *
 * Old 2960 IOS images negotiate only legacy SSH algorithms
 * (diffie-hellman-group1/14-sha1, ssh-rsa host keys, aes-cbc), which
 * modern clients disable by default — `legacyAlgorithms` (on by default)
 * appends them to the offer so the handshake succeeds.
 */

/**
 * Free text with no line breaks or control characters. Every free-text
 * argument ends up inside one IOS config line, and a newline would inject an
 * extra line (and desynchronise the echo check).
 */
const OneLine = z.string().regex(/^\P{Cc}*$/u, {
  message: "must be a single line with no control characters",
});
/** One CLI token: printable ASCII, no spaces (addresses, masks, communities). */
const CliWord = z.string().regex(/^[\x21-\x7e]+$/, {
  message: "must be one printable token with no spaces",
});
/**
 * SSH destination parts, joined as `user@host` into one ssh argument. ASCII
 * only, no whitespace, no `@`, and no leading `-` (which ssh would read as an
 * option, e.g. `-oProxyCommand=…`). Hosts are a DNS name, IPv4, or IPv6
 * (optionally bracketed, with a `%zone`); usernames allow `.`, `_`, `-` and
 * a `\` domain separator.
 */
const SshHost = z.string().regex(/^[A-Za-z0-9_.:[\]%][A-Za-z0-9_.:[\]%-]*$/, {
  message:
    "must be a hostname or IP address (ASCII, no spaces, not starting with '-')",
});
const SshUser = z.string().regex(/^[A-Za-z0-9_.\\][A-Za-z0-9_.\\-]*$/, {
  message:
    "must be ASCII letters, digits, '.', '_', '-' or '\\', not starting with '-'",
});

/** A VLAN to create, optionally with a routed SVI gateway address. */
const VlanSchema = z.object({
  id: z.number().int().min(1).max(4094).describe("VLAN ID (1-4094)"),
  name: OneLine.describe("VLAN name, e.g. USER_DATA"),
  sviIp: CliWord.optional().describe(
    "SVI gateway IP for this VLAN. Omit for an L2-only VLAN (no routed interface).",
  ),
  sviMask: CliWord.optional().describe(
    "SVI subnet mask, e.g. 255.255.255.0. Required when sviIp is set.",
  ),
});

/** An access-port range and the VLAN its members are placed in. */
const AccessPortRangeSchema = z.object({
  range: OneLine.describe(
    "Interface range as IOS expects it, e.g. 'fastEthernet 0/1 - 12' or 'gigabitEthernet 1/0/1 - 12'.",
  ),
  vlanId: z.number().int().describe("Access VLAN assigned to the range"),
  description: OneLine.default("").describe("Port description"),
  portfast: z.boolean().default(true).describe(
    "Enable spanning-tree portfast on the range (edge ports)",
  ),
});

/**
 * SNMPv2c community: one CLI token without '?' (IOS context help). The
 * 8-character minimum is enforced on SnmpSchema, so that a legacy short
 * community (e.g. `public`) can still be named for removal with disableV2c.
 */
const SnmpCommunity = CliWord.regex(/^[^?]*$/, {
  message:
    "must not contain '?' (IOS treats it as context help and would mangle the line)",
});

/** SNMP secret: one CLI token (no whitespace or control characters), 8-64 characters. */
const SnmpV3Secret = z.string().min(8).max(64).regex(/^[^?]*$/, {
  message:
    "must not contain '?' (IOS treats it as context help and would mangle the line)",
}).regex(/^[\x21-\x7e]+$/, {
  message: "must be printable ASCII with no spaces",
}).meta({ sensitive: true });

/** SNMP user/group/view name: one CLI token. */
const SnmpV3Name = z.string().min(1).max(32).regex(/^[A-Za-z0-9_.-]+$/);

/**
 * SNMPv3 authPriv user and group (pushSnmp). Auth is SHA-1 and privacy is
 * AES, the strongest pair classic IOS 15.x on Catalyst 2960 offers; MD5 and
 * DES are intentionally not offered. Privacy needs a crypto (K9) image.
 */
const SnmpV3Schema = z.object({
  group: SnmpV3Name.describe("SNMPv3 group, created as 'v3 priv' (authPriv)"),
  user: SnmpV3Name.describe("SNMPv3 user, member of group"),
  authPassword: SnmpV3Secret.describe(
    "SHA auth password. Use: ${{ vault.get(your-vault, <switch>-snmpv3-auth) }}",
  ),
  privPassword: SnmpV3Secret.describe(
    "AES privacy password. Use: ${{ vault.get(your-vault, <switch>-snmpv3-priv) }}",
  ),
  authProtocol: z.enum(["sha"]).default("sha").describe(
    "Authentication protocol (SHA-1; the only strong option on IOS 15.x)",
  ),
  privProtocol: z.enum(["aes 128", "aes 192", "aes 256"]).default("aes 128")
    .describe("Privacy protocol"),
  readView: SnmpV3Name.optional().describe(
    "Optional SNMP view for the group's read access (default: IOS v1default view)",
  ),
  trapHost: z.string().regex(/^[0-9A-Fa-f.:]+$/).optional().describe(
    "Trap destination IP for SNMPv3 authPriv traps sent as this user",
  ),
  disableV2c: z.boolean().default(false).describe(
    "Opt-in: remove the v2c communities named in snmp.readOnly/readWrite (and their v2c trap host) instead of configuring them",
  ),
});

/** SNMPv2c communities and identity. Community strings are vault-resolved secrets. */
const SnmpSchema = z.object({
  readOnly: SnmpCommunity.meta({ sensitive: true }).optional().describe(
    "SNMPv2c read-only community. Use: ${{ vault.get(your-vault, <switch>-snmp-ro) }}",
  ),
  readWrite: SnmpCommunity.meta({ sensitive: true }).optional().describe(
    "SNMPv2c read-write community. Use: ${{ vault.get(your-vault, <switch>-snmp-rw) }}",
  ),
  location: OneLine.optional().describe("snmp-server location string"),
  contact: OneLine.optional().describe("snmp-server contact string"),
  trapHost: CliWord.optional().describe(
    "Trap destination IP (manager/monitor). When set, traps are enabled to this host using the read-only community.",
  ),
  v3: SnmpV3Schema.optional().describe(
    "SNMPv3 authPriv group/user and optional v3 trap host",
  ),
}).superRefine((v, ctx) => {
  // Communities being SET must be 8+ characters (shorter values cannot be
  // reliably redacted from device output). With v3.disableV2c the named
  // communities are being REMOVED; a legacy short one (public/private) is
  // already exposed in the config, so it is accepted for removal.
  if (v.v3?.disableV2c) return;
  for (const key of ["readOnly", "readWrite"] as const) {
    const val = v[key];
    if (val !== undefined && val.length < 8) {
      ctx.addIssue({
        code: "custom",
        path: [key],
        message:
          "must be at least 8 characters (shorter values can't be reliably redacted); a shorter legacy community can only be removed, with snmp.v3.disableV2c",
      });
    }
  }
});

/** Layer-3 intent: enable routing, create routed VLANs/SVIs, a default route, and access-port assignments. */
const RoutingSchema = z.object({
  enabled: z.boolean().default(false).describe(
    "Run 'ip routing'. Many 2960 variants do not support this — confirm the model/IOS feature set first.",
  ),
  defaultRouteNextHop: CliWord.optional().describe(
    "Next-hop for 'ip route 0.0.0.0 0.0.0.0 <next-hop>' (used when routing is enabled).",
  ),
  vlans: z.array(VlanSchema).default([]).describe(
    "VLANs to create (with optional SVIs)",
  ),
  accessPorts: z.array(AccessPortRangeSchema).default([]).describe(
    "Access-port ranges to assign to VLANs",
  ),
});

/**
 * Global arguments for a managed Cisco IOS switch: SSH connection
 * facts plus the per-switch baseline this model asserts over SSH.
 */
export const CiscoIosGlobalArgsSchema = z.object({
  host: SshHost.describe("Management IP or hostname of the switch"),
  port: z.number().int().min(1).max(65535).default(22).describe("SSH port"),
  username: SshUser.describe("SSH username (a privilege-15 local user)"),
  password: z.string().min(8, {
    message:
      "must be at least 8 characters (shorter values can't be reliably redacted from stored output)",
  }).meta({ sensitive: true }).describe(
    "SSH password, at least 8 characters. Use: ${{ vault.get(your-vault, <switch>-admin) }}",
  ),
  enableSecret: OneLine.regex(/^[^?]*$/, {
    message:
      "must not contain '?' (IOS treats it as context help and the secret would be mangled)",
  }).meta({ sensitive: true }).optional().describe(
    "Enable secret, for a login that does not land in privileged EXEC. When set, a short probe session reads the login prompt first: 'enable' + this secret is sent only at a user-EXEC (>) prompt, nothing is sent at a privileged (#) prompt, and the push fails if the prompt cannot be read. Must not contain '?'. The value is stripped from every stored transcript.",
  ),
  hostKey: z.string().regex(
    /^(?:ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9-]+|sk-[a-z0-9@.-]+) [A-Za-z0-9+/]+={0,3}$/,
    { message: "must be '<key-type> <base64>' as in a known_hosts line" },
  ).optional().describe(
    "Optional public host key of the switch ('<key-type> <base64>', the known_hosts fields after the host name, e.g. from 'ssh-keyscan'). When set, strict host-key checking is enforced against exactly this key; when unset, host-key checking is off.",
  ),
  hostname: CliWord.optional().describe(
    "Hostname asserted by applyBaseline (does not rename the SSH target).",
  ),
  domainName: CliWord.optional().describe(
    "IP domain-name asserted by applyBaseline.",
  ),
  legacyAlgorithms: z.boolean().default(true).describe(
    "Append legacy SSH kex/cipher/host-key algorithms to the offer for old IOS images.",
  ),
  commandTimeoutMs: z.number().int().default(20000).describe(
    "SSH connect timeout (seconds, rounded up) and the per-session output read budget, in milliseconds.",
  ),
  snmp: SnmpSchema.optional().describe(
    "SNMP configuration (pushSnmp): v2c communities and/or a v3 authPriv user",
  ),
  routing: RoutingSchema.optional().describe(
    "Layer-3 / VLAN configuration (pushRouting)",
  ),
});

export type CiscoIosGlobalArgs = z.infer<typeof CiscoIosGlobalArgsSchema>;
export type Vlan = z.infer<typeof VlanSchema>;
export type SnmpV3 = z.infer<typeof SnmpV3Schema>;
export type AccessPortRange = z.infer<typeof AccessPortRangeSchema>;

/** A unit of work for one SSH session. */
export interface IosPlan {
  /** EXEC/show commands run for their output (not inside config mode). */
  execCommands?: string[];
  /**
   * Lines run inside `configure terminal` … `end`. The session never saves:
   * callers inspect the transcript with `findConfigErrors` and only then run
   * `write memory` in a separate session, so a rejected line is never saved.
   */
  configLines?: string[];
}

/** A configuration line IOS rejected, with the rejection it printed. */
export interface ConfigLineError {
  /** The config line as sent, or a placeholder when the echo was not found. */
  line: string;
  /** The IOS rejection, e.g. "% Invalid input detected at '^' marker." */
  error: string;
  /**
   * Index of the transcript line (in `deviceLines(transcript)`) the error was
   * read from, so a stored copy can be rebuilt from the raw transcript.
   */
  at?: number;
  /** Text the error adds before that line, e.g. "unexpected echo: ". */
  prefix?: string;
}

/** Captured output of a single EXEC command. */
export interface ExecOutput {
  command: string;
  output: string;
}

/** Result of a single SSH session. */
export interface IosResult {
  /** Full session transcript (echoes, output, prompts). */
  transcript: string;
  /** Per-command output for the EXEC commands in the plan. */
  execOutputs: ExecOutput[];
  /** ssh's exit status (0 for a session the device closed after `exit`). */
  exitCode: number;
  /**
   * The transcript before the enable secret was stripped (only unscripted
   * pre-config echoes are redacted). Never store it as is: every stored or
   * shown text is built from it through one secret scrub that includes the
   * enable secret, so a secret nested inside another is still removed whole.
   * Decisions use the stripped `transcript`.
   */
  rawTranscript: string;
  /** Per-command EXEC output sliced from `rawTranscript` (same caveat). */
  rawExecOutputs: ExecOutput[];
}

/**
 * IOS syslog messages (`%FAC-N-MNEMONIC: …`), optionally preceded by a
 * sequence number and a timestamp (`000123: *Mar  1 00:01:02.345: %LINK-…`).
 * Group 1 is the severity.
 */
const IOS_SYSLOG_RE =
  /^(?:\d+:\s*)?(?:[*.]?[A-Z][a-z]{2}\s+\d{1,2}(?:\s+\d{4})?(?:\s+[\d:.]+)?(?:\s+[A-Z]{2,5})?:\s*)?%[A-Z0-9_]+-(\d)-[A-Z0-9_]+:/;
/** A CLI rejection glued onto the end of another line (no line break). */
const GLUED_REJECTION_RE =
  /%\s*(?:Invalid input|Incomplete command|Ambiguous command|Error\b|Bad\b|Unknown command)|%[A-Z0-9_]+-[0-3]-[A-Z0-9_]+:/i;

/**
 * Whether a line is a syslog message that may interleave with a config
 * session and still count as accepted output: only severities 4-7
 * (warning, notification, informational, debugging). Severity 0-3
 * (emergency to error, e.g. `%SW_VLAN-3-VLAN_CREATE_FAIL`) is a rejection, and
 * so is a syslog line with a CLI rejection glued onto its end.
 */
export function isBenignSyslog(line: string): boolean {
  const m = IOS_SYSLOG_RE.exec(line.trim());
  if (!m || Number(m[1]) < 4) return false;
  return !GLUED_REJECTION_RE.test(line.slice(m[0].length));
}

/**
 * The exact continuation lines of the `spanning-tree portfast` warnings
 * (whitespace collapsed). Only these may follow an allowlisted message; a
 * `%` line or a known rejection is never skipped.
 */
const PORTFAST_CONTINUATIONS = new Set([
  "host. Connecting hubs, concentrators, switches, bridges, etc... to this",
  "interface when portfast is enabled, can cause temporary bridging loops.",
  "Use with CAUTION",
  "but will only have effect when the interfaces are in a non-trunking mode.",
]);

/** The banner `configure terminal` prints. */
const CONFIG_BANNER_RE =
  /^Enter configuration commands, one per line\.\s+End with CNTL\/Z\.$/;

/** ANSI/VT100 escape sequences (colour, erase-line, cursor movement). */
const ESC = String.fromCharCode(27);
const ANSI_RE = new RegExp(
  `${ESC}\\[[0-9;?]*[ -/]*[@-~]|${ESC}[@-Z\\\\-_]`,
  "g",
);

/**
 * Split device output into lines the way a terminal shows them: ANSI escape
 * codes are removed first, and a bare CR is a line break (not deleted).
 */
export function deviceLines(text: string): string[] {
  return text.replace(ANSI_RE, "").split(/\r\n|\r|\n/);
}

/**
 * An IOS prompt at the start of a line, with whatever was typed after it:
 * `<host>#`, `<host>>` or `<host>(config…)#`, anchored to the whole line.
 */
const PROMPT_ECHO_RE = /^([A-Za-z0-9._-]{1,63})(\(config[^)]*\))?([#>])(.*)$/;

/** A parsed prompt line. */
export interface PromptEcho {
  host: string;
  /** The config sub-mode, e.g. `(config-if)`; null at EXEC. */
  mode: string | null;
  char: "#" | ">";
  /** What was typed after the prompt (trimmed). */
  typed: string;
}

/**
 * Parse one line as a prompt (plus echo). With `hosts` given (learned from the
 * login prompt) only a prompt for one of those hosts matches.
 */
export function parsePromptLine(
  line: string,
  hosts: string[] | null,
): PromptEcho | null {
  const m = PROMPT_ECHO_RE.exec(line.trimEnd());
  if (!m) return null;
  if (hosts && !hosts.includes(m[1])) return null;
  return {
    host: m[1],
    mode: m[2] ?? null,
    char: m[3] as "#" | ">",
    typed: m[4].trim(),
  };
}

/**
 * Learn the switch's prompt host from the login prompt: the first line that is
 * a prompt followed by the first scripted command (`enable` or `terminal
 * length 0`). Banner lines before it can never match that.
 */
export function learnHost(lines: string[]): PromptEcho | null {
  for (const l of lines) {
    const p = parsePromptLine(l, null);
    if (
      p && p.mode === null &&
      (p.typed === "enable" || p.typed === "terminal length 0")
    ) {
      return p;
    }
  }
  return null;
}

/**
 * Informational `%` lines IOS prints for lines it ACCEPTED. Kept short and
 * explicit: anything not listed here is treated as a rejection.
 */
const IOS_INFO_ALLOWLIST: RegExp[] = [
  // `spanning-tree portfast` on an access range.
  /^%\s*Warning:\s*portfast should only be enabled on ports connected to a single/i,
  /^%\s*Portfast (?:will be|has been) configured (?:in|on) \d+ interfaces?/i,
  // `switchport access vlan <id>` for a VLAN that is created on the fly.
  /^%\s*Access VLAN does not exist\.\s*Creating vlan \d+/i,
  /^%\s*Applying VLAN changes may take few minutes/i,
];

/**
 * IOS rejections printed without a leading `%`. Sources: Cisco IOS command
 * references and Catalyst configuration guides (AAA command authorization,
 * VTP client mode, default VLAN 1, IP routing and `write memory` failures).
 */
const IOS_PLAIN_REJECTIONS: RegExp[] = [
  /^Command authorization failed/i,
  /may not have its name changed/i,
  /may not be deleted/i,
  /not allowed when (?:the )?device is in (?:CLIENT|TRANSPARENT|OFF) mode/i,
  /^VTP VLAN configuration not allowed/i,
  /^Command rejected\b/i,
  /^Bad mask\b/i,
  /^Inconsistent address and mask/i,
  /^Invalid input\b/i,
  /^Errors?\b/i,
  /^Cannot\b/i,
  /^Unable to\b/i,
];

/**
 * Whether one transcript line is an IOS rejection. Fails closed: any line
 * starting with `%` is a rejection (`% Invalid input`, `%Inconsistent address
 * and mask`, `% 198.51.100.0 overlaps with Vlan20`, `% Command rejected: …`,
 * `%Error opening nvram:…`), except syslog messages and the short allowlist of
 * informational messages above. A short list of known rejections that IOS
 * prints without a `%` (AAA "Command authorization failed.", VTP client mode,
 * default VLAN 1, `Error …`) also counts.
 */
export function isIosRejection(line: string): boolean {
  const t = line.trim();
  return IOS_PLAIN_REJECTIONS.some((re) => re.test(t)) ||
    isPercentRejection(t);
}

/** The `%`-prefixed half of {@link isIosRejection}. */
function isPercentRejection(t: string): boolean {
  if (!t.startsWith("%")) return false;
  if (IOS_SYSLOG_RE.test(t)) return !isBenignSyslog(t);
  return !IOS_INFO_ALLOWLIST.some((re) => re.test(t));
}

/** Build the `-o` algorithm flags that append legacy algorithms to the offer. */
function legacyAlgoFlags(): string[] {
  return [
    "-o",
    "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1,diffie-hellman-group1-sha1",
    // ssh-dss (DSA host keys) was removed entirely from modern OpenSSH — including
    // it makes the whole HostKeyAlgorithms list error ("Bad key types"). Old 2960
    // images present an RSA host key, so +ssh-rsa is what actually matters.
    "-o",
    "HostKeyAlgorithms=+ssh-rsa",
    "-o",
    "Ciphers=+aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc",
    "-o",
    "MACs=+hmac-sha1,hmac-md5",
  ];
}

/** Lines fed to the IOS VTY for a plan, in order. */
function buildScript(
  args: CiscoIosGlobalArgs,
  plan: IosPlan,
  sendEnable: boolean,
): string[] {
  // Pager and width first: with `terminal width 0` IOS does not scroll a long
  // line (the enable secret included) with a `$` marker.
  const lines: string[] = ["terminal length 0", "terminal width 0"];
  if (sendEnable && args.enableSecret) lines.push("enable", args.enableSecret);
  for (const c of plan.execCommands ?? []) lines.push(c);
  if (plan.configLines && plan.configLines.length > 0) {
    lines.push("configure terminal", ...plan.configLines, "end");
  }
  lines.push("exit");
  return lines;
}

/**
 * Open one SSH session to the switch and run a plan: optional EXEC
 * commands (captured) and/or a `configure terminal` block (never saved
 * here). Throws on connect/auth failure or session timeout; IOS rejection
 * lines are left for the caller to find (`findConfigErrors`,
 * `findIosError`). Returns the transcript and per-command EXEC output.
 */
export async function runIosSession(
  args: CiscoIosGlobalArgs,
  plan: IosPlan,
): Promise<IosResult> {
  let sendEnable = false;
  if (args.enableSecret) {
    // The script is written in one go, so the login prompt can't be read
    // before `enable` is sent. A short probe session reads it instead: on a
    // privilege-15 login (`#`) `enable` is skipped, so the secret is never
    // run as an EXEC command (IOS would echo it back in `Translating "…"`).
    let probe: IosResult;
    try {
      probe = await runIosSessionOnce(args, {}, false);
    } catch (e) {
      const err = e instanceof Error ? e : new Error(String(e));
      (err as Error & { stage?: string }).stage = "privilege probe";
      throw err;
    }
    const at = loginPrompt(probe.transcript);
    if (at === null) {
      throw new Error(
        `SSH to ${args.host}: could not read the login prompt in the privilege probe; the enable secret was not sent`,
      );
    }
    // Send enable + secret ONLY at a user-EXEC prompt.
    sendEnable = at === ">";
  }
  return await runIosSessionOnce(args, plan, sendEnable);
}

/** The login prompt's mode character (`>` user EXEC, `#` privileged), or null. */
export function loginPrompt(transcript: string): ">" | "#" | null {
  return learnHost(deviceLines(transcript))?.char ?? null;
}

/**
 * Before `configure terminal`, replace the typed text of any prompt line that
 * is not one of the scripted lines with `<redacted>`. A secret typed at the
 * wrong prompt (e.g. the enable secret run as an EXEC command, or shown
 * scrolled as `$…tail`) is never kept.
 */
export function redactUnscriptedEchoes(
  transcript: string,
  scripted: string[],
): string {
  const lines = transcript.split("\n");
  const allowed = new Set(scripted.map((l) => l.trim()));
  for (let i = 0; i < lines.length; i++) {
    const p = parsePromptLine(lines[i], null);
    if (!p) continue;
    if (p.mode === null && p.typed === "configure terminal") break;
    if (p.typed !== "" && !allowed.has(p.typed)) {
      lines[i] = `${p.host}${p.mode ?? ""}${p.char}<redacted>`;
    }
  }
  return lines.join("\n");
}

/**
 * Replace `secret` in `text` with `<redacted>` (any non-empty value, however
 * short), then every prefix or suffix of it at least 4 characters long
 * (longest first). Covers echoes that IOS scrolled (`$…tail`), wrapped onto a
 * continuation line, or split around `?`.
 */
export function stripSecretFragments(text: string, secret: string): string {
  return scrubSecrets(text, [secret]);
}

/**
 * Strip several secrets, order-independently. The patterns are every secret's
 * exact value (any non-empty length) plus every prefix and suffix of it at
 * least 4 characters long. Every character of the ORIGINAL text covered by
 * any pattern match is marked, and each merged run of marked characters
 * becomes one `<redacted>`. Because matching runs on the original text (not on
 * text already partly replaced), one secret nested inside, overlapping or
 * sharing characters with another can never leave a remainder of either.
 */
export function scrubSecrets(text: string, secrets: string[]): string {
  const pats = new Set<string>();
  for (const sec of secrets) {
    if (!sec) continue;
    pats.add(sec);
    for (let n = sec.length - 1; n >= 4; n--) {
      pats.add(sec.slice(0, n));
      pats.add(sec.slice(-n));
    }
  }
  if (pats.size === 0) return text;
  const mask = new Uint8Array(text.length);
  for (const pat of pats) {
    let i = text.indexOf(pat);
    while (i !== -1) {
      mask.fill(1, i, i + pat.length);
      i = text.indexOf(pat, i + 1);
    }
  }
  let out = "";
  let inRun = false;
  for (let i = 0; i < text.length; i++) {
    if (mask[i]) {
      if (!inRun) out += "<redacted>";
      inRun = true;
    } else {
      out += text[i];
      inRun = false;
    }
  }
  return out;
}

/** Replace every occurrence of `secret` in `text` with `<redacted>`. */
export function stripSecret(text: string, secret: string | undefined): string {
  return secret ? text.split(secret).join("<redacted>") : text;
}

/** The host without IPv6 brackets: `[2001:db8::1]` → `2001:db8::1`. */
export function bareHost(host: string): string {
  return host.replace(/^\[(.*)\]$/, "$1");
}

/**
 * The host field of a known_hosts line: the bare host on port 22, otherwise
 * `[host]:port` (IPv6 included, without doubled brackets).
 */
export function knownHostsName(host: string, port: number): string {
  const h = bareHost(host);
  return port === 22 ? h : `[${h}]:${port}`;
}

/** Quote a path for a POSIX shell script. */
function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** One SSH session; {@link runIosSession} adds the privilege probe. */
async function runIosSessionOnce(
  args: CiscoIosGlobalArgs,
  plan: IosPlan,
  sendEnable: boolean,
): Promise<IosResult> {
  const sent = buildScript(args, plan, sendEnable);
  const script = sent.join("\n") + "\n";

  // Hand the password to ssh via a private askpass helper — never argv.
  const tmp = await Deno.makeTempDir({ prefix: "ios-ssh-" });
  const pwFile = `${tmp}/pw`;
  const askpass = `${tmp}/askpass.sh`;
  try {
    await Deno.writeTextFile(pwFile, args.password);
    await Deno.chmod(pwFile, 0o600);
    await Deno.writeTextFile(
      askpass,
      `#!/bin/sh\ncat ${shellQuote(pwFile)}\n`,
    );
    await Deno.chmod(askpass, 0o700);

    // Host-key policy. With `hostKey` set, ssh checks the switch strictly
    // against exactly that key. Without it, checking is off: these switches
    // are commonly re-imaged, so there is no stable known_hosts entry, which
    // trades man-in-the-middle protection for operability. Only run without a
    // hostKey against switches reachable over a trusted management path.
    const hostKeyOpts: string[] = [];
    if (args.hostKey) {
      const knownHosts = `${tmp}/known_hosts`;
      await Deno.writeTextFile(
        knownHosts,
        `${knownHostsName(args.host, args.port)} ${args.hostKey}\n`,
      );
      hostKeyOpts.push(
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        `UserKnownHostsFile=${knownHosts}`,
      );
    } else {
      hostKeyOpts.push(
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
      );
    }

    const connectSecs = Math.max(5, Math.ceil(args.commandTimeoutMs / 1000));
    const sshArgs = [
      "-tt",
      "-p",
      String(args.port),
      ...hostKeyOpts,
      "-o",
      "GlobalKnownHostsFile=/dev/null",
      "-o",
      "LogLevel=ERROR",
      "-o",
      `ConnectTimeout=${connectSecs}`,
      "-o",
      "PubkeyAuthentication=no",
      "-o",
      "PreferredAuthentications=password,keyboard-interactive",
      "-o",
      "NumberOfPasswordPrompts=1",
    ];
    if (args.legacyAlgorithms) sshArgs.push(...legacyAlgoFlags());
    sshArgs.push(`${args.username}@${bareHost(args.host)}`);

    // Overall budget: connect + a per-line allowance, floor of 30s.
    const overallMs = Math.max(30000, connectSecs * 1000 + sent.length * 1500);
    const ac = new AbortController();
    const killer = setTimeout(() => ac.abort(), overallMs);

    // The system ssh client is the transport by design (see README); every
    // argument is built above from validated global arguments.
    // swamp-quality-ignore deno-command: spawns ssh to drive the IOS CLI, which is the only management interface this extension wraps
    const cmd = new Deno.Command("ssh", {
      args: sshArgs,
      env: {
        SSH_ASKPASS: askpass,
        SSH_ASKPASS_REQUIRE: "force",
        DISPLAY: ":0",
      },
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
      signal: ac.signal,
    });

    let output: Deno.CommandOutput;
    try {
      const child = cmd.spawn();
      const writer = child.stdin.getWriter();
      await writer.write(new TextEncoder().encode(script));
      // Do NOT close stdin before reading the reply. With a forced PTY
      // (`ssh -tt`), closing stdin sends EOF straight into the interactive IOS
      // VTY, which tears the session down before it finishes running the
      // script — only the first line's echo makes it back, so every command's
      // captured output comes back empty. The script already ends with `exit`,
      // which the device uses to close the session cleanly; `child.output()`
      // then returns the full transcript. The AbortController above is the
      // backstop if a device never closes the session. Release the writer
      // afterward (the pipe is already gone once the remote exits).
      output = await child.output();
      await writer.close().catch(() => {});
    } catch (e) {
      if (ac.signal.aborted) {
        throw new Error(
          `SSH session to ${args.host} exceeded ${overallMs} ms and was aborted`,
        );
      }
      throw e instanceof Error ? e : new Error(String(e));
    } finally {
      clearTimeout(killer);
    }

    const raw = deviceLines(new TextDecoder().decode(output.stdout)).join(
      "\n",
    );
    const scripted = sent.filter((l) => l !== args.enableSecret);
    const transcript = redactUnscriptedEchoes(
      stripSecret(raw, args.enableSecret),
      scripted,
    );
    const rawTranscript = redactUnscriptedEchoes(raw, scripted);
    const stderr = new TextDecoder().decode(output.stderr).trim();

    if (transcript.trim() === "") {
      const why = classifySshError(stderr) ?? stderr ?? "no output";
      throw new Error(`SSH to ${args.host} produced no session: ${why}`);
    }
    const authErr = classifySshError(stderr);
    if (authErr) throw new Error(`SSH to ${args.host} failed: ${authErr}`);

    return {
      transcript,
      execOutputs: sliceExecOutputs(raw, plan.execCommands ?? []).map(
        (e) => ({ ...e, output: stripSecret(e.output, args.enableSecret) }),
      ),
      exitCode: output.code,
      rawTranscript,
      rawExecOutputs: sliceExecOutputs(raw, plan.execCommands ?? []),
    };
  } finally {
    await Deno.remove(tmp, { recursive: true }).catch(() => {});
  }
}

/** Map common ssh stderr signatures to a clear cause, or null if none seen. */
function classifySshError(stderr: string): string | null {
  if (/permission denied/i.test(stderr)) {
    return "authentication failed (permission denied)";
  }
  if (/connection refused/i.test(stderr)) return "connection refused";
  if (/connection timed out|operation timed out/i.test(stderr)) {
    return "connection timed out";
  }
  if (/no matching (key exchange|host key|cipher|mac)/i.test(stderr)) {
    return `algorithm negotiation failed (${stderr.split("\n")[0]})`;
  }
  if (/could not resolve hostname/i.test(stderr)) {
    return "host could not be resolved";
  }
  if (
    /host key verification failed|remote host identification has changed/i
      .test(stderr)
  ) {
    return "host key verification failed (the switch's key does not match hostKey)";
  }
  return null;
}

/**
 * Slice per-command output out of a transcript: each command's output is the
 * lines after the prompt line that echoes it, up to the next prompt line.
 * Prompts are anchored, whole-line, for the host learned from the login
 * prompt, so output that merely ends in `#` or `>` is kept.
 */
function sliceExecOutputs(
  transcript: string,
  execCommands: string[],
): ExecOutput[] {
  const lines = deviceLines(transcript);
  const learned = learnHost(lines);
  const hosts = learned ? [learned.host] : null;
  const result: ExecOutput[] = execCommands.map((c) => ({
    command: c,
    output: "",
  }));
  let next = 0;
  let collecting: string[] | null = null;
  let collectingFor = -1;
  const flush = () => {
    if (collecting && collectingFor >= 0) {
      result[collectingFor].output = collecting.join("\n").trim();
    }
    collecting = null;
    collectingFor = -1;
  };
  for (const l of lines) {
    const p = parsePromptLine(l, hosts);
    if (p) {
      flush();
      if (next < execCommands.length && p.typed === execCommands[next].trim()) {
        collecting = [];
        collectingFor = next++;
      }
      continue;
    }
    if (collecting) (collecting as string[]).push(l);
  }
  flush();
  return result;
}

/** Return the first IOS rejection line in `output`, or null. */
export function findIosError(output: string): string | null {
  for (const raw of deviceLines(output)) {
    const line = raw.trim();
    if (isIosRejection(line)) return line;
  }
  return null;
}

/** Outcome of checking a config session's transcript. */
export interface ConfigSessionCheck {
  /** Every rejection, attributed to the config line it followed. */
  errors: ConfigLineError[];
  /** How many of the config lines were echoed back, in order. */
  echoed: number;
  /** True when `end` was echoed after the last config line and the EXEC prompt came back. */
  endPromptSeen: boolean;
}

/**
 * Check a config session's transcript, failing closed. The switch's prompt
 * host is learned from the login prompt; a prompt is a whole line for that
 * host (or a new name set by a `hostname` line in the block). From
 * `configure terminal` on, every non-empty line must be one of: the prompt
 * echoing the NEXT expected config line (strictly in order), `end`, a bare
 * prompt, a syslog message (optionally timestamped), the `configure terminal`
 * banner, or an allowlisted informational message and its indented
 * continuation lines. Anything else is a rejection, attributed to the most
 * recent echoed config line. Before `configure terminal`, `%` rejections and
 * the known plain-text ones (e.g. AAA "Command authorization failed.") count.
 * Also reports how many config lines were echoed and whether `end` and the
 * EXEC prompt came back.
 */
export function checkConfigSession(
  transcript: string,
  configLines: string[],
): ConfigSessionCheck {
  const lines = deviceLines(transcript);
  const wanted = configLines.map((l) => l.trim());
  const errors: ConfigLineError[] = [];
  const login = learnHost(lines);
  if (!login) {
    return {
      errors: [{
        line: "(session)",
        error: "the switch's login prompt was not recognised",
      }],
      echoed: 0,
      endPromptSeen: false,
    };
  }
  const hosts = [login.host];
  for (const w of wanted) {
    const m = /^hostname\s+(\S+)$/.exec(w);
    if (m) hosts.push(m[1]);
  }
  let cursor = 0;
  let echoed = 0;
  let current: string | null = null;
  let inSession = false;
  let inConfig = false;
  let endEchoed = false;
  let endPromptSeen = false;
  let continuation = false;
  let at = -1;
  const reject = (lineText: string, prefix = "") =>
    errors.push({
      line: current ?? "(before configuration block)",
      error: prefix + lineText,
      at,
      prefix,
    });
  for (const raw of lines) {
    at++;
    const t = raw.trim();
    const p = parsePromptLine(raw, hosts);
    if (p) {
      inSession = true;
      continuation = false;
      if (!inConfig) {
        if (p.mode === null && p.typed === "configure terminal") {
          inConfig = true;
        }
        continue;
      }
      if (endEchoed) {
        if (p.mode === null) endPromptSeen = true;
        continue;
      }
      if (p.typed === "") {
        // A bare prompt inside the config block (a duplicate or reprinted
        // prompt) is not part of a clean type-ahead run: fail closed.
        reject(t, "unexpected bare prompt: ");
        continue;
      }
      if (p.mode === null) {
        reject(t, "unexpected EXEC prompt inside the config block: ");
        continue;
      }
      if (cursor < wanted.length && p.typed === wanted[cursor]) {
        current = configLines[cursor];
        cursor++;
        echoed++;
        continue;
      }
      if (p.typed === "end" && cursor === wanted.length) {
        endEchoed = true;
        continue;
      }
      reject(t, "unexpected echo: ");
      continue;
    }
    if (t === "" || !inSession) continue; // blank, or the login banner
    if (!inConfig) {
      if (isIosRejection(t)) reject(t);
      continue;
    }
    if (isBenignSyslog(t) || CONFIG_BANNER_RE.test(t)) continue;
    // The `^` position marker IOS prints above a `% Invalid input` line; the
    // `%` line itself is the rejection.
    if (/^\^+$/.test(t)) continue;
    if (IOS_INFO_ALLOWLIST.some((re) => re.test(t))) {
      continuation = true;
      continue;
    }
    if (
      continuation && /^\s/.test(raw) &&
      PORTFAST_CONTINUATIONS.has(t.replace(/\s+/g, " "))
    ) {
      continue;
    }
    continuation = false;
    reject(t);
  }
  return { errors, echoed, endPromptSeen };
}

/**
 * Attribute every IOS rejection in a config session's transcript to the
 * config line that caused it (see {@link checkConfigSession}). Returns [] for
 * a clean session.
 */
export function findConfigErrors(
  transcript: string,
  configLines: string[],
): ConfigLineError[] {
  return checkConfigSession(transcript, configLines).errors.map((e) => ({
    line: e.line,
    error: e.error,
  }));
}
