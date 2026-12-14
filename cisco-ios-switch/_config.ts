import type { AccessPortRange, CiscoIosGlobalArgs, Vlan } from "./_ssh.ts";

/**
 * Pure IOS config-line generators and output sanitizers for the
 * `@dougschaefer/cisco-ios-switch` model. These have no I/O and no Deno
 * dependencies, so they are unit-tested directly and shared by the model's
 * dry-run and live paths.
 */

/** Secure-access hardening lines asserted idempotently by `applyBaseline`. */
export function baselineLines(g: CiscoIosGlobalArgs): string[] {
  const lines: string[] = [];
  if (g.hostname) lines.push(`hostname ${g.hostname}`);
  if (g.domainName) lines.push(`ip domain-name ${g.domainName}`);
  lines.push(
    "service password-encryption",
    "no ip http server",
    "no ip http secure-server",
    "ip ssh version 2",
    "line console 0",
    " logging synchronous",
    " exec-timeout 15 0",
    " login local",
    "exit",
    "line vty 0 15",
    " exec-timeout 15 0",
    " logging synchronous",
    " login local",
    " transport input ssh",
    "exit",
  );
  return lines;
}

/**
 * SNMP lines from `globalArguments.snmp`: v2c communities, identity, and an
 * optional SNMPv3 authPriv group/user/trap host. With `v3.disableV2c` the
 * named communities (and their v2c trap host) are removed instead of set.
 * Group precedes user because the user references it.
 */
export function snmpLines(g: CiscoIosGlobalArgs): string[] {
  const s = g.snmp!;
  const v3 = s.v3;
  const dropV2c = v3?.disableV2c === true;
  const lines: string[] = [];
  if (s.readOnly) {
    lines.push(
      dropV2c
        ? `no snmp-server community ${s.readOnly}`
        : `snmp-server community ${s.readOnly} RO`,
    );
  }
  if (s.readWrite) {
    lines.push(
      dropV2c
        ? `no snmp-server community ${s.readWrite}`
        : `snmp-server community ${s.readWrite} RW`,
    );
  }
  if (s.location) lines.push(`snmp-server location ${s.location}`);
  if (s.contact) lines.push(`snmp-server contact ${s.contact}`);
  let traps = false;
  if (s.trapHost && s.readOnly) {
    if (dropV2c) {
      lines.push(`no snmp-server host ${s.trapHost} version 2c ${s.readOnly}`);
    } else {
      lines.push(`snmp-server host ${s.trapHost} version 2c ${s.readOnly}`);
      traps = true;
    }
  }
  if (v3) {
    lines.push(
      `snmp-server group ${v3.group} v3 priv` +
        (v3.readView ? ` read ${v3.readView}` : ""),
      `snmp-server user ${v3.user} ${v3.group} v3 auth ${v3.authProtocol} ${v3.authPassword} priv ${v3.privProtocol} ${v3.privPassword}`,
    );
    if (v3.trapHost) {
      lines.push(`snmp-server host ${v3.trapHost} version 3 priv ${v3.user}`);
      traps = true;
    }
  }
  if (traps) lines.push("snmp-server enable traps");
  return lines;
}

/** Layer-3 / VLAN lines from `globalArguments.routing`. */
export function routingLines(g: CiscoIosGlobalArgs): string[] {
  const r = g.routing!;
  const lines: string[] = [];
  if (r.enabled) lines.push("ip routing");
  for (const v of r.vlans as Vlan[]) {
    lines.push(`vlan ${v.id}`, ` name ${v.name}`, "exit");
    if (v.sviIp && v.sviMask) {
      lines.push(
        `interface vlan ${v.id}`,
        ` description ${v.name} gateway`,
        ` ip address ${v.sviIp} ${v.sviMask}`,
        " no shutdown",
        "exit",
      );
    }
  }
  if (r.enabled && r.defaultRouteNextHop) {
    lines.push(`ip route 0.0.0.0 0.0.0.0 ${r.defaultRouteNextHop}`);
  }
  for (const p of r.accessPorts as AccessPortRange[]) {
    lines.push(`interface range ${p.range}`);
    if (p.description) lines.push(` description ${p.description}`);
    lines.push(
      " switchport mode access",
      ` switchport access vlan ${p.vlanId}`,
    );
    if (p.portfast) lines.push(" spanning-tree portfast");
    lines.push("exit");
  }
  return lines;
}

/** Parse hostname/model/IOS version/uptime out of `show version`. */
export function parseShowVersion(text: string): {
  hostname: string;
  model: string;
  iosVersion: string;
  uptime: string;
} {
  const uptimeMatch = text.match(/^(\S+)\s+uptime is\s+(.+)$/m);
  const versionMatch = text.match(/Version\s+([^\s,]+)/);
  const modelMatch = text.match(
    /(?:Model number\s*:\s*|cisco\s+)(\S*2960\S*|WS-\S+|C9\S+)/i,
  );
  return {
    hostname: uptimeMatch?.[1]?.trim() ?? "",
    model: modelMatch?.[1]?.trim() ?? "",
    iosVersion: versionMatch?.[1]?.trim() ?? "",
    uptime: uptimeMatch?.[2]?.trim() ?? "",
  };
}

/**
 * `snmp-server host <addr> [vrf <name>] [informs|traps] [version {1|2c|3 …}]
 * <community-or-user> …`. For v1/v2c (and the version-less v1 form) the token
 * after the options is the community; for v3 it is a username and is kept.
 */
const SNMP_HOST_RE =
  /(snmp-server host\s+\S+\s+(?:vrf\s+\S+\s+)?(?:(?:informs|traps)\s+)?)(version\s+(?:1|2c|3)(?:\s+(?:auth|noauth|priv))?\s+)?(\S+)/i;

/** Replace community/secret/password/key values on a single config line. */
export function redactLine(line: string): string {
  return line
    .replace(/(snmp-server community\s+)(\S+)/i, "$1<redacted>")
    // v1/v2c trap hosts carry the community; v3 hosts carry only a username.
    .replace(
      SNMP_HOST_RE,
      (m: string, pre: string, ver: string | undefined, tok: string) =>
        (ver && /version\s+3/i.test(ver)) || /^version$/i.test(tok)
          ? m
          : `${pre}${ver ?? ""}<redacted>`,
    )
    // SNMPv3 user lines carry the auth and privacy passwords.
    .replace(/(snmp-server user\s+\S+\s+\S+\s+v3)\b.*$/i, "$1 <redacted>")
    // TACACS+/RADIUS shared keys, typed ("key 7 …") or plain ("key Secret").
    .replace(
      /(\b(?:tacacs-server|radius-server)\b.*?\bkey\s+)(.+)$/i,
      "$1<redacted>",
    )
    // HSRP authentication, plaintext ("standby 1 authentication Secret") or
    // MD5 ("standby 1 authentication md5 key-string 7 …").
    .replace(/(\bstandby\b.*?\bauthentication\s+)(.+)$/i, "$1<redacted>")
    // VRRP/GLBP authentication ("vrrp 1 authentication text <key>",
    // "glbp 1 authentication md5 key-string …").
    .replace(/(\b(?:vrrp|glbp)\b.*?\bauthentication\s+)(.+)$/i, "$1<redacted>")
    // key-chain and HSRP key strings, OSPF/BGP/NTP keys, IKE pre-shared keys,
    // wireless PSKs, server keys: everything after the keyword.
    .replace(/(\bkey-string\s+)(.+)$/i, "$1<redacted>")
    .replace(
      /(\b(?:authentication-key|message-digest-key|server-key|wpa-psk)\s+)(.+)$/i,
      "$1<redacted>",
    )
    .replace(/(\bcrypto isakmp key\s+)(.+)$/i, "$1<redacted>")
    .replace(/(\bcommunity-map\s+)(\S+)/i, "$1<redacted>")
    // secret/password values can be "type hash" (e.g. "5 $1$..") — redact to EOL.
    .replace(/(\bsecret\s+)(.+)$/i, "$1<redacted>")
    .replace(/(\bpassword\s+)(.+)$/i, "$1<redacted>")
    // Any other "key <value>" (server-block " key Plain", " key 7 …"), except
    // the "key chain <name>" header and "crypto key …" commands.
    .replace(/(?<!crypto )(\bkey\s+)(?!chain\b)(.+)$/i, "$1<redacted>");
}

/**
 * Redact secrets from a running-config (or any device output) before storage.
 * Every line goes through {@link redactLine}, whose patterns only touch
 * secret-bearing forms, so no line selector can miss a new form.
 */
export function redactConfig(config: string): string {
  return config.split(/\r?\n/).map(redactLine).join("\n");
}
