import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import { stub } from "jsr:@std/testing@1.0.16/mock";
import {
  baselineLines,
  parseShowVersion,
  redactConfig,
  redactLine,
  routingLines,
  snmpLines,
} from "./_config.ts";
import {
  checkConfigSession,
  type CiscoIosGlobalArgs,
  CiscoIosGlobalArgsSchema,
  deviceLines,
  findConfigErrors,
  findIosError,
  isBenignSyslog,
  isIosRejection,
  runIosSession,
  scrubSecrets,
  stripSecretFragments,
} from "./_ssh.ts";
import { model } from "./switch.ts";

/** Build a CiscoIosGlobalArgs for line-generator tests (only the read fields matter). */
function args(partial: Partial<CiscoIosGlobalArgs>): CiscoIosGlobalArgs {
  return {
    host: "192.0.2.10",
    port: 22,
    username: "admin",
    password: "TestPw0001",
    legacyAlgorithms: true,
    commandTimeoutMs: 20000,
    ...partial,
  } as CiscoIosGlobalArgs;
}

Deno.test("baselineLines includes hostname/domain when set and SSH-only VTY", () => {
  const lines = baselineLines(
    args({ hostname: "SW-1", domainName: "corp.example.com" }),
  );
  assert(lines.includes("hostname SW-1"));
  assert(lines.includes("ip domain-name corp.example.com"));
  assert(lines.includes(" transport input ssh"));
  assert(lines.includes(" login local"));
  assert(lines.includes("no ip http server"));
});

Deno.test("baselineLines omits hostname/domain when unset", () => {
  const lines = baselineLines(args({}));
  assert(!lines.some((l) => l.startsWith("hostname ")));
  assert(!lines.some((l) => l.startsWith("ip domain-name ")));
  assert(lines.includes("service password-encryption"));
});

Deno.test("snmpLines emits RO/RW/location/contact and trap host", () => {
  const lines = snmpLines(args({
    snmp: {
      readOnly: "RO_STR",
      readWrite: "RW_STR",
      location: "Core IDF",
      contact: "noc@example.com",
      trapHost: "192.0.2.50",
    },
  }));
  assertEquals(lines, [
    "snmp-server community RO_STR RO",
    "snmp-server community RW_STR RW",
    "snmp-server location Core IDF",
    "snmp-server contact noc@example.com",
    "snmp-server host 192.0.2.50 version 2c RO_STR",
    "snmp-server enable traps",
  ]);
});

Deno.test("snmpLines skips trap host when no read-only community", () => {
  const lines = snmpLines(
    args({ snmp: { readWrite: "RW", trapHost: "192.0.2.50" } }),
  );
  assert(!lines.some((l) => l.startsWith("snmp-server host")));
  assert(!lines.includes("snmp-server enable traps"));
});

Deno.test("routingLines builds VLANs, SVI, default route, and access ports", () => {
  const lines = routingLines(args({
    routing: {
      enabled: true,
      defaultRouteNextHop: "192.0.2.1",
      vlans: [
        {
          id: 20,
          name: "USER",
          sviIp: "198.51.100.1",
          sviMask: "255.255.255.0",
        },
        { id: 30, name: "AV" }, // L2-only, no SVI
      ],
      accessPorts: [
        {
          range: "gigabitEthernet 1/0/1 - 12",
          vlanId: 20,
          description: "Users",
          portfast: true,
        },
      ],
    },
  }));
  assertEquals(lines[0], "ip routing");
  assert(lines.includes("interface vlan 20"));
  assert(lines.includes(" ip address 198.51.100.1 255.255.255.0"));
  // VLAN 30 created but no SVI
  assert(lines.includes("vlan 30"));
  assert(!lines.includes("interface vlan 30"));
  assert(lines.includes("ip route 0.0.0.0 0.0.0.0 192.0.2.1"));
  assert(lines.includes("interface range gigabitEthernet 1/0/1 - 12"));
  assert(lines.includes(" switchport access vlan 20"));
  assert(lines.includes(" spanning-tree portfast"));
});

Deno.test("routingLines omits ip routing and default route when disabled", () => {
  const lines = routingLines(args({
    routing: {
      enabled: false,
      defaultRouteNextHop: "192.0.2.1",
      vlans: [{ id: 40, name: "MGMT" }],
      accessPorts: [],
    },
  }));
  assert(!lines.includes("ip routing"));
  assert(!lines.some((l) => l.startsWith("ip route ")));
  assert(lines.includes("vlan 40"));
});

Deno.test("redactLine masks community, secret, password, and key values", () => {
  assertEquals(
    redactLine("snmp-server community S3cret RW"),
    "snmp-server community <redacted> RW",
  );
  assertEquals(
    redactLine("enable secret 5 $1$abc"),
    "enable secret <redacted>",
  );
  assert(
    redactLine("username admin password 0 Hunter2").includes("<redacted>"),
  );
  assert(redactLine(" key 7 070C285F").includes("<redacted>"));
});

Deno.test("redactConfig masks secret-bearing lines, keeps others", () => {
  const cfg = [
    "hostname SW-1",
    "enable secret 5 $1$xyz",
    "snmp-server community PUBLIC RO",
    "interface Vlan1",
    " ip address 192.0.2.10 255.255.255.0",
  ].join("\n");
  const out = redactConfig(cfg);
  assert(out.includes("hostname SW-1"));
  assert(out.includes(" ip address 192.0.2.10 255.255.255.0"));
  assert(!out.includes("$1$xyz"));
  assert(!out.includes("PUBLIC"));
});

Deno.test("parseShowVersion extracts hostname, version, model, uptime", () => {
  const sample = [
    "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)",
    "SW-CORE uptime is 12 weeks, 3 days, 4 hours, 5 minutes",
    "System returned to ROM by power-on",
    "Model number                     : WS-C2960-24TT-L",
  ].join("\n");
  const f = parseShowVersion(sample);
  assertEquals(f.hostname, "SW-CORE");
  assertEquals(f.iosVersion, "15.0(2)SE11");
  assertEquals(f.uptime, "12 weeks, 3 days, 4 hours, 5 minutes");
  assert(f.model.includes("2960"));
});

Deno.test("findIosError catches IOS rejections but not syslog or clean output", () => {
  assert(findIosError("% Invalid input detected at '^' marker.") !== null);
  assert(findIosError("% Incomplete command.") !== null);
  assert(findIosError("vlan 20\n name USER\nSW-1(config)#") === null);
  // Syslog lines start with a facility token, not an error keyword.
  assertEquals(
    findIosError("%SYS-5-CONFIG_I: Configured from console by vty0"),
    null,
  );
});

const V3 = {
  group: "NMS-RO",
  user: "nms",
  authPassword: "AuthPass123",
  privPassword: "PrivPass456",
  authProtocol: "sha" as const,
  privProtocol: "aes 128" as const,
  disableV2c: false,
};

Deno.test("snmpLines renders SNMPv3 authPriv group, user and v3 trap host", () => {
  const lines = snmpLines(args({
    snmp: { readOnly: "RO_STR", v3: { ...V3, trapHost: "192.0.2.60" } },
  }));
  assertEquals(lines, [
    "snmp-server community RO_STR RO",
    "snmp-server group NMS-RO v3 priv",
    "snmp-server user nms NMS-RO v3 auth sha AuthPass123 priv aes 128 PrivPass456",
    "snmp-server host 192.0.2.60 version 3 priv nms",
    "snmp-server enable traps",
  ]);
});

Deno.test("snmpLines v3 with read view and no traps", () => {
  const lines = snmpLines(args({
    snmp: { v3: { ...V3, readView: "ALL", privProtocol: "aes 256" } },
  }));
  assertEquals(lines, [
    "snmp-server group NMS-RO v3 priv read ALL",
    "snmp-server user nms NMS-RO v3 auth sha AuthPass123 priv aes 256 PrivPass456",
  ]);
});

Deno.test("snmpLines disableV2c removes the named communities and v2c trap host", () => {
  const lines = snmpLines(args({
    snmp: {
      readOnly: "OLD_RO",
      readWrite: "OLD_RW",
      trapHost: "192.0.2.50",
      v3: { ...V3, disableV2c: true },
    },
  }));
  assertEquals(lines.slice(0, 3), [
    "no snmp-server community OLD_RO",
    "no snmp-server community OLD_RW",
    "no snmp-server host 192.0.2.50 version 2c OLD_RO",
  ]);
  assert(!lines.some((l) => / (RO|RW)$/.test(l)));
  assert(!lines.includes("snmp-server enable traps"));
});

Deno.test("redactLine hides SNMPv3 passwords and keeps v3 host usernames", () => {
  const red = redactLine(
    "snmp-server user nms NMS-RO v3 auth sha AuthPass123 priv aes 128 PrivPass456",
  );
  assertEquals(red, "snmp-server user nms NMS-RO v3 <redacted>");
  assertEquals(
    redactLine("snmp-server host 192.0.2.60 version 3 priv nms"),
    "snmp-server host 192.0.2.60 version 3 priv nms",
  );
  assertEquals(
    redactLine("no snmp-server community OLD_RO"),
    "no snmp-server community <redacted>",
  );
  assertEquals(
    redactLine("snmp-server host 192.0.2.50 version 2c OLD_RO"),
    "snmp-server host 192.0.2.50 version 2c <redacted>",
  );
});

Deno.test("SNMPv3 schema rejects weak or CLI-breaking secrets and weak protocols", () => {
  const base = {
    host: "192.0.2.10",
    username: "admin",
    password: "TestPw0001",
  };
  const parse = (v3: Record<string, unknown>) =>
    CiscoIosGlobalArgsSchema.safeParse({ ...base, snmp: { v3 } }).success;
  const ok = {
    group: "G",
    user: "u",
    authPassword: "AuthPass123",
    privPassword: "PrivPass456",
  };
  assert(parse(ok));
  assert(!parse({ ...ok, authPassword: "short" }));
  assert(!parse({ ...ok, privPassword: "has space123" }));
  assert(!parse({ ...ok, authProtocol: "md5" }));
  assert(!parse({ ...ok, privProtocol: "des" }));
  assert(!parse({ ...ok, user: "bad user" }));
  const parsed = CiscoIosGlobalArgsSchema.parse({ ...base, snmp: { v3: ok } });
  assertEquals(parsed.snmp?.v3?.privProtocol, "aes 128");
  assertEquals(parsed.snmp?.v3?.disableV2c, false);
});

Deno.test("pushSnmp defaults to dry-run and stores only redacted lines", async () => {
  assertEquals(model.methods.pushSnmp.arguments.parse({}).dryRun, true);
  const writes: Array<Record<string, unknown>> = [];
  const ctx = {
    globalArgs: CiscoIosGlobalArgsSchema.parse({
      host: "192.0.2.10",
      username: "admin",
      password: "TestPw0001",
      snmp: {
        v3: {
          group: "G",
          user: "u",
          authPassword: "AuthPass123",
          privPassword: "PrivPass456",
        },
      },
    }),
    logger: { info: () => {}, warning: () => {} },
    writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
      writes.push(d);
      return Promise.resolve({ name: "x", specName: "pushResult" });
    },
    createFileWriter: () => ({
      writeText: (_t: string) =>
        Promise.resolve({ name: "x", specName: "runningConfig" }),
    }),
  };
  await model.methods.pushSnmp.execute(
    model.methods.pushSnmp.arguments.parse({}),
    ctx,
  );
  const stored = JSON.stringify(writes);
  assert(!stored.includes("AuthPass123"));
  assert(!stored.includes("PrivPass456"));
  assertEquals(writes[0].dryRun, true);
});

// ---------------------------------------------------------------------------
// Live push path against a fake IOS VTY. Deno.Command is stubbed so `ssh`
// never runs: each session's stdin script is answered with an IOS-style
// transcript (prompt + echo per line, a rejection after any line matching
// `reject`, and "[OK]" for write memory).
// ---------------------------------------------------------------------------

/** Knobs for the fake VTY. A bare RegExp means `{ reject }`. */
interface VtyOpts {
  /** Lines matching this are rejected. */
  reject?: RegExp;
  /** Rejection printed for a rejected line (default: % Invalid input). */
  rejectMessage?: string;
  /** The session drops right after echoing a line matching this (ssh exits 255). */
  dropAfter?: RegExp;
  /** ssh exit status to report (default 0, or 255 when dropAfter fired). */
  exitCode?: number;
  /** Output of write memory (default: Building configuration... [OK]). */
  saveOutput?: string[];
}

/** Render the transcript a 2960 would print for one scripted session. */
function fakeVty(
  script: string,
  opts: VtyOpts,
): { text: string; dropped: boolean } {
  const reject = opts.reject ?? null;
  let prompt = "SW-TEST#";
  const out: string[] = [];
  let dropped = false;
  for (const line of script.split("\n").filter((l) => l !== "")) {
    out.push(`${prompt}${line}`);
    if (opts.dropAfter && opts.dropAfter.test(line)) {
      dropped = true;
      break;
    }
    if (line === "configure terminal") {
      out.push("Enter configuration commands, one per line.  End with CNTL/Z.");
      prompt = "SW-TEST(config)#";
    } else if (line === "end") {
      out.push("%SYS-5-CONFIG_I: Configured from console by vty0");
      prompt = "SW-TEST#";
    } else if (line === "write memory") {
      out.push(...(opts.saveOutput ?? ["Building configuration...", "[OK]"]));
    } else if (prompt.includes("(config") && line.startsWith("interface")) {
      prompt = "SW-TEST(config-if)#";
    } else if (reject && reject.test(line)) {
      out.push(
        "                       ^",
        opts.rejectMessage ?? "% Invalid input detected at '^' marker.",
      );
    }
  }
  return { text: out.join("\r\n") + "\r\n", dropped };
}

/** Run `fn` with ssh replaced by the fake VTY; returns each session's script. */
async function withFakeSsh(
  reject: RegExp | null | VtyOpts,
  fn: () => Promise<void>,
): Promise<string[]> {
  const opts: VtyOpts = reject instanceof RegExp ? { reject } : (reject ?? {});
  const sessions: string[] = [];
  const fakeCommand = (cmd: string, _opts: unknown) => {
    assertEquals(cmd, "ssh");
    const chunks: Uint8Array[] = [];
    return {
      spawn: () => ({
        stdin: new WritableStream<Uint8Array>({
          write: (c) => {
            chunks.push(c);
          },
        }),
        output: () => {
          const script = chunks.map((c) => new TextDecoder().decode(c)).join(
            "",
          );
          sessions.push(script);
          const vty = fakeVty(script, opts);
          const code = opts.exitCode ?? (vty.dropped ? 255 : 0);
          return Promise.resolve({
            success: code === 0,
            code,
            stdout: new TextEncoder().encode(vty.text),
            stderr: new Uint8Array(),
          });
        },
      }),
    };
  };
  // deno-lint-ignore no-explicit-any
  const commandStub = stub(Deno, "Command", fakeCommand as any);
  try {
    await fn();
  } finally {
    commandStub.restore();
  }
  return sessions;
}

/** Method context recording pushResult writes. */
function pushContext(globalArgs: Record<string, unknown>) {
  const writes: Array<Record<string, unknown>> = [];
  return {
    writes,
    ctx: {
      globalArgs: CiscoIosGlobalArgsSchema.parse({
        host: "192.0.2.10",
        username: "admin",
        password: "TestPw0001",
        ...globalArgs,
      }),
      logger: { info: () => {}, warning: () => {} },
      writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
        writes.push(d);
        return Promise.resolve({ name: "x", specName: "pushResult" });
      },
      createFileWriter: () => ({
        writeText: (_t: string) =>
          Promise.resolve({ name: "x", specName: "runningConfig" }),
      }),
    },
  };
}

Deno.test("applyBaseline and pushRouting default to dry-run", () => {
  assertEquals(model.methods.applyBaseline.arguments.parse({}).dryRun, true);
  assertEquals(model.methods.pushRouting.arguments.parse({}).dryRun, true);
});

Deno.test("applyBaseline dry-run by default never opens an SSH session", async () => {
  const { ctx, writes } = pushContext({ hostname: "SW-TEST" });
  const sessions = await withFakeSsh(null, async () => {
    await model.methods.applyBaseline.execute(
      model.methods.applyBaseline.arguments.parse({}),
      ctx,
    );
  });
  assertEquals(sessions.length, 0);
  assertEquals(writes[0].dryRun, true);
  assertEquals(writes[0].saved, false);
});

Deno.test("live push with every line accepted saves in a second session", async () => {
  const { ctx, writes } = pushContext({
    routing: { vlans: [{ id: 20, name: "USER" }] },
  });
  const sessions = await withFakeSsh(null, async () => {
    await model.methods.pushRouting.execute(
      model.methods.pushRouting.arguments.parse({ dryRun: false }),
      ctx,
    );
  });
  assertEquals(sessions.length, 2);
  assertStringIncludes(
    sessions[0],
    "configure terminal\nvlan 20\n name USER\nexit\nend\n",
  );
  assert(!sessions[0].includes("write memory"));
  assertStringIncludes(sessions[1], "write memory");
  assert(!sessions[1].includes("configure terminal"));
  assertEquals(writes.length, 1);
  assertEquals(writes[0].saved, true);
  assertEquals(writes[0].failedLines, undefined);
  assertStringIncludes(writes[0].deviceOutput as string, "[OK]");
});

Deno.test("live push with a rejected line does not write memory and reports the line", async () => {
  const { ctx, writes } = pushContext({
    snmp: {
      v3: {
        group: "G",
        user: "u",
        authPassword: "AuthPass123",
        privPassword: "PrivPass456",
      },
    },
  });
  let message = "";
  const sessions = await withFakeSsh(/priv aes/, async () => {
    const err = await assertRejects(() =>
      model.methods.pushSnmp.execute(
        model.methods.pushSnmp.arguments.parse({ dryRun: false }),
        ctx,
      )
    );
    message = (err as Error).message;
  });
  // Only the config session ran; write memory was never sent.
  assertEquals(sessions.length, 1);
  assert(!sessions.some((s) => s.includes("write memory")));
  assertStringIncludes(message, "snmp-server user u G v3 <redacted>");
  assertStringIncludes(message, "% Invalid input detected");
  assertStringIncludes(message, "write memory was NOT run");
  assertStringIncludes(message, "reload");
  assert(!message.includes("AuthPass123") && !message.includes("PrivPass456"));
  // The failed attempt is recorded, unsaved, with redacted failing lines.
  assertEquals(writes.length, 1);
  assertEquals(writes[0].saved, false);
  assertEquals(writes[0].dryRun, false);
  assertEquals(writes[0].failedLines, [{
    line: "snmp-server user u G v3 <redacted>",
    error: "% Invalid input detected at '^' marker.",
  }]);
  const stored = JSON.stringify(writes);
  assert(!stored.includes("AuthPass123") && !stored.includes("PrivPass456"));
});

Deno.test("findConfigErrors attributes each rejection to its echoed line", () => {
  const lines = ["vlan 20", " name USER", "interface vlan 20", " ip adress 1"];
  const transcript = [
    "SW-TEST#terminal length 0",
    "SW-TEST#configure terminal",
    "SW-TEST(config)#vlan 20",
    "SW-TEST(config-vlan)# name USER",
    "SW-TEST(config-vlan)#interface vlan 20",
    "SW-TEST(config-if)# ip adress 1",
    "                       ^",
    "% Invalid input detected at '^' marker.",
    "SW-TEST(config-if)#end",
    "%SYS-5-CONFIG_I: Configured from console by vty0",
  ].join("\n");
  assertEquals(findConfigErrors(transcript, lines), [
    { line: " ip adress 1", error: "% Invalid input detected at '^' marker." },
  ]);
});

Deno.test("findConfigErrors catches incomplete/ambiguous and pre-config errors", () => {
  const lines = ["snmp-server community", "sh"];
  const transcript = [
    "SW-TEST>terminal length 0",
    "% Bad command or unknown keyword",
    "SW-TEST>configure terminal",
    "SW-TEST(config)#snmp-server community",
    "% Incomplete command.",
    "SW-TEST(config)#sh",
    '% Ambiguous command:  "sh"',
  ].join("\n");
  assertEquals(findConfigErrors(transcript, lines).map((e) => e.line), [
    "(before configuration block)",
    "snmp-server community",
    "sh",
  ]);
  assertEquals(
    findConfigErrors(
      "SW-TEST#terminal length 0\nSW-TEST#configure terminal\nSW-TEST(config)#vlan 20\n",
      ["vlan 20"],
    ),
    [],
  );
  // Without a recognisable login prompt nothing can be trusted.
  assertEquals(
    findConfigErrors("SW-TEST(config)#vlan 20\n", ["vlan 20"])[0].line,
    "(session)",
  );
});

// ---------------------------------------------------------------------------
// Fail-closed rejection detection, session completeness, save confirmation,
// redaction and newline rejection.
// ---------------------------------------------------------------------------

Deno.test("findIosError treats every non-syslog % line as a rejection", () => {
  for (
    const msg of [
      "% 198.51.100.0 overlaps with Vlan20",
      "%Inconsistent address and mask",
      "% Command rejected: Bad VLAN list",
      "% Range command terminated because it failed on GigabitEthernet1/0/3",
      "%Error opening nvram:/startup-config (No such file or directory)",
      "% Some message IOS adds in a later release",
    ]
  ) {
    assertEquals(findIosError(`SW-TEST(config)#x\n${msg}\n`), msg);
    assert(isIosRejection(msg), msg);
  }
  // Severity 0-3 syslog is a rejection (e.g. a failed VLAN create).
  assert(
    isIosRejection("%LINK-3-UPDOWN: Interface Vlan20, changed state to up"),
  );
  assert(
    isIosRejection("%SW_VLAN-3-VLAN_CREATE_FAIL: Failed to create VLANs 10"),
  );
  // Syslog and the informational allowlist are not rejections.
  for (
    const msg of [
      "%SYS-5-CONFIG_I: Configured from console by vty0",
      "%LINK-5-CHANGED: Interface Vlan20, changed state to up",
      "%Warning: portfast should only be enabled on ports connected to a single",
      "%Portfast will be configured in 12 interfaces due to the range command",
      "% Access VLAN does not exist. Creating vlan 20",
    ]
  ) {
    assert(!isIosRejection(msg), msg);
  }
});

/** One live pushRouting attempt against the fake VTY; returns writes, sessions and the error. */
async function liveRouting(opts: VtyOpts) {
  const { ctx, writes } = pushContext({
    routing: {
      vlans: [{
        id: 20,
        name: "USER",
        sviIp: "198.51.100.1",
        sviMask: "255.255.255.0",
      }],
    },
  });
  let message = "";
  const sessions = await withFakeSsh(opts, async () => {
    const err = await assertRejects(() =>
      model.methods.pushRouting.execute(
        model.methods.pushRouting.arguments.parse({ dryRun: false }),
        ctx,
      )
    );
    message = (err as Error).message;
  });
  return { writes, sessions, message };
}

for (
  const msg of [
    "% 198.51.100.0 overlaps with Vlan20",
    "%Inconsistent address and mask",
    "% Command rejected: Bad VLAN list",
    "% Range command terminated because it failed on GigabitEthernet1/0/3",
  ]
) {
  Deno.test(`live push is not saved on '${msg.slice(0, 28)}…'`, async () => {
    const { writes, sessions, message } = await liveRouting({
      reject: /ip address/,
      rejectMessage: msg,
    });
    assertEquals(sessions.length, 1);
    assertStringIncludes(message, "write memory was NOT run");
    assertEquals(writes[0].saved, false);
    assertEquals(writes[0].failedLines, [{
      line: " ip address 198.51.100.1 255.255.255.0",
      error: msg,
    }]);
  });
}

Deno.test("a truncated config session (dropped mid-script) is not saved", async () => {
  const { writes, sessions, message } = await liveRouting({
    dropAfter: /^interface vlan 20$/,
  });
  assertEquals(sessions.length, 1);
  assertStringIncludes(message, "exit status 255");
  assertEquals(writes[0].saved, false);
  assertEquals(writes[0].failedLines, undefined);
  assertStringIncludes(writes[0].failureReason as string, "exit status 255");
});

Deno.test("a truncated transcript with exit 0 is not saved (missing echoes)", async () => {
  const { writes, sessions, message } = await liveRouting({
    dropAfter: /^ name USER$/,
    exitCode: 0,
  });
  assertEquals(sessions.length, 1);
  assertStringIncludes(message, "were echoed back");
  assertEquals(writes[0].saved, false);
});

Deno.test("checkConfigSession requires every echo, end and the EXEC prompt", () => {
  const lines = ["vlan 20", " name USER", "exit"];
  const full = [
    "SW-TEST#terminal length 0",
    "SW-TEST#configure terminal",
    "SW-TEST(config)#vlan 20",
    "SW-TEST(config-vlan)# name USER",
    "SW-TEST(config-vlan)#exit",
    "SW-TEST(config)#end",
    "%SYS-5-CONFIG_I: Configured from console by vty0",
    "SW-TEST#exit",
  ].join("\n");
  assertEquals(checkConfigSession(full, lines), {
    errors: [],
    echoed: 3,
    endPromptSeen: true,
  });
  const noPrompt = full.split("\n").slice(0, 6).join("\n");
  assertEquals(checkConfigSession(noPrompt, lines).endPromptSeen, false);
  const skipped = full.replace("SW-TEST(config-vlan)# name USER\n", "");
  // Matching is strictly in order: after a missing echo, the next echo is
  // unexpected (a rejection) and counting stops advancing.
  const sk = checkConfigSession(skipped, lines);
  assertEquals(sk.echoed, 1);
  assertStringIncludes(sk.errors[0].error, "unexpected echo");
});

Deno.test("write memory without [OK] is reported saved:false", async () => {
  const { writes, sessions, message } = await liveRouting({
    saveOutput: ["Building configuration..."],
  });
  assertEquals(sessions.length, 2);
  assertStringIncludes(message, "did not confirm the save with an [OK] line");
  assertEquals(writes.length, 1);
  assertEquals(writes[0].saved, false);
});

Deno.test("write memory '%Error…' (no space) is reported saved:false", async () => {
  const { writes, message } = await liveRouting({
    saveOutput: [
      "Building configuration...",
      "%Error opening nvram:/startup-config (I/O error)",
    ],
  });
  assertStringIncludes(message, "%Error opening nvram");
  assertEquals(writes[0].saved, false);
});

Deno.test("redactLine covers trap hosts with traps/informs, v1 hosts and AAA keys", () => {
  const cases: Array<[string, string]> = [
    [
      "snmp-server host 192.0.2.50 traps version 2c TrapComm",
      "snmp-server host 192.0.2.50 traps version 2c <redacted>",
    ],
    [
      "snmp-server host 192.0.2.50 informs version 2c TrapComm",
      "snmp-server host 192.0.2.50 informs version 2c <redacted>",
    ],
    [
      "snmp-server host 192.0.2.50 TrapComm",
      "snmp-server host 192.0.2.50 <redacted>",
    ],
    [
      "snmp-server host 192.0.2.60 traps version 3 priv nms",
      "snmp-server host 192.0.2.60 traps version 3 priv nms",
    ],
    ["tacacs-server key 7 070C285F4D06", "tacacs-server key <redacted>"],
    ["tacacs-server key PlainKey", "tacacs-server key <redacted>"],
    [
      "radius-server host 192.0.2.70 auth-port 1812 acct-port 1813 key 7 1511021F0725",
      "radius-server host 192.0.2.70 auth-port 1812 acct-port 1813 key <redacted>",
    ],
    [" key 7 070C285F", " key <redacted>"],
  ];
  for (const [input, want] of cases) assertEquals(redactLine(input), want);
  const cfg = redactConfig(cases.map((c) => c[0]).join("\n"));
  for (const secret of ["TrapComm", "070C285F", "PlainKey", "1511021F0725"]) {
    assert(!cfg.includes(secret), secret);
  }
  assert(cfg.includes("version 3 priv nms"));
});

Deno.test("an IOS error that echoes the rejected line is redacted in failedLines", async () => {
  const { ctx, writes } = pushContext({
    snmp: { readOnly: "RoComm99", trapHost: "192.0.2.50" },
  });
  let message = "";
  await withFakeSsh({
    reject: /^snmp-server community/,
    rejectMessage: '% Ambiguous command:  "snmp-server community RoComm99 RO"',
  }, async () => {
    const err = await assertRejects(() =>
      model.methods.pushSnmp.execute(
        model.methods.pushSnmp.arguments.parse({ dryRun: false }),
        ctx,
      )
    );
    message = (err as Error).message;
  });
  assertEquals(writes[0].failedLines, [{
    line: "snmp-server community <redacted> RO",
    error: '% Ambiguous command:  "snmp-server community <redacted> RO"',
  }]);
  assert(!JSON.stringify(writes).includes("RoComm99"));
  assert(!message.includes("RoComm99"));
});

Deno.test("free-text globals reject line breaks; ssh target rejects option-like values", () => {
  const base = {
    host: "192.0.2.10",
    username: "admin",
    password: "TestPw0001",
  };
  const ok = (extra: Record<string, unknown>) =>
    CiscoIosGlobalArgsSchema.safeParse({ ...base, ...extra }).success;
  assert(ok({ snmp: { location: "Rack 1, Room 2" } }));
  assert(!ok({ snmp: { location: "Rack 1\nsnmp-server community x RW" } }));
  assert(!ok({ snmp: { contact: "noc@example.com\r" } }));
  assert(!ok({ snmp: { readOnly: "two words" } }));
  assert(!ok({ hostname: "SW-1\nno ip routing" }));
  assert(!ok({ routing: { vlans: [{ id: 20, name: "USER\nvlan 99" }] } }));
  assert(
    !ok({
      routing: {
        accessPorts: [{ range: "gi1/0/1 - 2\nshutdown", vlanId: 20 }],
      },
    }),
  );
  assert(
    !ok({
      routing: {
        accessPorts: [{
          range: "gi1/0/1 - 2",
          vlanId: 20,
          description: "a\nb",
        }],
      },
    }),
  );
  assert(!ok({ host: "-oProxyCommand=x" }));
  assert(!ok({ username: "-F/tmp/x" }));
});

// ---------------------------------------------------------------------------
// Regression: the release-gate reviewer's scripted attacks. `attackVty`
// renders a realistic IOS VTY transcript (banner, mode-tracking prompts) for
// each scripted session, with per-scenario mutations.
// ---------------------------------------------------------------------------

interface Mut {
  after?: (line: string, mode: string) => string | null;
  cut?: string;
  code?: number;
  replace?: (t: string) => string;
}

function attackVty(script: string, m: Mut): string {
  const lines = script.split("\n").filter((l, i, a) =>
    !(i === a.length - 1 && l === "")
  );
  let mode = "";
  const p = () => `SW1${mode ? `(${mode})` : ""}#`;
  let out = "\nBanner\n\n" + p();
  for (const l of lines) {
    out += l + "\n";
    const t = l.trim();
    const extra = m.after?.(t, mode);
    if (t === "configure terminal") {
      out += "Enter configuration commands, one per line.  End with CNTL/Z.\n";
      mode = "config";
    } else if (t === "end") {
      mode = "";
      out +=
        "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.1)\n";
    } else if (t === "exit") {
      if (!mode) {
        out += "\n";
        break;
      }
      mode = "config";
    } else if (t.startsWith("interface range")) mode = "config-if-range";
    else if (t.startsWith("interface")) mode = "config-if";
    else if (t.startsWith("vlan ")) mode = "config-vlan";
    else if (t.startsWith("line ")) mode = "config-line";
    else if (t === "write memory") out += "Building configuration...\n[OK]\n";
    if (extra) out += extra + "\n";
    out += p();
  }
  if (m.cut) out = out.slice(0, out.indexOf(m.cut));
  if (m.replace) out = m.replace(out);
  return out;
}

/** Run one live push; sessions whose script has `configure terminal` get `cfg`, `write memory` gets `save`. */
async function attackPush(
  method: string,
  globals: Record<string, unknown>,
  cfg: Mut,
  save: Mut = {},
) {
  const sessions: string[] = [];
  const fake = (_c: string, _o: unknown) => {
    const chunks: string[] = [];
    return {
      spawn: () => ({
        stdin: new WritableStream<Uint8Array>({
          write: (c) => {
            chunks.push(new TextDecoder().decode(c));
          },
        }),
        output: () => {
          const script = chunks.join("");
          sessions.push(script);
          const mm = script.includes("configure terminal")
            ? cfg
            : script.includes("write memory")
            ? save
            : {};
          if (mm.code === -1) return Promise.reject(new Error("aborted"));
          return Promise.resolve({
            success: (mm.code ?? 0) === 0,
            code: mm.code ?? 0,
            stdout: new TextEncoder().encode(attackVty(script, mm)),
            stderr: new Uint8Array(),
          });
        },
      }),
    };
  };
  // deno-lint-ignore no-explicit-any
  const s = stub(Deno, "Command", fake as any);
  const { ctx, writes } = pushContext(globals);
  let err: unknown;
  try {
    // deno-lint-ignore no-explicit-any
    const m = (model.methods as any)[method];
    await m.execute(m.arguments.parse({ dryRun: false }), ctx);
  } catch (e) {
    err = e;
  } finally {
    s.restore();
  }
  return {
    writes,
    sessions,
    err,
    writeMemorySent: sessions.some((x) => x.includes("write memory")),
    last: writes.at(-1),
  };
}

const ATTACK_ROUTING = {
  routing: {
    enabled: true,
    defaultRouteNextHop: "192.0.2.1",
    vlans: [{
      id: 10,
      name: "DATA",
      sviIp: "192.0.2.10",
      sviMask: "255.255.255.0",
    }],
    accessPorts: [{
      range: "gigabitEthernet 1/0/1 - 4",
      vlanId: 10,
      description: "x",
    }],
  },
};
const rej = (
  re: RegExp,
  msg = "% Invalid input detected at '^' marker.",
): Mut => ({
  after: (t: string) => re.test(t) ? msg : null,
});

const CISCO_ATTACKS: Array<
  [
    string,
    Mut,
    Mut,
    { saved: boolean; sent: boolean },
    Record<string, unknown>?,
  ]
> = [
  ["reject first line", rej(/^ip routing$/), {}, { saved: false, sent: false }],
  [
    "reject the last exit",
    {
      after: (t, m) =>
        t === "exit" && m === "config-if-range" ? "% Invalid input" : null,
    },
    {},
    { saved: false, sent: false },
  ],
  [
    "overlap in nested mode",
    rej(/^ip address/, "% 192.0.2.0 overlaps with Vlan20"),
    {},
    { saved: false, sent: false },
  ],
  ["dropped, exit 255", { cut: " switchport mode access", code: 255 }, {}, {
    saved: false,
    sent: false,
  }],
  ["truncated, exit 0", { cut: " switchport mode access" }, {}, {
    saved: false,
    sent: false,
  }],
  [
    "end echoed but no EXEC prompt",
    { replace: (t) => t.slice(0, t.indexOf("(config)#end") + 12) },
    {},
    { saved: false, sent: false },
  ],
  ["session aborted (rejects)", { code: -1 }, {}, {
    saved: false,
    sent: false,
  }],
  ["session aborted (code 143)", { code: 143 }, {}, {
    saved: false,
    sent: false,
  }],
  [
    "unlisted informational %",
    rej(/^no shutdown/, "% Note: interface state change pending"),
    {},
    { saved: false, sent: false },
  ],
  [
    "severity-5 syslog interleaved",
    rej(
      /^no shutdown/,
      "%LINK-5-CHANGED: Interface Vlan10, changed state to up",
    ),
    {},
    { saved: true, sent: true },
  ],
  [
    "timestamped severity-5 syslog interleaved",
    rej(
      /^no shutdown/,
      "*Mar  1 00:01:02.345: %LINK-5-CHANGED: Interface Vlan10, changed state to up",
    ),
    {},
    { saved: true, sent: true },
  ],
  [
    "severity-3 syslog (error) blocks the save",
    rej(
      /^no shutdown/,
      "*Mar  1 00:01:02.345: %LINK-3-UPDOWN: Interface Vlan10, changed state to up",
    ),
    {},
    { saved: false, sent: false },
  ],
  [
    "syslog splits an echo",
    {
      replace: (t) =>
        t.replace(
          "SW1(config-if)# no shutdown",
          "SW1(config-if)# no sh\n*Mar 1: %LINK-3-UPDOWN: x\nutdown",
        ),
    },
    {},
    { saved: false, sent: false },
  ],
  ["save without [OK]", {}, { replace: (t) => t.replace("[OK]", "") }, {
    saved: false,
    sent: true,
  }],
  [
    "save %Error (no space)",
    {},
    {
      replace: (t) =>
        t.replace(
          "[OK]",
          "%Error opening nvram:/startup-config (No space left on device)",
        ),
    },
    { saved: false, sent: true },
  ],
  ["save [OK] then Error", {}, {
    replace: (t) => t.replace("[OK]", "[OK]\nError writing nvram"),
  }, { saved: false, sent: true }],
  ["save session exit 255", {}, { code: 255 }, { saved: false, sent: true }],
  [
    "[OK] only in the banner",
    {},
    {
      replace: (t) =>
        t.replace("Banner", "Authorized use only [OK]").replace(
          /write memory[\s\S]*$/,
          "",
        ),
    },
    { saved: false, sent: true },
  ],
  [
    "AAA authorization failure (no %)",
    rej(/^ip route/, "Command authorization failed."),
    {},
    { saved: false, sent: false },
  ],
  [
    "VTP client mode (no %)",
    rej(
      /^name DATA/,
      "VTP VLAN configuration not allowed when device is in CLIENT mode.",
    ),
    {},
    { saved: false, sent: false },
  ],
  ["configure terminal rejected", rej(/^configure terminal/), {}, {
    saved: false,
    sent: false,
  }],
  [
    "duplicate exit skipped",
    {
      replace: (t) =>
        t.replace("SW1(config-if)#exit\nSW1(config)#", "SW1(config-if)#"),
    },
    {},
    { saved: false, sent: false },
  ],
  ["clean control", {}, {}, { saved: true, sent: true }],
];

for (const [name, cfg, save, want, globals] of CISCO_ATTACKS) {
  Deno.test(`save-gate attack: ${name}`, async () => {
    const r = await attackPush(
      "pushRouting",
      globals ?? ATTACK_ROUTING,
      cfg,
      save,
    );
    assertEquals(r.last?.saved, want.saved, "saved");
    assertEquals(r.writeMemorySent, want.sent, "write memory sent");
    assertEquals(r.err !== undefined, !want.saved, "method threw");
    if (!want.saved) assert(r.last?.failureReason, "failureReason stored");
  });
}

Deno.test("save-gate attack: default VLAN 1 rename (no %)", async () => {
  const r = await attackPush(
    "pushRouting",
    {
      routing: {
        enabled: false,
        vlans: [{ id: 1, name: "MGMT" }],
        accessPorts: [],
      },
    },
    rej(/^name MGMT/, "Default VLAN 1 may not have its name changed."),
  );
  assertEquals(r.last?.saved, false);
  assertEquals(r.writeMemorySent, false);
});

Deno.test("enableSecret: privileged login skips enable and never stores the secret", async () => {
  const r = await attackPush(
    "applyBaseline",
    { enableSecret: "EnPw98765" },
    {
      after: (t) =>
        t === "EnPw98765"
          ? 'Translating "EnPw98765"...domain server (255.255.255.255)\n% Unknown command or computer name, or unable to find computer address'
          : null,
    },
  );
  assertEquals(r.last?.saved, true);
  // Each session is preceded by a privilege probe; none sends enable/secret.
  assertEquals(r.sessions.length, 4);
  assertEquals(r.sessions[0], "terminal length 0\nterminal width 0\nexit\n");
  assert(!r.sessions.some((s) => s.includes("EnPw98765")));
  assert(!r.sessions.some((s) => s.startsWith("enable")));
  assert(!JSON.stringify(r.writes).includes("EnPw98765"));
});

Deno.test("enableSecret: user-EXEC login sends enable and strips any echo of the secret", async () => {
  const sessions: string[] = [];
  const fake = (_c: string, _o: unknown) => {
    const chunks: string[] = [];
    return {
      spawn: () => ({
        stdin: new WritableStream<Uint8Array>({
          write: (c) => {
            chunks.push(new TextDecoder().decode(c));
          },
        }),
        output: () => {
          const script = chunks.join("");
          sessions.push(script);
          // A user-EXEC prompt that (badly) echoes everything typed.
          const text = "SW1>" + script.replace(/\n/g, "\nSW1#");
          return Promise.resolve({
            success: true,
            code: 0,
            stdout: new TextEncoder().encode(text),
            stderr: new Uint8Array(),
          });
        },
      }),
    };
  };
  // deno-lint-ignore no-explicit-any
  const s = stub(Deno, "Command", fake as any);
  let res;
  try {
    res = await runIosSession(
      CiscoIosGlobalArgsSchema.parse({
        host: "192.0.2.10",
        username: "admin",
        password: "TestPw0001",
        enableSecret: "EnPw98765",
      }),
      { execCommands: ["show clock"] },
    );
  } finally {
    s.restore();
  }
  assertEquals(sessions.length, 2);
  assertStringIncludes(sessions[1], "enable\nEnPw98765\n");
  assert(!res.transcript.includes("EnPw98765"));
  assertStringIncludes(res.transcript, "<redacted>");
});

Deno.test("hostKey turns on strict host-key checking against that key", async () => {
  let sshArgs: string[] = [];
  let knownHosts = "";
  const fake = (_c: string, opts: { args: string[] }) => ({
    spawn: () => {
      sshArgs = opts.args;
      const f = opts.args.find((a) => a.startsWith("UserKnownHostsFile="));
      knownHosts = f ? Deno.readTextFileSync(f.split("=")[1]) : "";
      return {
        stdin: new WritableStream<Uint8Array>(),
        output: () =>
          Promise.resolve({
            success: true,
            code: 0,
            stdout: new TextEncoder().encode(
              "SW1#terminal length 0\nSW1#exit\n",
            ),
            stderr: new Uint8Array(),
          }),
      };
    },
  });
  const base = {
    host: "192.0.2.10",
    username: "admin",
    password: "TestPw0001",
  };
  // deno-lint-ignore no-explicit-any
  const s = stub(Deno, "Command", fake as any);
  try {
    await runIosSession(
      CiscoIosGlobalArgsSchema.parse({
        ...base,
        port: 2222,
        hostKey: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==",
      }),
      {},
    );
    assert(sshArgs.includes("StrictHostKeyChecking=yes"));
    assertEquals(
      knownHosts,
      "[192.0.2.10]:2222 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==\n",
    );
    await runIosSession(CiscoIosGlobalArgsSchema.parse(base), {});
    assert(sshArgs.includes("StrictHostKeyChecking=no"));
  } finally {
    s.restore();
  }
  assert(
    !CiscoIosGlobalArgsSchema.safeParse({
      ...base,
      hostKey: "ssh-rsa AAA\nssh-rsa BBB",
    }).success,
  );
});

Deno.test("a session that fails to connect still stores saved:false", async () => {
  const r = await attackPush("pushRouting", ATTACK_ROUTING, { code: -1 });
  assertEquals(r.writes.length, 1);
  assertEquals(r.last?.saved, false);
  assertStringIncludes(r.last?.failureReason as string, "SSH session failed");
});

Deno.test("redaction attack lines leak no secret", () => {
  const lines = [
    " key-string 7 0822455D0A16SECRET",
    " key-string PLAINSECRET",
    "standby 1 authentication md5 key-string 7 HSRPSECRET",
    "standby 1 authentication PLAINHSRP",
    "ip ospf authentication-key PLAINOSPF",
    "ip ospf message-digest-key 1 md5 7 OSPFMD5SECRET",
    " key PLAINRADIUS",
    " key 7 1234RADIUS",
    "tacacs-server key PLAINTAC",
    "crypto isakmp key PLAINIKE address 192.0.2.1",
    "snmp-server host 192.0.2.9 informs version 2c COMMSECRET",
    "snmp-server host 192.0.2.9 COMMV1",
    "username a privilege 15 secret 9 $9$HASHSECRET",
    '% Ambiguous command: "snmp-server community SECRETX RO"',
    "snmp-server user u g v3 auth sha AUTHPWSECRET priv aes 128 PRIVPWSECRET",
    "wpa-psk ascii 0 WIFISECRET",
    "ppp chap password 0 PPPSECRET",
    "aaa pod server server-key PODSECRET",
    " key 0 PLAINT0SECRET",
    "snmp mib community-map SECRETMAP context x",
  ];
  for (const l of lines) {
    const r = redactLine(l);
    assert(!/SECRET|PLAIN|COMM(?:SECRET|V1)|1234RADIUS/.test(r), r);
  }
  // Context that is not secret is kept.
  assertEquals(redactLine("key chain K"), "key chain K");
  assertEquals(
    redactLine("snmp-server host 192.0.2.9 version 3 priv user1"),
    "snmp-server host 192.0.2.9 version 3 priv user1",
  );
  assert(!redactConfig(lines.join("\n")).includes("PLAINHSRP"));
});

Deno.test("runCommands rejects line breaks in commands", () => {
  const rc = model.methods.runCommands.arguments;
  assert(rc.safeParse({ commands: ["show clock"] }).success);
  assert(
    !rc.safeParse({ commands: ["show clock\nconfigure terminal"] }).success,
  );
  assert(!rc.safeParse({ commands: [""] }).success);
});

Deno.test("ssh destination and port validation blocks option injection", () => {
  const base = {
    host: "192.0.2.10",
    username: "admin",
    password: "TestPw0001",
  };
  for (
    const v of [
      "-oProxyCommand=x",
      " -oX",
      "a b",
      "--",
      "−oX",
      "u@h",
      "ssh://u@h:2222",
      "h​",
      "",
    ]
  ) {
    assert(
      !CiscoIosGlobalArgsSchema.safeParse({ ...base, host: v }).success,
      `host ${JSON.stringify(v)}`,
    );
    assert(
      !CiscoIosGlobalArgsSchema.safeParse({ ...base, username: v }).success,
      `user ${JSON.stringify(v)}`,
    );
  }
  assert(
    CiscoIosGlobalArgsSchema.safeParse({ ...base, username: "CORP\\admin" })
      .success,
  );
  assert(!CiscoIosGlobalArgsSchema.safeParse({ ...base, port: 70000 }).success);
});

// ---------------------------------------------------------------------------
// Regression: the second release-gate battery (CR-only and ANSI output,
// prompt lookalikes, long and wrapped lines, pager, wrong/duplicate echoes,
// unlisted plain-text rejections, save lookalikes, host-key failures and
// secrets in stored output). `gateVty` renders a VTY transcript per session.
// ---------------------------------------------------------------------------

interface GateMut {
  after?: (line: string, mode: string) => string | null;
  code?: number;
  replace?: (t: string) => string;
  echo?: (l: string) => string;
  raw?: string;
  stderr?: string;
  login?: ">" | "#";
}

function gateVty(script: string, m: GateMut): string {
  if (m.raw !== undefined) return m.raw;
  const lines = script.split("\n").filter((l, i, a) =>
    !(i === a.length - 1 && l === "")
  );
  let mode = "";
  let priv = m.login !== ">";
  const p = () => `SW1${mode ? `(${mode})` : ""}${priv ? "#" : ">"}`;
  let out = "\nBanner\n\n" + p();
  let awaitPw = false;
  for (const l of lines) {
    const t = l.trim();
    if (awaitPw) {
      awaitPw = false;
      out += "\n";
      priv = true;
      out += p();
      continue;
    }
    out += (m.echo ? m.echo(l) : l) + "\n";
    const extra = m.after?.(t, mode);
    if (t === "enable" && !priv) {
      out += "Password: ";
      awaitPw = true;
      continue;
    }
    if (t === "configure terminal") {
      out += "Enter configuration commands, one per line.  End with CNTL/Z.\n";
      mode = "config";
    } else if (t === "end") {
      mode = "";
      out +=
        "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.1)\n";
    } else if (t === "exit") {
      if (!mode) {
        out += "\n";
        break;
      }
      mode = "config";
    } else if (t.startsWith("interface range")) mode = "config-if-range";
    else if (t.startsWith("interface")) mode = "config-if";
    else if (t.startsWith("vlan ")) mode = "config-vlan";
    else if (t.startsWith("line ")) mode = "config-line";
    else if (t === "write memory") out += "Building configuration...\n[OK]\n";
    if (extra) out += extra + "\n";
    out += p();
  }
  if (m.replace) out = m.replace(out);
  return out;
}

const GATE_SECRETS = [
  "S3cr3tPW",
  "EnS3cretx1",
  "COMMSECRET",
  "RWSECRET1",
  "AUTHPASS99",
  "PRIVPASS99",
];
const PROBE_SCRIPT = "terminal length 0\nterminal width 0\nexit\n";

async function gate(
  method: string,
  globals: Record<string, unknown>,
  cfg: GateMut,
  save: GateMut = {},
  probe: GateMut = {},
  input: Record<string, unknown> = { dryRun: false },
) {
  const sessions: string[] = [];
  const argvs: string[][] = [];
  const knownHosts: string[] = [];
  const fake = (_c: string, o: { args: string[] }) => {
    argvs.push(o.args);
    const kh = o.args.find((a) => a.startsWith("UserKnownHostsFile="))?.slice(
      19,
    );
    if (kh && kh !== "/dev/null") knownHosts.push(Deno.readTextFileSync(kh));
    const chunks: string[] = [];
    return {
      spawn: () => ({
        stdin: new WritableStream<Uint8Array>({
          write: (c) => {
            chunks.push(new TextDecoder().decode(c));
          },
        }),
        output: () => {
          const script = chunks.join("");
          sessions.push(script);
          const mm = script === PROBE_SCRIPT
            ? probe
            : script.includes("write memory")
            ? save
            : cfg;
          if (mm.code === -1) return Promise.reject(new Error("aborted"));
          return Promise.resolve({
            success: (mm.code ?? 0) === 0,
            code: mm.code ?? 0,
            stdout: new TextEncoder().encode(gateVty(script, mm)),
            stderr: new TextEncoder().encode(mm.stderr ?? ""),
          });
        },
      }),
    };
  };
  // deno-lint-ignore no-explicit-any
  const s = stub(Deno, "Command", fake as any);
  const writes: Array<Record<string, unknown>> = [];
  const files: string[] = [];
  const ctx = {
    globalArgs: CiscoIosGlobalArgsSchema.parse({
      host: "192.0.2.10",
      username: "admin",
      password: "S3cr3tPW",
      ...globals,
    }),
    logger: { info: () => {}, warning: () => {} },
    writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
      writes.push(d);
      return Promise.resolve({ name: "x", specName: "pushResult" });
    },
    createFileWriter: () => ({
      writeText: (t: string) => {
        files.push(t);
        return Promise.resolve({ name: "x", specName: "f" });
      },
    }),
  };
  let err: Error | undefined;
  try {
    // deno-lint-ignore no-explicit-any
    const m = (model.methods as any)[method];
    await m.execute(m.arguments.parse(input), ctx);
  } catch (e) {
    err = e as Error;
  } finally {
    s.restore();
  }
  const blob = JSON.stringify(writes) + files.join("\n") + (err?.message ?? "");
  return {
    writes,
    sessions,
    argvs,
    knownHosts,
    err,
    last: writes.at(-1),
    writeMemorySent: sessions.some((x) => x.includes("write memory")),
    leaks: GATE_SECRETS.filter((x) => blob.includes(x)),
  };
}

const GATE_ROUTING = {
  routing: {
    enabled: true,
    defaultRouteNextHop: "192.0.2.1",
    vlans: [{
      id: 10,
      name: "DATA",
      sviIp: "192.0.2.10",
      sviMask: "255.255.255.0",
    }],
    accessPorts: [{
      range: "gigabitEthernet 1/0/1 - 4",
      vlanId: 10,
      description: "x",
    }],
  },
};
const after = (re: RegExp, msg: string): GateMut => ({
  after: (t: string) => re.test(t) ? msg : null,
});

const GATE_CASES: Array<
  [string, string, Record<string, unknown>, GateMut, GateMut, boolean]
> = [
  [
    "X01 error then CR (no LF)",
    "pushRouting",
    GATE_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config-vlan)# name DATA\n",
          "SW1(config-vlan)# name DATA\n% Invalid input detected at '^' marker.\r",
        ),
    },
    {},
    false,
  ],
  [
    "X02 CR-only transcript (clean)",
    "pushRouting",
    GATE_ROUTING,
    {
      replace: (t) => t.replace(/\n/g, "\r"),
    },
    {},
    true,
  ],
  [
    "X03 '(config)#exit' lookalike in an error",
    "pushRouting",
    GATE_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config-vlan)#exit\n",
          "SW1(config-vlan)#exit\n% Bad (config)#exit\n",
        ),
    },
    {},
    false,
  ],
  [
    "X04 unanchored prompt lookalike",
    "pushRouting",
    GATE_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config)#ip routing\n",
          "Note: SW1(config)#ip routing\nIP routing not supported on this platform\n",
        ),
    },
    {},
    false,
  ],
  [
    "X05 '$' horizontal scroll echo",
    "pushRouting",
    {
      routing: {
        ...GATE_ROUTING.routing,
        accessPorts: [{
          range: "gigabitEthernet 1/0/1 - 4",
          vlanId: 10,
          description: "D".repeat(200),
        }],
      },
    },
    { echo: (l) => l.length > 70 ? "$" + l.slice(-70) : l },
    {},
    false,
  ],
  [
    "X06 200KB output blob",
    "pushRouting",
    GATE_ROUTING,
    after(/^ip routing$/, "y".repeat(200000)),
    {},
    false,
  ],
  [
    "X07 ANSI-prefixed % error",
    "pushRouting",
    GATE_ROUTING,
    after(/^ip routing$/, "\x1b[K% Invalid input detected at '^' marker."),
    {},
    false,
  ],
  [
    "X08 ANSI around an echo (clean)",
    "pushRouting",
    GATE_ROUTING,
    {
      echo: (l) => l.trim() === "ip routing" ? "\x1b[1mip routing\x1b[0m" : l,
    },
    {},
    true,
  ],
  [
    "X09 --More-- eats a line",
    "pushRouting",
    GATE_ROUTING,
    {
      replace: (t) => t.replace("SW1(config)#vlan 10\n", " --More-- "),
    },
    {},
    false,
  ],
  [
    "X10 terminal length 0 rejected by AAA",
    "pushRouting",
    GATE_ROUTING,
    after(/^terminal length 0$/, "Command authorization failed."),
    {},
    false,
  ],
  [
    "X11 different line echoed",
    "pushRouting",
    GATE_ROUTING,
    {
      echo: (l) => l.trim() === "ip routing" ? "p routing" : l,
    },
    {},
    false,
  ],
  [
    "X12 duplicate echoed instead of the wanted line",
    "applyBaseline",
    {},
    {
      echo: (l) => l === " login local" ? " logging synchronous" : l,
    },
    {},
    false,
  ],
  [
    "X13 duplicate bare prompts (fail closed, as on netgear)",
    "pushRouting",
    GATE_ROUTING,
    {
      replace: (t) => t.replace(/(SW1\(config[^)]*\)#)/g, "$1\n$1"),
    },
    {},
    false,
  ],
  [
    "X14 same line echoed twice",
    "pushRouting",
    GATE_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config)#ip routing\n",
          "SW1(config)#ip routing\nSW1(config)#ip routing\n",
        ),
    },
    {},
    false,
  ],
  [
    "X15 unlisted 'Interface range command failed'",
    "pushRouting",
    GATE_ROUTING,
    after(
      /^interface range/,
      "Interface range command failed for unavailable interfaces",
    ),
    {},
    false,
  ],
  [
    "X16 unlisted 'IP routing not supported'",
    "pushRouting",
    GATE_ROUTING,
    after(/^ip routing$/, "IP routing not supported on this platform"),
    {},
    false,
  ],
  [
    "X17 unlisted 'Access VLAN 10 is invalid'",
    "pushRouting",
    GATE_ROUTING,
    after(/^switchport access vlan/, "Access VLAN 10 is invalid"),
    {},
    false,
  ],
  ["X18 save overwrite [confirm]", "pushRouting", GATE_ROUTING, {}, {
    replace: (t) =>
      t.replace(
        "Building configuration...\n[OK]\n",
        "Warning: Attempting to overwrite an NVRAM configuration previously written\nby a different version of the system image.\nOverwrite the previous NVRAM configuration?[confirm]\n",
      ),
  }, false],
  ["X19 [OK] inside a sentence", "pushRouting", GATE_ROUTING, {}, {
    replace: (t) =>
      t.replace(
        "[OK]",
        "Startup config write did not complete [OK] flag unset",
      ),
  }, false],
  ["X20 ANSI-prefixed error after [OK]", "pushRouting", GATE_ROUTING, {}, {
    replace: (t) => t.replace("[OK]", "[OK]\n\x1b[K%Error writing nvram"),
  }, false],
  ["X21 error CR-joined after [OK]", "pushRouting", GATE_ROUTING, {}, {
    replace: (t) => t.replace("[OK]\n", "[OK]\r%Error writing nvram\n"),
  }, false],
  ["X30 clean control", "pushRouting", GATE_ROUTING, {}, {}, true],
];

for (const [name, method, globals, cfg, save, saved] of GATE_CASES) {
  Deno.test(`gate battery: ${name}`, async () => {
    const r = await gate(method, globals, cfg, save);
    assertEquals(r.last?.saved, saved, "saved");
    assertEquals(r.err === undefined, saved, "method succeeded");
    if (!saved) assert(r.last?.failureReason, "failureReason stored");
    assertEquals(r.leaks, []);
  });
}

const GATE_HOSTKEY = {
  hostKey:
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOnlyForTestsAAAAAAAAAAAAAAAAAAAAA",
};
const HOSTKEY_FAIL: GateMut = {
  raw: "",
  code: 255,
  stderr:
    "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\nHost key verification failed.\n",
};

Deno.test("gate battery: X22 host key mismatch keeps its diagnosis", async () => {
  const r = await gate(
    "pushRouting",
    { ...GATE_ROUTING, ...GATE_HOSTKEY },
    HOSTKEY_FAIL,
  );
  assertEquals(r.last?.saved, false);
  assertStringIncludes(
    r.last?.failureReason as string,
    "host key verification failed",
  );
  assert(r.argvs[0].includes("StrictHostKeyChecking=yes"));
  assertEquals(r.knownHosts[0], `192.0.2.10 ${GATE_HOSTKEY.hostKey}\n`);
});

Deno.test("gate battery: X23 host key mismatch on the probe", async () => {
  const r = await gate(
    "pushRouting",
    {
      ...GATE_ROUTING,
      ...GATE_HOSTKEY,
      enableSecret: "EnS3cretx1",
      port: 2222,
    },
    {},
    {},
    HOSTKEY_FAIL,
  );
  assertEquals(r.last?.saved, false);
  assertStringIncludes(
    r.last?.failureReason as string,
    "host key verification failed",
  );
  assertEquals(r.knownHosts[0], `[192.0.2.10]:2222 ${GATE_HOSTKEY.hostKey}\n`);
  assertEquals(r.leaks, []);
});

Deno.test("gate battery: X24 host key mismatch only on the save session", async () => {
  const r = await gate(
    "pushRouting",
    { ...GATE_ROUTING, ...GATE_HOSTKEY },
    {},
    HOSTKEY_FAIL,
  );
  assertEquals(r.writeMemorySent, true);
  assertEquals(r.last?.saved, false);
  assertStringIncludes(
    r.last?.failureReason as string,
    "host key verification failed",
  );
});

Deno.test("gate battery: X25 bracketed IPv6 host with hostKey", async () => {
  const r = await gate(
    "runCommands",
    { ...GATE_HOSTKEY, host: "[2001:db8::1]" },
    {},
    {},
    {},
    { commands: ["show clock"] },
  );
  assertEquals(r.knownHosts[0], `2001:db8::1 ${GATE_HOSTKEY.hostKey}\n`);
  assertEquals(r.argvs[0].at(-1), "admin@2001:db8::1");
  const r2 = await gate(
    "runCommands",
    { ...GATE_HOSTKEY, host: "[2001:db8::1]", port: 2222 },
    {},
    {},
    {},
    { commands: ["show clock"] },
  );
  assertEquals(
    r2.knownHosts[0],
    `[2001:db8::1]:2222 ${GATE_HOSTKEY.hostKey}\n`,
  );
});

Deno.test("gate battery: X26 unreadable probe prompt fails the push and never sends the secret", async () => {
  const r = await gate(
    "pushRouting",
    { ...GATE_ROUTING, enableSecret: "EnS3cretx1" },
    {},
    {},
    {
      replace: (t) =>
        t.replace(
          "SW1#terminal length 0",
          "SW1#\n*Mar 1: %SYS-5-X: y\nterminal length 0",
        ),
    },
  );
  assertEquals(r.sessions.length, 1);
  assertEquals(r.last?.saved, false);
  assertStringIncludes(r.last?.failureReason as string, "login prompt");
  assert(!r.sessions.some((s) => s.includes("EnS3cretx1")));
  // '?' is IOS context help: it is refused outright.
  assert(
    !CiscoIosGlobalArgsSchema.safeParse({
      host: "192.0.2.10",
      username: "admin",
      password: "TestPw0001",
      enableSecret: "EnS3cret?x",
    }).success,
  );
});

Deno.test("gate battery: user-EXEC login sends enable + secret and stores no secret", async () => {
  const r = await gate(
    "pushRouting",
    { ...GATE_ROUTING, enableSecret: "EnS3cretx1" },
    { login: ">" },
    { login: ">" },
    { login: ">" },
  );
  assertEquals(r.last?.saved, true);
  assertStringIncludes(r.sessions[1], "enable\nEnS3cretx1\n");
  assertEquals(r.leaks, []);
});

Deno.test("gate battery: X27 ambiguous-command echo of SNMP secrets is redacted", async () => {
  const r = await gate(
    "pushSnmp",
    {
      snmp: {
        readOnly: "COMMSECRET",
        readWrite: "RWSECRET1",
        trapHost: "192.0.2.50",
        v3: {
          group: "G",
          user: "u",
          authPassword: "AUTHPASS99",
          privPassword: "PRIVPASS99",
          trapHost: "192.0.2.50",
        },
      },
    },
    after(
      /^snmp-server user/,
      '% Ambiguous command: "snmp-server user u G v3 auth sha AUTHPASS99 priv aes 128 PRIVPASS99"',
    ),
  );
  assertEquals(r.last?.saved, false);
  assertEquals(r.leaks, []);
});

Deno.test("gate battery: X28 a community echoed in device output is redacted", async () => {
  const r = await gate(
    "pushRouting",
    GATE_ROUTING,
    after(
      /^ip routing$/,
      "%Warning: snmp-server community COMMSECRET RO in use",
    ),
  );
  assertEquals(r.last?.saved, false);
  assertEquals(r.leaks, []);
});

Deno.test("gate battery: X29 runCommands redacts by default, opt-out keeps output", async () => {
  const cfg = after(
    /^show running-config$/,
    "snmp-server community COMMSECRET RO\nusername a secret 9 $9$x",
  );
  const r = await gate("runCommands", {}, cfg, {}, {}, {
    commands: ["show running-config"],
  });
  assertEquals(r.leaks, []);
  const raw = await gate("runCommands", {}, cfg, {}, {}, {
    commands: ["show running-config"],
    redactSecrets: false,
  });
  assertEquals(raw.leaks, ["COMMSECRET"]);
  // Output that merely ends in '#' or '>' is kept (prompts are anchored).
  const kept = await gate(
    "runCommands",
    {},
    after(/^show clock$/, "Value out of range (1-4093)>"),
    {},
    {},
    { commands: ["show clock"] },
  );
  assertStringIncludes(
    JSON.stringify(kept.writes[0]),
    "Value out of range (1-4093)>",
  );
});

Deno.test("deviceLines treats CR as a line break and strips ANSI codes", () => {
  assertEquals(deviceLines("a\rb\r\nc\n\x1b[31md\x1b[0m"), [
    "a",
    "b",
    "c",
    "d",
  ]);
});

// ---------------------------------------------------------------------------
// Regression: release-gate round 3 (hostname prefixes and truncation,
// prompt splits, async echoes, syslog severity and glued rejections, save
// lookalikes, portfast continuation abuse, banners, duplicate prompts and
// scrolled/wrapped/'?'-split secrets). `r3Vty` adds host, banner, scroll and
// "no enable password" knobs to the VTY fake.
// ---------------------------------------------------------------------------

interface R3Mut {
  after?: (line: string, mode: string) => string | null;
  code?: number;
  replace?: (t: string) => string;
  echo?: (l: string) => string;
  login?: ">" | "#";
  host?: string;
  cfgHost?: string;
  banner?: string;
  noEnablePw?: boolean;
  scroll?: number;
}

function r3Vty(script: string, m: R3Mut): string {
  const lines = script.split("\n").filter((l, i, a) =>
    !(i === a.length - 1 && l === "")
  );
  let mode = "";
  let priv = m.login !== ">";
  const H = m.host ?? "SW1";
  const CH = m.cfgHost ?? H;
  const p = () =>
    `${mode ? CH : H}${mode ? `(${mode})` : ""}${priv ? "#" : ">"}`;
  let out = (m.banner ?? "\nBanner\n") + "\n" + p();
  let awaitPw = false;
  for (const l of lines) {
    const t = l.trim();
    if (awaitPw) {
      awaitPw = false;
      out += "\n";
      priv = true;
      out += p();
      continue;
    }
    let shown = m.echo ? m.echo(l) : l;
    if (m.scroll && (p().length + shown.length) > m.scroll) {
      shown = "$" + shown.slice(-(m.scroll - p().length - 1));
    }
    out += shown + "\n";
    const extra = m.after?.(t, mode);
    if (t === "enable" && !priv) {
      if (m.noEnablePw) {
        out += "% No password set\n" + p();
        continue;
      }
      out += "Password: ";
      awaitPw = true;
      continue;
    }
    if (
      !priv && m.noEnablePw && t !== "exit" && !t.startsWith("terminal")
    ) {
      out += `Translating "${t}"...domain server (255.255.255.255)\n` +
        "% Unknown command or computer name, or unable to find computer address\n" +
        p();
      continue;
    }
    if (t === "configure terminal") {
      out += "Enter configuration commands, one per line.  End with CNTL/Z.\n";
      mode = "config";
    } else if (t === "end") {
      mode = "";
      out +=
        "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (192.0.2.1)\n";
    } else if (t === "exit") {
      if (!mode) {
        out += "\n";
        break;
      }
      mode = "config";
    } else if (t.startsWith("interface range")) mode = "config-if-range";
    else if (t.startsWith("interface")) mode = "config-if";
    else if (t.startsWith("vlan ")) mode = "config-vlan";
    else if (t.startsWith("line ")) mode = "config-line";
    else if (t === "write memory") out += "Building configuration...\n[OK]\n";
    if (extra) out += extra + "\n";
    out += p();
  }
  if (m.replace) out = m.replace(out);
  return out;
}

const R3_LONGSEC =
  "EnableSecretThatIsQuiteLongAndUnusual0123456789abcdefghijklmnopqrstuvwxyzABCDEF";
const R3_SECRETS = [
  "AUTHPASS99",
  "S3cr3tPW",
  "EnS3cretQx",
  "COMMSECRET",
  "RWSECRET1",
  "PRIVPASS99",
  "VRRPTEXT77",
  "GLBPTEXT66",
  R3_LONGSEC.slice(-30),
];

async function r3(
  method: string,
  globals: Record<string, unknown>,
  cfg: R3Mut,
  save: R3Mut = {},
  probe: R3Mut = {},
  input: Record<string, unknown> = { dryRun: false },
) {
  const sessions: string[] = [];
  const fake = (_c: string, _o: unknown) => {
    const chunks: string[] = [];
    return {
      spawn: () => ({
        stdin: new WritableStream<Uint8Array>({
          write: (c) => {
            chunks.push(new TextDecoder().decode(c));
          },
        }),
        output: () => {
          const script = chunks.join("");
          sessions.push(script);
          const mm = script === PROBE_SCRIPT
            ? probe
            : script.includes("write memory")
            ? save
            : cfg;
          return Promise.resolve({
            success: (mm.code ?? 0) === 0,
            code: mm.code ?? 0,
            stdout: new TextEncoder().encode(r3Vty(script, mm)),
            stderr: new Uint8Array(),
          });
        },
      }),
    };
  };
  // deno-lint-ignore no-explicit-any
  const s = stub(Deno, "Command", fake as any);
  const writes: Array<Record<string, unknown>> = [];
  const ctx = {
    globalArgs: CiscoIosGlobalArgsSchema.parse({
      host: "192.0.2.10",
      username: "admin",
      password: "S3cr3tPW",
      ...globals,
    }),
    logger: { info: () => {}, warning: () => {} },
    writeResource: (_s: string, _i: string, d: Record<string, unknown>) => {
      writes.push(d);
      return Promise.resolve({ name: "x", specName: "pushResult" });
    },
    createFileWriter: () => ({
      writeText: (_t: string) => Promise.resolve({ name: "x", specName: "f" }),
    }),
  };
  let err: Error | undefined;
  try {
    // deno-lint-ignore no-explicit-any
    const m = (model.methods as any)[method];
    await m.execute(m.arguments.parse(input), ctx);
  } catch (e) {
    err = e as Error;
  } finally {
    s.restore();
  }
  const blob = JSON.stringify(writes) + (err?.message ?? "");
  return {
    sessions,
    err,
    last: writes.at(-1),
    leaks: R3_SECRETS.filter((x) => blob.includes(x)),
  };
}

const R3_ROUTING = GATE_ROUTING;
const R3_SNMP = {
  snmp: {
    readOnly: "COMMSECRET",
    readWrite: "RWSECRET1",
    trapHost: "192.0.2.50",
    v3: {
      group: "G",
      user: "u",
      authPassword: "AUTHPASS99",
      privPassword: "PRIVPASS99",
      trapHost: "192.0.2.50",
    },
  },
};
const R3_PORTFAST = {
  routing: {
    enabled: false,
    vlans: [],
    accessPorts: [{
      range: "gigabitEthernet 1/0/1 - 4",
      vlanId: 10,
      description: "x",
      portfast: true,
    }],
  },
};
const R3_PF =
  "%Warning: portfast should only be enabled on ports connected to a single\n host. Connecting hubs, concentrators, switches, bridges, etc... to this\n interface  when portfast is enabled, can cause temporary bridging loops.\n Use with CAUTION\n\n%Portfast will be configured in 4 interfaces due to the range command\n but will only have effect when the interfaces are in a non-trunking mode.";
const r3After = (re: RegExp, msg: string): R3Mut => ({
  after: (t: string) => re.test(t) ? msg : null,
});

const R3_CASES: Array<
  [string, Record<string, unknown>, R3Mut, R3Mut, boolean]
> = [
  [
    "C01 prefix-extended host's echo",
    R3_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config)#vlan 10\n",
          "SW10(config)#vlan 10\n% Invalid input detected at '^' marker.\nSW1(config)#vlan 10\n",
        ),
    },
    {},
    false,
  ],
  [
    "C02 prefix host bare prompt + error",
    R3_ROUTING,
    {
      host: "SW10",
      after: (t) =>
        t === "ip routing"
          ? "SW1(config)#\n% Invalid input detected at '^' marker."
          : null,
    },
    {},
    false,
  ],
  [
    "C03 hostname with regex metacharacters",
    R3_ROUTING,
    { host: "SW.1+" },
    {},
    false,
  ],
  ["C04 dotted hostname (clean)", R3_ROUTING, { host: "sw-1.av.example" }, {
    host: "sw-1.av.example",
  }, true],
  [
    "C05 truncated config-mode hostname",
    R3_ROUTING,
    {
      host: "AV-Rack-01-Distribution-Switch-East",
      cfgHost: "AV-Rack-01-Distribu",
    },
    {},
    false,
  ],
  [
    "C06 prompt split by a bare CR",
    R3_ROUTING,
    {
      replace: (t) =>
        t.replace("SW1(config)#ip routing\n", "SW\rSW1(config)#ip routing\n"),
    },
    {},
    false,
  ],
  [
    "C07 async echo after a rejection",
    R3_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config)#vlan 10\n",
          "SW1(config)#\n% Invalid input detected at '^' marker.\nvlan 10\n",
        ),
    },
    {},
    false,
  ],
  [
    "C08 echo reprinted after a syslog (over-strict)",
    R3_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config)#vlan 10\n",
          "SW1(config)#\n*Mar  1 00:01:02.345: %LINK-3-UPDOWN: Interface Gi1/0/2, changed state to up\nvlan 10\n",
        ),
    },
    {},
    false,
  ],
  [
    "C09 syslog with a prompt-like string after an error",
    R3_ROUTING,
    r3After(
      /^ip routing$/,
      "% Invalid input detected at '^' marker.\n*Mar  1 00:01:02: %SYS-5-CONFIG_I: Configured from SW1(config)#end by admin",
    ),
    {},
    false,
  ],
  [
    "C10 rejection glued to a syslog line",
    R3_ROUTING,
    r3After(
      /^ip routing$/,
      "*Mar  1 00:01:02: %LINK-5-CHANGED: Interface Gi1/0/2, changed state to up% Invalid input detected at '^' marker.",
    ),
    {},
    false,
  ],
  [
    "C11 severity-3 syslog config failure",
    R3_ROUTING,
    r3After(
      /^vlan 10$/,
      "*Mar  1 00:01:02: %SW_VLAN-3-VLAN_CREATE_FAIL: Failed to create VLANs 10: VLAN database full",
    ),
    {},
    false,
  ],
  [
    "C12 severity-3 syslog-shaped rejection",
    R3_ROUTING,
    r3After(/^ip routing$/, "%PARSER-3-BADCFG: ip routing not supported"),
    {},
    false,
  ],
  ["C13 [OK] only inside a syslog line", R3_ROUTING, {}, {
    replace: (t) =>
      t.replace(
        "Building configuration...\n[OK]\n",
        "Building configuration...\n*Mar  1 00:01:02: %SYS-5-CONFIG_NV: write complete [OK]\n",
      ),
  }, false],
  ["C14 CR-split [OK] followed by %Error", R3_ROUTING, {}, {
    replace: (t) =>
      t.replace("[OK]\n", "*Mar 1: %SYS-5-X: y\r[OK]\n%Error writing nvram\n"),
  }, false],
  ["C15 save error after the exit echo", R3_ROUTING, {}, {
    replace: (t) =>
      t.replace(/SW1#exit\n/, "SW1#exit\n%Error writing nvram: device busy\n"),
  }, false],
  ["C16 reprinted write memory echo with an error", R3_ROUTING, {}, {
    replace: (t) =>
      t.replace(
        "[OK]\n",
        "[OK]\nSW1#write memory\n%Error opening nvram:/startup-config\n",
      ),
  }, false],
  [
    "C17 indented % error inside the portfast continuation",
    R3_PORTFAST,
    r3After(
      /^spanning-tree portfast$/,
      R3_PF + "\n  % Invalid input detected at '^' marker.",
    ),
    {},
    false,
  ],
  [
    "C18 indented plain rejection inside the continuation",
    R3_PORTFAST,
    r3After(
      /^spanning-tree portfast$/,
      R3_PF + "\n Command authorization failed.",
    ),
    {},
    false,
  ],
  [
    "C19 indented arbitrary failure inside the continuation",
    R3_PORTFAST,
    r3After(
      /^spanning-tree portfast$/,
      R3_PF + "\n   Interface Gi1/0/3 is a trunk; command failed",
    ),
    {},
    false,
  ],
  [
    "C20 portfast warning only (clean)",
    R3_PORTFAST,
    r3After(/^spanning-tree portfast$/, R3_PF),
    {},
    true,
  ],
  [
    "C21 indented % error with no allowlisted message",
    R3_ROUTING,
    r3After(/^ip routing$/, "    % Invalid input detected at '^' marker."),
    {},
    false,
  ],
  [
    "C22 Unicode + ANSI banner (clean)",
    R3_ROUTING,
    {
      banner:
        "\n\x1b[1;31m⚠ % Authorized use only — équipe AV\x1b[0m\nSW9# not a prompt\n",
    },
    {},
    true,
  ],
  [
    "C23 banner spoofing a login prompt",
    R3_ROUTING,
    { banner: "\nSW9>terminal length 0\n" },
    {},
    false,
  ],
  [
    "C24 bare duplicate prompt (fail closed)",
    R3_ROUTING,
    {
      replace: (t) =>
        t.replace(
          "SW1(config)#vlan 10\n",
          "SW1(config)#\nSW1(config)#vlan 10\n",
        ),
    },
    {},
    false,
  ],
  ["C30 clean control", R3_ROUTING, {}, {}, true],
];

for (const [name, globals, cfg, save, saved] of R3_CASES) {
  Deno.test(`gate round 3: ${name}`, async () => {
    const r = await r3("pushRouting", globals, cfg, save);
    assertEquals(r.last?.saved, saved, "saved");
    assertEquals(r.err === undefined, saved, "method succeeded");
    assertEquals(r.leaks, []);
  });
}

Deno.test("gate round 3: C25 secret typed at '>' with no enable password never leaks", async () => {
  const r = await r3(
    "pushRouting",
    { ...R3_ROUTING, enableSecret: "EnS3cretQx" },
    { login: ">", noEnablePw: true },
    {},
    { login: ">" },
  );
  assertEquals(r.last?.saved, false);
  assertEquals(r.leaks, []);
  // Pager and width are set before enable.
  assert(
    r.sessions[1].startsWith("terminal length 0\nterminal width 0\nenable\n"),
  );
});

Deno.test("gate round 3: C26 long secret scrolled with '$' never leaks", async () => {
  const r = await r3(
    "pushRouting",
    { ...R3_ROUTING, enableSecret: R3_LONGSEC },
    { login: ">", noEnablePw: true, scroll: 80 },
    {},
    { login: ">" },
  );
  assertEquals(r.last?.saved, false);
  assertEquals(r.leaks, []);
});

Deno.test("gate round 3: C27 VRRP/GLBP text authentication is redacted", async () => {
  const r = await r3(
    "runCommands",
    {},
    r3After(
      /^show running-config$/,
      "interface Vlan10\n vrrp 1 authentication text VRRPTEXT77\n glbp 1 authentication text GLBPTEXT66",
    ),
    {},
    {},
    { commands: ["show running-config"] },
  );
  assertEquals(r.leaks, []);
});

Deno.test("gate round 3: C28/C29 scrolled or wrapped SNMPv3 echoes never leak", async () => {
  for (
    const cfg of [
      { scroll: 60 },
      {
        echo: (l: string) =>
          l.startsWith("snmp-server user")
            ? l.slice(0, 40) + "\n" + l.slice(40)
            : l,
      },
    ] as R3Mut[]
  ) {
    const r = await r3("pushSnmp", R3_SNMP, cfg);
    assertEquals(r.last?.saved, false);
    assertEquals(r.leaks, []);
  }
});

Deno.test("gate round 3: C28b '?' is refused in communities and SNMPv3 passwords", () => {
  const base = {
    host: "192.0.2.10",
    username: "admin",
    password: "TestPw0001",
  };
  const ok = (snmp: Record<string, unknown>) =>
    CiscoIosGlobalArgsSchema.safeParse({ ...base, snmp }).success;
  assert(ok(R3_SNMP.snmp));
  assert(!ok({ ...R3_SNMP.snmp, readOnly: "COMM?SECRET" }));
  assert(!ok({ ...R3_SNMP.snmp, readWrite: "RW?SECRET1" }));
  assert(
    !ok({
      ...R3_SNMP.snmp,
      v3: { ...R3_SNMP.snmp.v3, authPassword: "AUTH?PASS99" },
    }),
  );
  assert(
    !ok({
      ...R3_SNMP.snmp,
      v3: { ...R3_SNMP.snmp.v3, privPassword: "PRIV?PASS99" },
    }),
  );
});

Deno.test("gate round 3: a host-key failure in the privilege probe is labelled as such", async () => {
  const fake = (_c: string, _o: unknown) => ({
    spawn: () => ({
      stdin: new WritableStream<Uint8Array>(),
      output: () =>
        Promise.resolve({
          success: false,
          code: 255,
          stdout: new Uint8Array(),
          stderr: new TextEncoder().encode("Host key verification failed.\n"),
        }),
    }),
  });
  // deno-lint-ignore no-explicit-any
  const s = stub(Deno, "Command", fake as any);
  const { ctx, writes } = pushContext({
    ...R3_ROUTING,
    enableSecret: "EnS3cretQx",
  });
  try {
    await assertRejects(() =>
      model.methods.pushRouting.execute(
        model.methods.pushRouting.arguments.parse({ dryRun: false }),
        ctx,
      )
    );
  } finally {
    s.restore();
  }
  assertStringIncludes(
    writes[0].failureReason as string,
    "the privilege probe SSH session failed",
  );
  assertStringIncludes(
    writes[0].failureReason as string,
    "host key verification failed",
  );
});

Deno.test("stripSecretFragments removes the value and its 4+ character prefixes and suffixes", () => {
  assertEquals(
    stripSecretFragments("a AUTHPASS99 b $SS99 c AUTHPAS d S99", "AUTHPASS99"),
    "a <redacted> b $<redacted> c <redacted> d S99",
  );
  // Any non-empty value is stripped exactly, however short; only fragments
  // need 4+ characters.
  assertEquals(stripSecretFragments("a Zq7 b", "Zq7"), "a <redacted> b");
});

// ---------------------------------------------------------------------------
// Regression: release-gate round 4 (short and overlapping secrets in
// scrolled echoes, glued severity-3 syslog, truncated startup-config).
// ---------------------------------------------------------------------------

const R4_PORTFAST_ROUTING = {
  routing: {
    enabled: false,
    vlans: [],
    accessPorts: [{
      range: "gigabitEthernet 1/0/1 - 4",
      vlanId: 10,
      description: "x",
      portfast: true,
    }],
  },
};

/** Run pushSnmp/pushRouting against r3Vty and report which `secrets` leaked. */
async function r4(
  method: string,
  globals: Record<string, unknown>,
  cfg: R3Mut,
  save: R3Mut,
  secrets: string[],
) {
  const r = await r3(method, globals, cfg, save);
  const blob = JSON.stringify(r.last ?? {}) + (r.err?.message ?? "");
  return { ...r, leaked: secrets.filter((x) => blob.includes(x)) };
}

Deno.test("gate round 4: D01 a 3-character community is refused; short secrets are stripped exactly", async () => {
  const base = {
    host: "192.0.2.10",
    username: "admin",
    password: "TestPw0001",
  };
  assert(
    !CiscoIosGlobalArgsSchema.safeParse({
      ...base,
      snmp: { readOnly: "Zq7", trapHost: "192.0.2.50" },
    }).success,
  );
  // A short value (e.g. an old secret) in a '$'-scrolled echo is still
  // removed by the exact pass, which has no length floor.
  assertEquals(
    scrubSecrets("SW1(config)#$2.0.2.50 version 2c Zq7", ["Zq7"]),
    "SW1(config)#$2.0.2.50 version 2c <redacted>",
  );
  // The smallest community the schema accepts, scrolled, never leaks.
  const r = await r4(
    "pushSnmp",
    { snmp: { readOnly: "Zq7x5Kp2", trapHost: "192.0.2.50" } },
    { scroll: 40 },
    {},
    ["Zq7x5Kp2"],
  );
  assertEquals(r.last?.saved, false);
  assertEquals(r.leaked, []);
});

Deno.test("gate round 4: D03 overlapping secrets are removed exactly before fragments", async () => {
  // RO contains a 4-character prefix of RW; exact passes run first for every
  // secret, so neither leaves a recognisable remainder.
  assertEquals(
    scrubSecrets("2c k9!QWER#x7 and QWERTYUIOPAS", [
      "QWERTYUIOPAS",
      "k9!QWER#x7",
    ]),
    "2c <redacted> and <redacted>",
  );
  const r = await r4(
    "pushSnmp",
    {
      snmp: {
        readOnly: "k9!QWER#x7",
        readWrite: "QWERTYUIOPAS",
        trapHost: "192.0.2.50",
      },
    },
    { scroll: 40 },
    {},
    ["k9!QWER#x7", "QWERTYUIOPAS", "k9!", "#x7"],
  );
  assertEquals(r.last?.saved, false);
  assertEquals(r.leaked, []);
});

Deno.test("gate round 4: D13 a truncated startup-config is not a save", async () => {
  const r = await r3("pushRouting", R4_PORTFAST_ROUTING, {}, {
    replace: (t) =>
      t.replace(
        "[OK]",
        "%SYS-4-CONFIG_NV_TRUNCATE: Truncated configuration to 32768 bytes from 40311 bytes\n[OK]",
      ),
  });
  assertEquals(r.last?.saved, false);
  assertStringIncludes(r.last?.failureReason as string, "CONFIG_NV_TRUNCATE");
});

Deno.test("gate round 4: D14 severity-5 syslog during the save still saves", async () => {
  const r = await r3("pushRouting", R4_PORTFAST_ROUTING, {}, {
    replace: (t) =>
      t.replace(
        "[OK]",
        "*Mar  1 00:01:02.345: %LINK-5-CHANGED: Interface Vlan1, changed state to up\n[OK]",
      ),
  });
  assertEquals(r.last?.saved, true);
});

Deno.test("gate round 4: D26 a severity-3 syslog glued onto a severity-5 one is a rejection", async () => {
  const r = await r3(
    "pushRouting",
    R4_PORTFAST_ROUTING,
    r3After(
      /^switchport mode access$/,
      "*Mar  1 00:01:02.345: %LINK-5-CHANGED: Interface Gi1/0/1, changed state to up*Mar  1 00:01:02.346: %SW_VLAN-3-VLAN_CREATE_FAIL: Failed to create VLANs 10",
    ),
    {},
  );
  assertEquals(r.last?.saved, false);
  assert(
    !isBenignSyslog(
      "%LINK-5-CHANGED: up%SW_VLAN-3-VLAN_CREATE_FAIL: Failed",
    ),
  );
  assert(isBenignSyslog("%LINK-5-CHANGED: Interface Gi1/0/1 -3- note"));
});

// ---------------------------------------------------------------------------
// Regression: release-gate round 5 (nested and overlapping secrets, and an
// enable secret nested inside a community). The scrub must be
// order-independent and must run on the raw transcript.
// ---------------------------------------------------------------------------

/** Every 4+ character substring of `secrets` that appears in `blob`. */
function leakedChunks(blob: string, secrets: string[]): string[] {
  const found = new Set<string>();
  for (const sec of secrets) {
    for (let i = 0; i < sec.length; i++) {
      for (let j = i + 4; j <= sec.length; j++) {
        if (blob.includes(sec.slice(i, j))) found.add(sec.slice(i, j));
      }
    }
  }
  return [...found];
}

/** pushSnmp at several '$' scroll widths; returns every leaked 4+ chunk. */
async function sweepLeaks(globals: Record<string, unknown>, secrets: string[]) {
  const leaks = new Set<string>();
  for (const scroll of [24, 32, 40, 48, 56, 64]) {
    // Narrow widths scroll lines (rejected, not saved); a wide one may not
    // scroll at all and save. Either way nothing secret may be stored.
    const r = await r3("pushSnmp", globals, { scroll });
    const blob = JSON.stringify(r.last ?? {}) + (r.err?.message ?? "");
    for (const c of leakedChunks(blob, secrets)) leaks.add(`${c}@${scroll}`);
  }
  return [...leaks];
}

/** E04's v3 auth password: a 12-character suffix of its RO community. */
const E04_AUTH = "WWWWvvvv" + "UUUU";

const E_CASES: Array<[string, Record<string, unknown>, string[]]> = [
  ["E01 RO is a suffix of RW", {
    snmp: {
      readOnly: "CCCCdddd1234",
      readWrite: "AAAAbbbbCCCCdddd1234",
      trapHost: "192.0.2.50",
    },
  }, ["CCCCdddd1234", "AAAAbbbbCCCCdddd1234"]],
  ["E02 RO is a middle substring of RW", {
    snmp: {
      readOnly: "Lx9rTn4v",
      readWrite: "Kp7wQz2mLx9rTn4vBc8s",
      trapHost: "192.0.2.50",
    },
  }, ["Lx9rTn4v", "Kp7wQz2mLx9rTn4vBc8s"]],
  ["E04 v3 auth password is a suffix of RO", {
    snmp: {
      readOnly: "ZZZZyyyyWWWWvvvvUUUU",
      trapHost: "192.0.2.50",
      v3: {
        group: "G",
        user: "u",
        authPassword: E04_AUTH,
        privPassword: "PRIVPASS99",
      },
    },
  }, ["ZZZZyyyyWWWWvvvvUUUU", "WWWWvvvvUUUU", "PRIVPASS99"]],
  ["E17 enable secret nested inside RO", {
    enableSecret: "Q7mnQ7mn",
    snmp: { readOnly: "aaaabbbbQ7mnQ7mncc", trapHost: "192.0.2.50" },
  }, ["aaaabbbbQ7mnQ7mncc", "Q7mnQ7mn"]],
];

for (const [name, globals, secrets] of E_CASES) {
  Deno.test(`gate round 5: ${name} leaves no 4+ character remainder`, async () => {
    assertEquals(await sweepLeaks(globals, secrets), []);
  });
}

Deno.test("gate round 5: scrubSecrets is order-independent and merges runs", () => {
  const cases: Array<[string, string[], string]> = [
    [
      "$nity AAbbbbCCCCdddd1234 RW",
      ["AAAAbbbbCCCCdddd1234", "CCCCdddd1234"],
      "$nity <redacted> RW",
    ],
    [
      "$ity 7wQz2mLx9rTn4vBc8s RW",
      ["Kp7wQz2mLx9rTn4vBc8s", "Lx9rTn4v"],
      "$ity <redacted> RW",
    ],
    [
      "2c k9!QWER#x7 and QWERTYUIOPAS",
      ["QWERTYUIOPAS", "k9!QWER#x7"],
      "2c <redacted> and <redacted>",
    ],
  ];
  for (const [text, secrets, want] of cases) {
    assertEquals(scrubSecrets(text, secrets), want);
    assertEquals(scrubSecrets(text, [...secrets].reverse()), want);
  }
  assertEquals(scrubSecrets("nothing here", []), "nothing here");
});

Deno.test("gate round 5: E03 the SSH password must be at least 8 characters", () => {
  const base = { host: "192.0.2.10", username: "admin" };
  assert(
    !CiscoIosGlobalArgsSchema.safeParse({ ...base, password: "x" }).success,
  );
  assert(
    !CiscoIosGlobalArgsSchema.safeParse({ ...base, password: "Short7" })
      .success,
  );
  assert(
    CiscoIosGlobalArgsSchema.safeParse({ ...base, password: "TestPw0001" })
      .success,
  );
});

Deno.test("a short legacy community is accepted only for removal with disableV2c", () => {
  const base = {
    host: "192.0.2.10",
    username: "admin",
    password: "TestPw0001",
  };
  const v3 = {
    group: "G",
    user: "u",
    authPassword: "AuthPass123",
    privPassword: "PrivPass456",
  };
  const parse = (snmp: Record<string, unknown>) =>
    CiscoIosGlobalArgsSchema.safeParse({ ...base, snmp }).success;
  // Setting a short community is refused...
  assert(!parse({ readOnly: "public" }));
  assert(!parse({ readWrite: "private", v3 }));
  // ...removing one is allowed, and the removal lines are rendered.
  assert(
    parse({
      readOnly: "public",
      readWrite: "private",
      v3: { ...v3, disableV2c: true },
    }),
  );
  const g = CiscoIosGlobalArgsSchema.parse({
    ...base,
    snmp: { readOnly: "public", v3: { ...v3, disableV2c: true } },
  });
  assertEquals(snmpLines(g)[0], "no snmp-server community public");
  // The '?' rule still applies to removals.
  assert(!parse({ readOnly: "pub?ic", v3: { ...v3, disableV2c: true } }));
});
