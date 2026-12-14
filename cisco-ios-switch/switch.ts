import { z } from "npm:zod@4.3.6";
import {
  bareHost,
  checkConfigSession,
  type CiscoIosGlobalArgs,
  CiscoIosGlobalArgsSchema,
  deviceLines,
  findIosError,
  isBenignSyslog,
  learnHost,
  parsePromptLine,
  runIosSession,
  scrubSecrets,
} from "./_ssh.ts";
import {
  baselineLines,
  parseShowVersion,
  redactConfig,
  redactLine,
  routingLines,
  snmpLines,
} from "./_config.ts";

/**
 * `@dougschaefer/cisco-ios-switch` model — manages a Cisco IOS switch
 * (e.g. Catalyst 2960) over SSH after it has been bootstrapped at the
 * console. It drives the interactive VTY the way an operator would.
 *
 * `getRunningConfig` captures the running config (secrets redacted by
 * default) plus parsed model/IOS/uptime facts. `runCommands` runs
 * arbitrary EXEC/show commands and captures their output — the
 * verification surface. `applyBaseline` asserts idempotent secure-access
 * hardening (hostname, domain, password encryption, HTTP off, console
 * and VTY login/timeout, SSH-only transport). `pushSnmp` configures
 * SNMPv2c read-only/read-write communities, location, contact, and an
 * optional trap host, plus an optional SNMPv3 authPriv group/user (SHA +
 * AES) and v3 trap host; it can remove the named v2c communities on
 * opt-in and defaults to dry-run. `pushRouting` enables `ip routing`, creates
 * VLANs/SVIs, sets a default route, and assigns access-port ranges.
 *
 * It cannot reset the switch or bootstrap SSH itself — a freshly wiped
 * switch has no IP or VTY, so the first management config goes over the
 * console. This model owns everything after that.
 *
 * Mutating methods default to `dryRun: true`, which renders and stores the
 * exact IOS lines without connecting. A live push sends the config block,
 * checks the device output for IOS rejections, and runs `write memory` in a
 * second session only when every line was accepted; on any rejection the
 * running-config is left unsaved and the failing lines are reported.
 * Connection facts and per-switch baseline live in `globalArguments`
 * (secrets vault-resolved).
 */
export const model = {
  type: "@dougschaefer/cisco-ios-switch",
  version: "2026.12.14.1",
  globalArguments: CiscoIosGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description:
        "Add optional snmp.v3 (authPriv); existing globalArguments keep their shape. " +
        "Behaviour change: applyBaseline and pushRouting now default to dryRun=true like pushSnmp (pass dryRun=false to apply), and a live push no longer runs write memory when IOS rejects any config line (any '%' line other than syslog and a short informational allowlist), when ssh exits non-zero, or when any config line, the end echo or the EXEC prompt is missing from the transcript; " +
        "saved:true requires '[OK]' from write memory, and a failed save is stored with saved:false. " +
        "Free-text globalArguments and runCommands commands may not contain line breaks; host/username are restricted to ASCII host/user characters and may not start with '-'; port must be 1-65535. " +
        "Known non-% IOS rejections also block the save. With enableSecret set, a probe session reads the login prompt and enable is sent only at a user-EXEC prompt. " +
        "New optional hostKey enables strict host-key checking. " +
        "From configure terminal on, any output line that is not an in-order echo, a prompt, syslog, the banner or an allowlisted message blocks the save; " +
        "[OK] must be its own line; a %SYS-4-CONFIG_NV_TRUNCATE during write memory blocks saved:true; SNMPv2c communities set or pushed must be at least 8 characters (a shorter legacy community is accepted only for removal with snmp.v3.disableV2c); the SSH password must be at least 8 characters; syslog of severity 0-3 and bare duplicate prompts block the save; communities and SNMPv3 passwords may not contain '?'; terminal length/width are sent before enable. " +
        "runCommands now redacts stored output by default (redactSecrets=false for verbatim). enableSecret must not contain '?', and the push fails if the probe cannot read the login prompt.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    status: {
      description: "Parsed device facts: hostname, model, IOS version, uptime",
      schema: z.object({
        host: z.string(),
        hostname: z.string(),
        model: z.string(),
        iosVersion: z.string(),
        uptime: z.string(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    commandResult: {
      description: "Captured output of ad-hoc EXEC/show commands",
      schema: z.object({
        host: z.string(),
        commands: z.array(z.object({
          command: z.string(),
          output: z.string(),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 5,
    },
    pushResult: {
      description:
        "Result of a configuration push: the applied IOS lines and whether it saved",
      schema: z.object({
        host: z.string(),
        method: z.string(),
        appliedLines: z.array(z.string()),
        saved: z.boolean(),
        dryRun: z.boolean(),
        failedLines: z.array(z.object({
          line: z.string(),
          error: z.string(),
        })).optional().describe(
          "Config lines IOS rejected (redacted); present only on a failed push, which is never saved",
        ),
        failureReason: z.string().optional().describe(
          "Why a live push was not saved; absent on success and on dry runs",
        ),
        deviceOutput: z.string(),
        appliedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 10,
    },
  },
  files: {
    runningConfig: {
      description:
        "Captured running-config (secrets redacted unless redactSecrets=false)",
      contentType: "text/plain",
      lifetime: "7d",
      garbageCollection: 5,
    },
  },
  methods: {
    getRunningConfig: {
      description:
        "Capture 'show running-config' and 'show version'; store the config file and parsed device facts. Read-only.",
      arguments: z.object({
        redactSecrets: z.boolean().default(true).describe(
          "Strip community strings, secrets, and password lines before storing the config file.",
        ),
      }),
      execute: async (
        args: { redactSecrets: boolean },
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info("Capturing running-config from {host}", {
          host: g.host,
        });
        const result = await runIosSession(g, {
          execCommands: ["show version", "show running-config"],
        });
        const version = output(result.execOutputs, "show version");
        const config = output(result.execOutputs, "show running-config");
        const facts = parseShowVersion(version);

        const cfgWriter = context.createFileWriter(
          "runningConfig",
          `${g.host}-running`,
        );
        const cfgHandle = await cfgWriter.writeText(
          args.redactSecrets
            ? storedText(
              g,
              output(result.rawExecOutputs, "show running-config"),
            )
            : config,
        );

        const statusHandle = await context.writeResource(
          "status",
          `${g.host}-status`,
          {
            host: g.host,
            hostname: facts.hostname,
            model: facts.model,
            iosVersion: facts.iosVersion,
            uptime: facts.uptime,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info("Captured {model} running {version} from {host}", {
          model: facts.model || "unknown",
          version: facts.iosVersion || "unknown",
          host: g.host,
        });
        return { dataHandles: [cfgHandle, statusHandle] };
      },
    },

    runCommands: {
      description:
        "Run arbitrary EXEC/show commands and capture their output. Use for verification (e.g. 'show ip ssh', 'show ip route').",
      arguments: z.object({
        commands: z.array(
          z.string().min(1).regex(/^\P{Cc}*$/u, {
            message: "must be a single line with no control characters",
          }),
        ).min(1).describe(
          "EXEC/show commands to run (one line each; a line break would inject another command)",
        ),
        redactSecrets: z.boolean().default(true).describe(
          "Redact community strings, secrets, passwords and keys from the stored output (default true; e.g. for 'show running-config'). Set false to store it verbatim.",
        ),
      }),
      execute: async (
        args: { commands: string[]; redactSecrets: boolean },
        context: MethodContext,
      ) => {
        const g = context.globalArgs;
        context.logger.info("Running {count} command(s) on {host}", {
          count: args.commands.length,
          host: g.host,
        });
        const result = await runIosSession(g, { execCommands: args.commands });
        const handle = await context.writeResource(
          "commandResult",
          `${g.host}-cmds`,
          {
            host: g.host,
            commands: args.redactSecrets
              ? result.rawExecOutputs.map((e) => ({
                command: e.command,
                output: storedText(g, e.output),
              }))
              : result.execOutputs,
            capturedAt: new Date().toISOString(),
          },
        );
        context.logger.info(
          "Captured output for {count} command(s) on {host} (redacted={redacted})",
          {
            count: result.execOutputs.length,
            host: g.host,
            redacted: args.redactSecrets,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    applyBaseline: {
      description:
        "Assert idempotent secure-access hardening: hostname/domain, service password-encryption, HTTP off, console + VTY login/timeout, SSH-only transport. DRY-RUN BY DEFAULT; pass dryRun=false to apply, and it saves to startup only if IOS accepted every line.",
      arguments: z.object({
        dryRun: z.boolean().default(true).describe(
          "Render the IOS lines without connecting (default true). Set false to apply and, if every line is accepted, write memory.",
        ),
      }),
      execute: async (args: { dryRun: boolean }, context: MethodContext) => {
        const g = context.globalArgs;
        const lines = baselineLines(g);
        return await applyConfig(
          context,
          "applyBaseline",
          lines,
          args.dryRun,
          false,
        );
      },
    },

    pushSnmp: {
      description:
        "Configure SNMP from globalArguments.snmp: v2c read-only/read-write communities, location, contact and trap host, and optionally an SNMPv3 authPriv group/user (SHA + AES) with a v3 trap host; snmp.v3.disableV2c removes the named v2c communities instead. DRY-RUN BY DEFAULT (renders redacted lines without connecting); pass dryRun=false to apply, and it saves to startup only if IOS accepted every line.",
      arguments: z.object({
        dryRun: z.boolean().default(true).describe(
          "Render the IOS lines without connecting (default true). Set false to apply and, if every line is accepted, write memory.",
        ),
      }),
      execute: async (args: { dryRun: boolean }, context: MethodContext) => {
        const g = context.globalArgs;
        if (
          !g.snmp || (!g.snmp.readOnly && !g.snmp.readWrite && !g.snmp.v3)
        ) {
          throw new Error(
            "globalArguments.snmp must define at least one of readOnly / readWrite / v3",
          );
        }
        const lines = snmpLines(g);
        // Community strings and v3 passwords are redacted from the stored
        // record and the device transcript is suppressed (secrets).
        return await applyConfig(context, "pushSnmp", lines, args.dryRun, true);
      },
    },

    pushRouting: {
      description:
        "Apply Layer-3 intent from globalArguments.routing: ip routing, VLANs/SVIs, default route, and access-port assignments. DRY-RUN BY DEFAULT; pass dryRun=false to apply, and it saves to startup only if IOS accepted every line.",
      arguments: z.object({
        dryRun: z.boolean().default(true).describe(
          "Render the IOS lines without connecting (default true). Set false to apply and, if every line is accepted, write memory.",
        ),
      }),
      execute: async (args: { dryRun: boolean }, context: MethodContext) => {
        const g = context.globalArgs;
        if (!g.routing) {
          throw new Error(
            "globalArguments.routing is required for pushRouting",
          );
        }
        const lines = routingLines(g);
        if (lines.length === 0) {
          throw new Error("globalArguments.routing produced no configuration");
        }
        return await applyConfig(
          context,
          "pushRouting",
          lines,
          args.dryRun,
          false,
        );
      },
    },
  },
  checks: {
    "switch-reachable": {
      description:
        "TCP-probe the switch SSH port before pushing configuration.",
      labels: ["live"],
      appliesTo: ["applyBaseline", "pushSnmp", "pushRouting"],
      execute: async (context: CheckContext): Promise<CheckResult> => {
        const { host, port, commandTimeoutMs } = context.globalArgs;
        const timeoutMs = Math.max(3000, Math.min(commandTimeoutMs, 10000));
        try {
          await probeTcp(bareHost(host), port, timeoutMs);
          return { pass: true };
        } catch (e) {
          return {
            pass: false,
            errors: [
              `${host}:${port} not reachable over TCP (${
                e instanceof Error ? e.message : String(e)
              }). Bootstrap the switch over the console first, or skip with --skip-check-label live.`,
            ],
          };
        }
      },
    },
  },
};

/** Context passed to pre-flight checks (no data-writing surface). */
interface CheckContext {
  globalArgs: CiscoIosGlobalArgs;
}
/** Pre-flight check result. */
interface CheckResult {
  pass: boolean;
  errors?: string[];
}

/** Open a TCP connection within `timeoutMs`, closing it (or a late one) immediately. */
function probeTcp(
  hostname: string,
  port: number,
  timeoutMs: number,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      reject(new Error(`timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    Deno.connect({ hostname, port }).then(
      (conn) => {
        clearTimeout(timer);
        conn.close();
        if (!done) {
          done = true;
          resolve();
        }
      },
      (err) => {
        clearTimeout(timer);
        if (done) return;
        done = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

/** Minimal shape of the method context used here (see swamp model API). */
interface MethodContext {
  globalArgs: CiscoIosGlobalArgs;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    spec: string,
    instance: string,
    data: Record<string, unknown>,
  ) => Promise<DataHandle>;
  createFileWriter: (
    spec: string,
    instance: string,
  ) => { writeText: (t: string) => Promise<DataHandle> };
}
interface DataHandle {
  name: string;
  specName: string;
}

/**
 * Shared push path. A dry run stores the rendered lines without connecting.
 * A live run is two SSH sessions. The first sends the config block; its
 * transcript must show ssh exiting 0, every config line echoed in order,
 * `end` echoed with the EXEC prompt back, and no IOS rejection. Only then does
 * a second session run `write memory`, which must print `[OK]` and no `%`
 * error. On any failure the accepted lines are live in running-config but
 * startup-config is not (knowingly) updated; a pushResult with saved:false,
 * the redacted failing lines and the reason is stored, and the method throws.
 */
async function applyConfig(
  context: MethodContext,
  method: string,
  lines: string[],
  dryRun: boolean,
  redactStored: boolean,
): Promise<{ dataHandles: DataHandle[] }> {
  const g = context.globalArgs;
  context.logger.info(
    "Applying {method} to {host} ({count} lines, dryRun={dryRun})",
    {
      method,
      host: g.host,
      count: lines.length,
      dryRun,
    },
  );
  const storedLines = redactStored ? lines.map(redactLine) : lines;
  const record = (
    saved: boolean,
    deviceOutput: string,
    extra: Record<string, unknown> = {},
  ) =>
    context.writeResource("pushResult", `${g.host}-${method}`, {
      host: g.host,
      method,
      appliedLines: storedLines,
      saved,
      dryRun,
      ...extra,
      deviceOutput,
      appliedAt: new Date().toISOString(),
    });
  if (dryRun) {
    const handle = await record(false, "(dry run — not connected)");
    return { dataHandles: [handle] };
  }
  // Every secret value this push knows. Device text stored or thrown is
  // stripped of each value and of any 4+ character prefix or suffix of it (a
  // `$`-scrolled, wrapped or `?`-split echo), then redacted by pattern.
  const secrets = secretsOf(g);
  const scrub = (t: string) =>
    redactConfig(
      scrubSecrets(t, secrets),
    );
  const shownOutput = (t: string) =>
    redactStored ? "(suppressed — contains secrets)" : tail(scrub(t), 2000);

  /** Run a session; on connect failure/timeout/abort record saved:false first. */
  const session = async (
    plan: Parameters<typeof runIosSession>[1],
    stage: string,
  ) => {
    try {
      return await runIosSession(g, plan);
    } catch (e) {
      const st = (e as { stage?: string }).stage ?? stage;
      const reason = `the ${st} SSH session failed (${
        scrubKeepDiagnosis(sessionErrorText(e), secrets)
      }); write memory was NOT confirmed`;
      await record(false, "(no session output)", { failureReason: reason });
      throw new Error(`${method} failed on ${g.host}: ${reason}.`);
    }
  };

  const result = await session({ configLines: lines }, "config");
  const check = checkConfigSession(result.transcript, lines);
  // IOS can echo a whole rejected line back (`% Ambiguous command: "…"`), so
  // the error text is redacted as well as the line.
  // Stored error text is rebuilt from the RAW transcript line (not the copy
  // with the enable secret already stripped), so the one scrub sees every
  // secret whole even when one is nested inside another.
  const rawLines = deviceLines(result.rawTranscript);
  const failedLines = check.errors.map((f) => ({
    line: redactLine(f.line),
    error: scrub(
      f.at !== undefined && rawLines[f.at] !== undefined
        ? (f.prefix ?? "") + rawLines[f.at].trim()
        : f.error,
    ),
  }));
  let reason: string | null = null;
  if (failedLines.length > 0) {
    reason = `IOS rejected ${failedLines.length} line(s) (${
      failedLines.map((f) => `'${f.line}': ${f.error}`).join("; ")
    })`;
  } else if (result.exitCode !== 0) {
    reason =
      `the config session ended with ssh exit status ${result.exitCode} (dropped or reset)`;
  } else if (check.echoed !== lines.length) {
    reason =
      `the config session was incomplete: only ${check.echoed} of ${lines.length} config line(s) were echoed back`;
  } else if (!check.endPromptSeen) {
    reason =
      "the config session was incomplete: 'end' and the EXEC prompt never came back";
  }
  if (reason) {
    await record(false, shownOutput(result.rawTranscript), {
      ...(failedLines.length > 0 ? { failedLines } : {}),
      failureReason: reason,
    });
    throw new Error(
      `${method} failed on ${g.host}: ${
        scrubKeepDiagnosis(reason, secrets)
      }. write memory was NOT run: the accepted lines are in running-config only and startup-config is unchanged, so a reload or a manual revert discards the partial change.`,
    );
  }

  const save = await session({ execCommands: ["write memory"] }, "save");
  // Judge only write memory's own output (not a login banner), and require a
  // clean exit from the save session.
  const saveOut = save.execOutputs[0]?.output ?? "";
  // [OK] must be in write memory's own output; errors are looked for in
  // everything after the write memory echo (an error printed after the exit
  // echo, or under a reprinted echo, still counts).
  const saveErr = findIosError(saveOut) ?? unexpectedSaveLine(saveOut) ??
    saveSessionProblem(save.transcript);
  const okLine = deviceLines(saveOut).some((l) => l.trim() === "[OK]");
  if (saveErr || !okLine || save.exitCode !== 0) {
    const saveReason = saveErr
      ? `write memory failed: ${scrub(rawLineFor(save, saveErr))}`
      : !okLine
      ? "write memory did not confirm the save with an [OK] line"
      : `the save session ended with ssh exit status ${save.exitCode}`;
    await record(
      false,
      shownOutput(result.rawTranscript + save.rawTranscript),
      {
        failureReason: saveReason,
      },
    );
    throw new Error(
      `${method} applied to running-config on ${g.host} but ${saveReason}; startup-config may not include it.`,
    );
  }
  const handle = await record(
    true,
    shownOutput(result.rawTranscript + save.rawTranscript),
  );
  context.logger.info("Applied {method} to {host} (saved=true)", {
    method,
    host: g.host,
  });
  return { dataHandles: [handle] };
}

// ---- private helpers ----

/** Every secret value in the global arguments (any length). */
function secretsOf(g: CiscoIosGlobalArgs): string[] {
  return [
    g.password,
    g.enableSecret,
    g.snmp?.readOnly,
    g.snmp?.readWrite,
    g.snmp?.v3?.authPassword,
    g.snmp?.v3?.privPassword,
  ].filter((x): x is string => !!x);
}

/** Device output for storage: one secret scrub of the RAW text, then pattern redaction. */
function storedText(g: CiscoIosGlobalArgs, raw: string): string {
  return redactConfig(scrubSecrets(raw, secretsOf(g)));
}

/**
 * The raw transcript line matching a line found in the stripped transcript
 * (same line structure: stripping never removes a line break), so a stored
 * message is built from raw text through the one scrub.
 */
function rawLineFor(
  r: { transcript: string; rawTranscript: string },
  line: string,
): string {
  const stripped = deviceLines(r.transcript);
  const raw = deviceLines(r.rawTranscript);
  const i = stripped.findIndex((l) => l.trim() === line.trim());
  return i >= 0 && raw[i] !== undefined ? raw[i].trim() : line;
}

/**
 * The first line of write memory's output that is not part of a clean save
 * (`Building configuration...`, `[OK]`, a syslog message or a blank line), or
 * null. Fails closed: an overwrite question or any message blocks saved:true.
 */
function unexpectedSaveLine(saveOut: string): string | null {
  for (const raw of deviceLines(saveOut)) {
    const t = raw.trim();
    if (
      t === "" || t === "[OK]" || /^Building configuration\.\.\.$/.test(t)
    ) {
      continue;
    }
    // A truncated startup-config is not a save, whatever its severity.
    if (/%SYS-\d-CONFIG_NV_TRUNCATE\b/.test(t)) return t;
    if (isBenignSyslog(t)) continue;
    return t;
  }
  return null;
}

/**
 * A problem anywhere in the save session after the `write memory` echo, or
 * null: any further prompt line other than the closing `exit` (e.g. a
 * reprinted `write memory` echo), or any non-prompt line that is not part of
 * a clean save.
 */
function saveSessionProblem(transcript: string): string | null {
  const lines = deviceLines(transcript);
  const login = learnHost(lines);
  if (!login) return "the save session's login prompt was not recognised";
  const hosts = [login.host];
  let after = false;
  for (const raw of lines) {
    const p = parsePromptLine(raw, hosts);
    if (p) {
      if (!after) {
        after = p.typed === "write memory";
        continue;
      }
      if (p.typed === "exit") continue;
      return `unexpected prompt after write memory: ${raw.trim()}`;
    }
    if (!after) continue;
    const bad = unexpectedSaveLine(raw);
    if (bad) return bad;
  }
  return after ? null : "write memory was not echoed";
}

/**
 * Strip secret values (and their 4+ character fragments) from a session error
 * WITHOUT pattern redaction, so the ssh diagnosis ("host key verification
 * failed") survives.
 */
function scrubKeepDiagnosis(text: string, secrets: string[]): string {
  return scrubSecrets(text, secrets);
}

/**
 * Text of a session error for failureReason. The driver's own messages carry
 * the ssh diagnosis (host key verification failed, connection refused, …)
 * and no device output, so they are kept as they are; anything else is
 * passed through redactConfig. Classification happens before redaction, so
 * redaction can never hide the diagnosis.
 */
export function sessionErrorText(e: unknown): string {
  const msg = e instanceof Error ? e.message : String(e);
  return /^SSH (?:to|session to) \S+/.test(msg) ? msg : redactConfig(msg);
}

function output(
  execOutputs: { command: string; output: string }[],
  cmd: string,
): string {
  return execOutputs.find((e) => e.command === cmd)?.output ?? "";
}

function tail(s: string, n: number): string {
  return s.length <= n ? s : s.slice(s.length - n);
}
