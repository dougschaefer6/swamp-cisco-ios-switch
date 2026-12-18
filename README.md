# @dougschaefer/cisco-ios-switch

A Swamp extension model for managing a Cisco IOS switch (e.g. Catalyst 2960)
**over SSH** after it has been bootstrapped at the console. It drives the
interactive VTY the way an operator would (disable the pager, optionally enter
enable mode, push config, check the device's answer, and `write memory` only
when every line was accepted), capturing the transcript and parsing device
facts as it goes.

## What it does and does not do

This model **owns the switch after SSH is reachable**. It does **not** factory
reset the switch and **cannot** bootstrap SSH itself: a freshly wiped switch has
no IP and no VTY, so the first management config (hostname, domain, RSA key,
management IP, `transport input ssh`, a privilege-15 user) must be entered over
the **console**. Once the switch answers on its management IP, this model takes
over.

## Methods

The model exposes two read-only methods for capturing state and verifying the
switch, and three mutating methods that each own one slice of the config
(secure-access baseline, SNMP and Layer-3 routing).

| Method             | Mutating | Description                                                                                                                                                                         |
| ------------------ | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `getRunningConfig` | no       | Capture `show running-config` (secrets redacted by default) and `show version`; store the config file plus parsed model/IOS/uptime facts.                                           |
| `runCommands`      | no       | Run arbitrary EXEC/show commands and capture their output. The verification surface (`show ip ssh`, `show ip route`, …).                                                            |
| `applyBaseline`    | yes      | Assert idempotent secure-access hardening: hostname/domain, `service password-encryption`, HTTP off, console + VTY login/timeout, SSH-only transport. **Dry-run by default.**       |
| `pushSnmp`         | yes      | Configure SNMP from `globalArguments.snmp`: v2c communities, location, contact and trap host, plus an optional SNMPv3 authPriv group/user and v3 trap host. **Dry-run by default.** |
| `pushRouting`      | yes      | Apply Layer-3 intent from `globalArguments.routing`: `ip routing`, VLANs/SVIs, a static default route, and access-port assignments. **Dry-run by default.**                         |

Every mutating method defaults to `dryRun=true`, which renders and stores the
exact IOS lines **without connecting**, which is useful for review and for
testing before the switch is reachable. Pass `dryRun=false` to apply.

> **Behaviour change in 2026.12.14.1:** `applyBaseline` and `pushRouting` used
> to default to `dryRun=false` and now default to `dryRun=true`, matching
> `pushSnmp`. Workflows or scripts that relied on the old default must now pass
> `dryRun=false` explicitly, or they will only render the lines.

## How a live push is saved (and what happens on a rejected line)

A live push (`dryRun=false`) runs in two SSH sessions. The first enters
`configure terminal`, sends the config block, and leaves with `end`. The model
then checks that session before saving anything, and it fails closed. The output
is read the way a terminal shows it (ANSI escape codes removed, a bare carriage
return treated as a line break), the switch's prompt host is learned from the
login prompt, and a prompt is a whole line for that host (or for a new name set
by a `hostname` line in the block). From `configure terminal` on, every
non-empty line must be one of: the prompt echoing the **next** expected config
line, strictly in order; `end`; an IOS syslog message of severity 4 to 7
(`%FAC-N-MNEMONIC: …`, optionally with a sequence number and timestamp); the
`Enter configuration commands…` banner; the `^` position marker above a `%`
error; or a short allowlist of informational messages IOS prints for accepted
lines (the `spanning-tree portfast` warnings with exactly their known
continuation lines, and `% Access VLAN does not exist. Creating
vlan N`). A bare
prompt (a duplicate or reprinted prompt with nothing typed after it), syslog of
severity 0 to 3 (for example `%SW_VLAN-3-…` or `%LINK-3-UPDOWN`), and a syslog
line with `% Invalid input` or a similar CLI rejection glued onto its end are
all rejections. **Anything else is a rejection**, including any other `%` line,
plain-text messages such as `IP routing not supported on this platform`, a
repeated or different echo, and very long or wrapped output. Before
`configure terminal`, `%` rejections and known plain-text ones (AAA
`Command authorization failed.`, VTP client mode, default VLAN 1) count. Each
rejection is attributed to the config line it followed. The session must also be
complete: ssh must exit with status 0, every config line must have been echoed
back in order, and `end` must be echoed with the EXEC prompt returning
afterwards, so a session that dropped or was cut short part-way is never
mistaken for a clean one. Only when all of that holds does a second session run
`write memory`, and the push is stored with `saved: true` only if
`write memory`'s own output (not a login banner) contains a line that is exactly
`[OK]`, every other line is `Building configuration...`, blank or a syslog
message of severity 4 to 7 (never `%SYS-4-CONFIG_NV_TRUNCATE`, which means the
startup-config was truncated), nothing after the `write memory` echo reports an
error, and that session's ssh exits with status 0.

Unlike the M4250 model, this model writes the whole config block to the VTY in
one go (IOS reads it as type-ahead), so it cannot stop at the first rejected
line: the lines after a rejected line still execute. They change the
running-config only; nothing is saved, as described below.

If IOS rejects any line, or the config session is incomplete, `write memory` is
**not** run. The method fails with the reason (the rejected lines and the IOS
error for each, where there are any) and stores a `pushResult` with
`saved: false`, `failureReason` and `failedLines`. Both the line and the IOS
error text are redacted, because IOS can echo a whole rejected line, secret
included, in messages such as `% Ambiguous command: "…"`. If `write memory`
itself fails, does not print `[OK]`, or its session exits non-zero, and when a
session cannot connect, times out or is aborted, the push is likewise stored
with `saved: false` and a `failureReason` before the method fails. The lines IOS
did accept are live in the running-config but startup-config is unchanged, so a
reload discards the partial change; to back it out without a reload, revert
those lines by hand (or re-run after fixing the input and let the save happen).
Pushes are idempotent, so re-running after a fix is safe.

## SNMPv3 (authPriv)

`snmp.v3` adds an SNMPv3 user with authentication and privacy, so you can move
monitoring off plaintext v2c communities. I render these IOS lines, in this
order:

```text
snmp-server group <group> v3 priv [read <readView>]
snmp-server user <user> <group> v3 auth sha <authPassword> priv aes 128 <privPassword>
snmp-server host <trapHost> version 3 priv <user>
snmp-server enable traps
```

Authentication is SHA-1 and privacy is AES (128 by default, 192 or 256 on
request). Those are the strongest options classic IOS 15.x on a Catalyst 2960
offers; MD5 and DES are deliberately not accepted. Privacy (`priv`) needs a
crypto (K9) IOS image, and a 2960 on a non-crypto image rejects the user line.
On such an image `pushSnmp` fails on the user line and does not save; the group
line it accepted stays in running-config only until the next reload (see the
section on live pushes above).

Both passwords are sensitive, vault-resolved values of 8 to 64 printable
characters with no spaces. They never appear in the stored push record: user
lines are stored as `snmp-server user <user> <group> v3 <redacted>` and the
device transcript is suppressed. IOS does not show `snmp-server user` in the
running-config; verify with `runCommands` and `show snmp user` (which shows the
user and protocols, not the passwords).

Setting `snmp.v3.disableV2c: true` removes the communities named in
`snmp.readOnly`/`snmp.readWrite` (and their v2c trap host) instead of
configuring them. Communities that are not named in `globalArguments` are left
alone; remove those by hand. v2c is never removed unless you opt in.

A community you set or push must be at least 8 characters, because a shorter
value cannot be reliably redacted from device output. The one exception is
removal: with `disableV2c: true` a legacy short community such as `public` or
`private` may be named so that it can be taken out. It is already exposed in the
switch's config, and the model only renders `no snmp-server community …` for it.

## Validation status and release check

The transcript parsers (prompt and echo matching, the fail-closed rules and the
save check) are validated against synthetic transcripts: scripted VTY sessions
that reproduce clean runs and dozens of rejection, truncation, lookalike and
leak cases, kept as regression tests. They have not been re-run against real
hardware since these rules were tightened. The release check is a lab push to a
real switch with `dryRun=false` that includes one deliberately rejected line:
the push must fail with `saved: false` and the rejected line in `failedLines`,
and a clean push must save. That lab push should also confirm that IOS does not
print bare (duplicate) prompts on a clean type-ahead run, since this model
treats one as a rejection.

The rules fail closed, so some harmless output also blocks a save. Known
over-strict cases, each of which stores `saved: false` rather than saving:

- an echo that IOS prints late or reprints on its own line (for example after a
  syslog message);
- a hostname that IOS truncates in config-mode prompts, or one that is not plain
  letters, digits, `.`, `_` and `-`;
- lines long enough for IOS to scroll them with `$` or wrap them;
- a duplicate (bare) prompt;
- syslog lines whose prefix is not a sequence number and/or a
  `*Mar  1
  00:01:02.345:`-style date, such as an origin-id hostname
  (`000045: SW1: *Mar  1 …: %LINK-5-CHANGED`) or an uptime timestamp
  (`00:01:02: %LINK-5-CHANGED`, `1d02h: %LINK-5-CHANGED`);
- the single-interface portfast wording
  (`%Portfast has been configured on
  GigabitEthernet1/0/1 but will only`
  followed by `have effect when the
  interface is in a non-trunking mode.`),
  whose continuation is not on the exact allowlist;
- severity 0-3 syslog on a clean run, such as `%LINK-3-UPDOWN` when
  `terminal monitor` is on.

Residual limits: a rejection glued onto the end of a syslog line is caught when
it carries a `%` marker (`% Invalid input`, `%Error`, or another syslog message
of severity 0 to 3), but a plain-text rejection glued on without one cannot be
told apart from the syslog text. The save check looks at everything after the
`write memory` echo, including output after the closing `exit`, but it cannot
see an error the switch reports only after the session has closed.

## Pre-flight check

A `live`-labeled `switch-reachable` check TCP-probes the SSH port before
`applyBaseline`, `pushSnmp`, and `pushRouting`, failing fast if the switch is
unreachable. Skip it for an offline dry run with `--skip-check-label live`.

## Global arguments

Everything the model needs to reach and configure a switch lives in
`globalArguments`, one definition per switch. Credentials and SNMP secrets are
marked sensitive and should be vault references rather than literals.

| Key                       | Sensitive | Notes                                                                                                                                                                                                                                                                                                                            |
| ------------------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `host`                    |           | Management IP or hostname                                                                                                                                                                                                                                                                                                        |
| `port`                    |           | SSH port (default 22)                                                                                                                                                                                                                                                                                                            |
| `username`                |           | A privilege-15 local user                                                                                                                                                                                                                                                                                                        |
| `password`                | yes       | At least 8 characters. `${{ vault.get(your-vault, <switch>-admin) }}`                                                                                                                                                                                                                                                            |
| `enableSecret`            | yes       | Set **only** if the login does not land in privilege 15. A short probe session reads the login prompt first: `enable` + secret is sent only at a user-EXEC (`>`) prompt, nothing is sent at `#`, and the push fails if the prompt cannot be read. Must not contain `?` (IOS context help). Stripped from every stored transcript |
| `hostKey`                 |           | Optional switch public key (`<key-type> <base64>`, e.g. from `ssh-keyscan`); turns on strict host-key checking against exactly that key. IPv6 hosts may be written bracketed (`[2001:db8::1]`); the known_hosts entry and ssh destination use the correct forms                                                                  |
| `hostname` / `domainName` |           | Asserted by `applyBaseline`                                                                                                                                                                                                                                                                                                      |
| `legacyAlgorithms`        |           | Append legacy SSH kex/cipher/host-key algorithms for old IOS (default true)                                                                                                                                                                                                                                                      |
| `commandTimeoutMs`        |           | Connect timeout + session read budget (default 20000)                                                                                                                                                                                                                                                                            |
| `snmp`                    | partial   | `readOnly`/`readWrite` (sensitive; at least 8 characters, no `?`), `location`, `contact`, `trapHost`, and `v3` (`group`, `user`, `authPassword`/`privPassword` sensitive, `authProtocol`, `privProtocol`, `readView`, `trapHost`, `disableV2c`)                                                                                  |
| `routing`                 |           | `enabled`, `defaultRouteNextHop`, `vlans[]`, `accessPorts[]`                                                                                                                                                                                                                                                                     |

### Example definition

This definition puts the pieces together for a single access switch, with
SNMPv2c and SNMPv3 monitoring, two routed VLANs and their access-port
assignments, and every secret pulled from a vault.

```yaml
type: "@dougschaefer/cisco-ios-switch"
globalArguments:
  host: 192.0.2.10
  username: switch-admin
  password: ${{ vault.get(your-vault, switch-admin) }}
  hostname: SW-EXAMPLE-01
  domainName: corp.example.com
  snmp:
    readOnly: ${{ vault.get(your-vault, switch-snmp-ro) }}
    readWrite: ${{ vault.get(your-vault, switch-snmp-rw) }}
    location: Example IDF Rack 1
    contact: noc@example.com
    trapHost: 192.0.2.50
    v3:
      group: NMS-RO
      user: nms
      authPassword: ${{ vault.get(your-vault, switch-snmpv3-auth) }}
      privPassword: ${{ vault.get(your-vault, switch-snmpv3-priv) }}
      trapHost: 192.0.2.50
  routing:
    enabled: true
    defaultRouteNextHop: 192.0.2.1
    vlans:
      - { id: 20, name: USER, sviIp: 198.51.100.1, sviMask: 255.255.255.128 }
      - { id: 30, name: AV, sviIp: 198.51.100.129, sviMask: 255.255.255.128 }
    accessPorts:
      - {
          range: "gigabitEthernet 1/0/1 - 12",
          vlanId: 20,
          description: User Ports,
        }
      - {
          range: "gigabitEthernet 1/0/13 - 24",
          vlanId: 30,
          description: AV/IoT Ports,
        }
```

## Usage

A typical run creates the definition, reviews each push as a dry run, applies
it live once the rendered lines look right, and then verifies the result and
captures a redacted running-config.

```bash
# Create one definition per switch (or commit it as YAML — see above).
swamp model create "@dougschaefer/cisco-ios-switch" sw-core \
  --global-arg host=192.0.2.10 \
  --global-arg username=switch-admin \
  --global-arg password='${{ vault.get(your-vault, switch-admin) }}' \
  --global-arg hostname=SW-EXAMPLE-01 \
  --global-arg domainName=corp.example.com

# Review what would change without touching the switch (skip the live probe).
swamp model method run sw-core applyBaseline --skip-check-label live   # dry-run by default

# Apply for real (the live reachability check runs first). Every push is
# dry-run unless you pass dryRun=false.
swamp model method run sw-core applyBaseline --input dryRun=false
swamp model method run sw-core pushSnmp     --skip-check-label live   # dry-run by default
swamp model method run sw-core pushSnmp     --input dryRun=false
swamp model method run sw-core pushRouting  --input dryRun=false

# Verify, then capture a redacted running-config.
swamp model method run sw-core runCommands --input 'commands=["show ip ssh","show ip route"]'
swamp model method run sw-core getRunningConfig
```

## Transport notes

The model shells out to the system `ssh` client (OpenSSH ≥ 8.4) rather than
bundling a JS SSH library, because swamp bundles extensions with `deno bundle`,
which can't resolve `ssh2`'s optional native addons. The login password is
handed to `ssh` through a 0600 askpass helper, never on the command line.

`legacyAlgorithms` (default on) appends `diffie-hellman-group1/14-sha1`,
`ssh-rsa` host keys, and CBC ciphers so old 2960 IOS images negotiate. It
appends to the modern algorithms rather than replacing them. (`ssh-dss` is not
offered, as current OpenSSH has removed it.)

## Security

A switch automation model handles the switch's most sensitive material (the
login password, the enable secret and the SNMP communities), and it reads back
config and output that can echo those values. The notes below cover how each of
those paths is protected and where the protection stops.

- All credentials (`password`, `enableSecret`, SNMP communities) are
  vault-resolved and marked sensitive.
- Host-key checking is **off** unless you set `hostKey`. These switches are
  commonly re-imaged, so there is often no stable `known_hosts` entry; without
  `hostKey`, ssh accepts whatever key the address presents, so anyone who can
  intercept the management path can impersonate the switch and capture the login
  password (a man-in-the-middle). Without `hostKey`, only run this model against
  switches reachable over a trusted management network. With `hostKey` set, ssh
  runs with `StrictHostKeyChecking=yes` against a per-session `known_hosts`
  holding exactly that key, and a mismatch fails the connection.
- `getRunningConfig` redacts by default (`redactSecrets=false` to keep them),
  replacing the secret with `<redacted>`, to end of line where the secret can be
  followed by options: SNMP communities (including the one on v1/v2c
  `snmp-server host` trap lines, with or without `traps`/`informs`, and
  `community-map` names), SNMPv3 user passwords, enable/username secrets and all
  `password` values, TACACS+/RADIUS keys (global and server-block `key <value>`,
  typed or plain), key-chain and HSRP `key-string` values, plaintext and MD5
  HSRP `standby … authentication`, OSPF
  `authentication-key`/`message-digest-key`, `crypto isakmp key`, `server-key`
  and `wpa-psk`. `pushSnmp` stores redacted lines (communities and SNMPv3
  passwords) and suppresses device output; other pushes store device output with
  the same redaction. Stored and thrown device text is built from the raw
  transcript and scrubbed once against every secret value (SSH password,
  `enableSecret`, communities, SNMPv3 passwords): each value and every prefix
  and suffix of it 4+ characters long is matched against the original text, and
  every covered character is replaced, so a secret nested inside or overlapping
  another (or the enable secret inside a community) leaves no 4+ character
  remainder. Fragments shorter than 4 characters of a scrolled or wrapped echo
  can remain.
- Free-text global arguments (location, contact, VLAN names, port ranges and
  descriptions, hostname, domain) may not contain line breaks or control
  characters, since a newline would inject an extra config line; the same
  applies to `runCommands` commands. `host` and `username` are restricted to
  ASCII host/user characters and may not start with `-`, so they cannot be read
  as ssh options.
- `runCommands` redacts its stored output by default with the same rules as
  `getRunningConfig` (`redactSecrets=false` stores it verbatim), so
  `show running-config` through it does not store secrets unless you opt out.
- A failed SSH session keeps its diagnosis in `failureReason` (for example "host
  key verification failed"): the driver's own messages carry no device output
  and are classified before any redaction.

## License

MIT. See [LICENSE.txt](LICENSE.txt).
